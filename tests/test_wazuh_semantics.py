"""Regression tests for Wazuh semantics found by differential testing
against a live Wazuh 4.14 manager (wazuh-logtest, alerts.json) + Splunk.

Each test pins one bug that previously produced a query labelled EXACT
while matching the wrong events.
"""
from __future__ import annotations

import uuid
from pathlib import Path

import yaml

from rule_translator.emitters.sigma.emitter import SigmaEmitter
from rule_translator.emitters.splunk.native import SplunkNativeEmitter
from rule_translator.emitters.splunk.pysigma_backend import SplunkEmitter
from rule_translator.ir import Fidelity, Modifier
from rule_translator.parsers.wazuh.osmatch import translate_osmatch
from rule_translator.parsers.wazuh.parser import WazuhParser
from rule_translator.pipeline import convert_path


def _write(tmp_path: Path, body: str, name: str = "rules.xml") -> Path:
    p = tmp_path / name
    p.write_text(f'<group name="test,">\n{body}\n</group>\n', encoding="utf-8")
    return p


def _rule(tmp_path: Path, body: str, rule_id: int):
    rules = WazuhParser().parse(_write(tmp_path, body)).rules
    return next(r for r in rules if r.source_meta["rule_id"] == rule_id)


# ---------------------------------------------------------------------------
# OS_Match (<match>)
# ---------------------------------------------------------------------------
def test_osmatch_pipe_is_or_not_literal() -> None:
    # Wazuh rule 5710 fired on "... for invalid user test ..." in wazuh-logtest.
    res = translate_osmatch("illegal user|invalid user", "full_log", negated=False)
    assert res.match is not None
    assert res.match.modifiers == [Modifier.CONTAINS]
    assert res.match.values == ["illegal user", "invalid user"]
    assert res.approximations == []


def test_osmatch_start_anchor_relaxed_and_flagged() -> None:
    res = translate_osmatch("^Failed|^error: PAM: Authentication", "full_log", negated=False)
    assert res.match is not None
    assert res.match.modifiers == [Modifier.CONTAINS]
    assert res.match.values == ["Failed", "error: PAM: Authentication"]
    assert any("start anchor" in n for n in res.approximations)


def test_osmatch_end_anchor_is_exact() -> None:
    res = translate_osmatch("session closed$", "full_log", negated=False)
    assert res.match is not None
    assert res.match.modifiers == [Modifier.ENDSWITH]
    assert res.approximations == []


def test_osmatch_mixed_kinds_become_one_regex() -> None:
    res = translate_osmatch("^Accepted|authenticated.$", "full_log", negated=False)
    assert res.match is not None
    assert res.match.modifiers == [Modifier.RE]
    assert res.match.values == ["(?i)(?:Accepted|authenticated\\.$)"]


def test_match_type_pcre2_is_regex(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99400" level="5"><match type="pcre2">user=\\w+</match>'
        "<description>t</description></rule>",
        99400,
    )
    m = rule.detection.selections["selection"].matches[0]
    assert m.modifiers == [Modifier.RE]
    assert m.values == ["user=\\w+"]


def test_splunk_output_for_5710_shape(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99401" level="5"><match>illegal user|invalid user</match>'
        "<description>t</description></rule>",
        99401,
    )
    spl = SplunkEmitter().emit(rule).output
    assert "|" not in spl.replace("| regex", "")
    assert '"*illegal user*"' in spl and '"*invalid user*"' in spl
    assert " OR " in spl or " IN (" in spl


# ---------------------------------------------------------------------------
# Negation and AND-merging in the Sigma emitter
# ---------------------------------------------------------------------------
def test_negated_match_is_not_merged_into_positive_selection(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99410" level="5"><match>Failed password</match>'
        '<srcip negate="yes">10.0.0.1</srcip><description>t</description></rule>',
        99410,
    )
    doc = yaml.safe_load(SigmaEmitter().emit(rule).output)
    det = doc["detection"]
    assert det["condition"] == "selection and not selection_not_1"
    assert det["selection_not_1"] == {"src_ip": "10.0.0.1"}
    assert "src_ip" not in det["selection"]
    spl = SplunkEmitter().emit(rule).output
    assert "NOT" in spl


def test_same_field_twice_stays_and(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99411" level="5"><match>alpha</match><match>beta</match>'
        "<description>t</description></rule>",
        99411,
    )
    det = yaml.safe_load(SigmaEmitter().emit(rule).output)["detection"]
    # Two separate selections ANDed, not one list (which Sigma reads as OR).
    assert det["condition"] == "selection and selection_2"
    assert det["selection"] == {"full_log|contains": "alpha"}
    assert det["selection_2"] == {"full_log|contains": "beta"}


# ---------------------------------------------------------------------------
# Correlation id + native regex
# ---------------------------------------------------------------------------
def test_correlation_doc_id_is_uuid_and_pysigma_accepts_it(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    child = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    docs = list(yaml.safe_load_all(SigmaEmitter().emit(child).output))
    uuid.UUID(docs[1]["id"])  # raises if not a UUID
    result = SplunkEmitter().emit(child)
    assert not any("must be an UUID" in n for n in result.notes)


def test_native_emitter_applies_regex(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99420" level="5"><match>sshd</match><regex>user \\S+ from</regex>'
        "<description>t</description></rule>",
        99420,
    )
    spl = SplunkNativeEmitter().emit(rule).output
    assert "# regex" not in spl
    assert '| regex full_log="user \\\\S+ from"' in spl
    assert spl.startswith('full_log="*sshd*"')


# ---------------------------------------------------------------------------
# Fidelity honesty
# ---------------------------------------------------------------------------
def _report(tmp_path: Path, body: str):
    src = _write(tmp_path, body)
    return convert_path(src, tmp_path / "out", "wazuh", "splunk")


def test_placeholder_rule_is_unsupported(tmp_path: Path) -> None:
    # Like rules 1-5: only <category>, which is not translated yet.
    rep = _report(
        tmp_path,
        '<rule id="99430" level="0" noalert="1"><category>ossec</category>'
        "<description>t</description></rule>",
    )
    assert rep.rules[0].fidelity == Fidelity.UNSUPPORTED


def test_dropped_element_caps_to_approximate(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99431" level="5"><hostname>web01</hostname>'
        "<match>Failed</match><description>t</description></rule>",
    )
    r = rep.rules[0]
    assert r.fidelity == Fidelity.APPROXIMATE
    assert any("<hostname>" in n for n in r.notes)


def test_if_group_child_is_approximate(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99433" level="5"><if_group>authentication_failed</if_group>'
        "<match>y</match><description>c</description></rule>",
    )
    assert rep.rules[0].fidelity == Fidelity.APPROXIMATE
    assert any("if_group" in n for n in rep.rules[0].notes)


def test_level0_is_flagged(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99434" level="0"><match>noise</match><description>t</description></rule>',
    )
    assert rep.rules[0].fidelity == Fidelity.APPROXIMATE
    assert any("level 0" in n for n in rep.rules[0].notes)


def test_simple_rule_stays_exact(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99435" level="5"><match>illegal user|invalid user</match>'
        "<description>t</description></rule>",
    )
    assert rep.rules[0].fidelity == Fidelity.EXACT


# ---------------------------------------------------------------------------
# Re-running into the same output directory
# ---------------------------------------------------------------------------
def test_rerun_overwrites_instead_of_suffixing(tmp_path: Path) -> None:
    body = '<rule id="99440" level="5"><match>a</match><description>t</description></rule>'
    src = _write(tmp_path, body)
    out = tmp_path / "out"
    convert_path(src, out, "wazuh", "splunk")
    convert_path(src, out, "wazuh", "splunk")
    assert sorted(p.name for p in out.glob("*.spl")) == ["rules__99440.spl"]


def test_splunk_correlation_uses_sliding_window(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    child = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    result = SplunkEmitter().emit(child)
    assert "streamstats" in result.output and "time_window=" in result.output
    assert "bin _time" not in result.output


def test_osmatch_is_case_insensitive() -> None:
    # Oracle: wazuh-logtest 4.14.6 fired 5710 on "... for INVALID USER test ...".
    from rule_translator.parsers.wazuh import osmatch

    assert osmatch.CASE_INSENSITIVE is True
    res = translate_osmatch("^Accepted|authenticated.$", "full_log", negated=False)
    assert res.match is not None and str(res.match.values[0]).startswith("(?i)")


# ---------------------------------------------------------------------------
# if_sid chain flattening
# ---------------------------------------------------------------------------
def _sel_terms(rule) -> list[list[tuple[str, list]]]:
    return [
        [(m.field, list(m.values)) for m in sel.matches]
        for sel in rule.detection.selections.values()
    ]


def test_if_sid_chain_across_files_inlines_decoder(tmp_path: Path) -> None:
    # Mirrors sshd 5700 -> 5716, with the parent in a different file.
    src = tmp_path / "rules"
    src.mkdir()
    _write(src, '<rule id="99500" level="0" noalert="1"><decoded_as>sshd</decoded_as>'
                "<description>p</description></rule>", "0010-parent.xml")
    _write(src, '<rule id="99501" level="5"><if_sid>99500</if_sid>'
                "<match>Failed password</match><description>c</description></rule>",
           "0020-child.xml")
    rep = convert_path(src, tmp_path / "out", "wazuh", "splunk")
    assert not any("unresolved" in w for w in rep.global_warnings)
    child = next(r for r in rep.rules if r.output_path and r.output_path.endswith("99501.spl"))
    spl = Path(child.output_path).read_text()
    assert 'decoder.name="sshd"' in spl
    assert "Failed password" in spl
    assert child.fidelity == Fidelity.EXACT


def test_multi_level_chain(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99510" level="0"><decoded_as>web-accesslog</decoded_as>'
        "<description>g</description></rule>"
        '<rule id="99511" level="0"><if_sid>99510</if_sid><match> 404 </match>'
        "<description>p</description></rule>"
        '<rule id="99512" level="6"><if_sid>99511</if_sid><match>.php</match>'
        "<description>c</description></rule>",
        99512,
    )
    assert _sel_terms(rule) == [[
        ("decoder.name", ["web-accesslog"]),
        ("full_log", [" 404 "]),
        ("full_log", [".php"]),
    ]]


def test_multiple_parents_become_or(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99520" level="0"><decoded_as>sshd</decoded_as><description>a</description></rule>'
        '<rule id="99521" level="0"><decoded_as>pam</decoded_as><description>b</description></rule>'
        '<rule id="99522" level="5"><if_sid>99520, 99521</if_sid><match>root</match>'
        "<description>c</description></rule>",
        99522,
    )
    assert rule.detection.condition == "alt_1 or alt_2"
    assert _sel_terms(rule) == [
        [("decoder.name", ["sshd"]), ("full_log", ["root"])],
        [("decoder.name", ["pam"]), ("full_log", ["root"])],
    ]


def test_unresolved_parent_is_flagged(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99530" level="5"><if_sid>1234567</if_sid><match>x</match>'
        "<description>c</description></rule>",
    )
    assert rep.rules[0].fidelity == Fidelity.APPROXIMATE
    assert any("1234567 not found" in n for n in rep.rules[0].notes)


def test_if_sid_cycle_does_not_hang(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99540" level="3"><if_sid>99541</if_sid><match>a</match><description>a</description></rule>'
        '<rule id="99541" level="3"><if_sid>99540</if_sid><match>b</match><description>b</description></rule>',
        99540,
    )
    assert rule.approximations and any("cycle" in n for n in rule.approximations)


def test_parent_untranslated_element_propagates(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99550" level="0"><category>windows</category><description>p</description></rule>'
        '<rule id="99551" level="5"><if_sid>99550</if_sid><match>x</match>'
        "<description>c</description></rule>",
    )
    child = next(r for r in rep.rules if r.output_path and r.output_path.endswith("99551.spl"))
    assert child.fidelity == Fidelity.APPROXIMATE
    assert any("parent rule 99550" in n and "<category>" in n for n in child.notes)


# ---------------------------------------------------------------------------
# <var> expansion
# ---------------------------------------------------------------------------
def test_var_expansion_in_match_and_frequency(tmp_path: Path) -> None:
    src = tmp_path / "vars.xml"
    src.write_text(
        '<var name="BAD_WORDS">failure|denied</var>\n<var name="X_FREQ">8</var>\n'
        '<group name="t,">'
        '<rule id="99560" level="2"><match>$BAD_WORDS</match><description>a</description></rule>'
        '<rule id="99561" level="10" frequency="$X_FREQ" timeframe="60">'
        "<if_matched_sid>99560</if_matched_sid><description>b</description></rule>"
        "</group>",
        encoding="utf-8",
    )
    rules = WazuhParser().parse(src).rules
    a = next(r for r in rules if r.source_meta["rule_id"] == 99560)
    assert _sel_terms(a) == [[("full_log", ["failure", "denied"])]]
    b = next(r for r in rules if r.source_meta["rule_id"] == 99561)
    assert b.correlation is not None and b.correlation.condition_count == 8


def test_os_match_end_anchor_not_treated_as_var(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99570" level="3"><match>closed$</match><description>a</description></rule>',
        99570,
    )
    assert _sel_terms(rule) == [[("full_log", ["closed"])]]
    assert rule.detection.selections["selection"].matches[0].modifiers == [Modifier.ENDSWITH]


# ---------------------------------------------------------------------------
# Static decoded fields + program_name keep exact anchors
# ---------------------------------------------------------------------------
def test_static_fields_and_program_name(tmp_path: Path) -> None:
    rule = _rule(
        tmp_path,
        '<rule id="99580" level="5"><program_name>^sshd</program_name>'
        "<id>^4625$</id><status>failure|denied</status><url>.php$</url>"
        "<description>t</description></rule>",
        99580,
    )
    terms = {
        m.field: (m.modifiers, list(m.values))
        for m in rule.detection.selections["selection"].matches
    }
    assert terms["predecoder.program_name"] == ([Modifier.STARTSWITH], ["sshd"])
    assert terms["id"] == ([Modifier.EQUALS], ["4625"])
    assert terms["status"] == ([Modifier.CONTAINS], ["failure", "denied"])
    assert terms["url"] == ([Modifier.ENDSWITH], [".php"])
    assert rule.approximations == []


def test_wazuh_json_mapping_prefixes(tmp_path: Path) -> None:
    from rule_translator.mapping import apply_mapping, load_mapping

    rule = _rule(
        tmp_path,
        '<rule id="99590" level="5" frequency="4" timeframe="60">'
        '<if_matched_sid>99591</if_matched_sid><same_source_ip/>'
        "<description>t</description></rule>"
        '<rule id="99591" level="3"><field name="win.system.eventID">^4625$</field>'
        "<status>failure</status><description>p</description></rule>",
        99590,
    )
    fm = load_mapping(Path(__file__).parent.parent / "mappings" / "wazuh_json.yml")
    mapped, unmapped = apply_mapping(rule, fm)
    fields = [m.field for m in mapped.detection.selections["selection"].matches]
    assert "data.win.system.eventID" in fields and "data.status" in fields
    assert mapped.correlation is not None and mapped.correlation.group_by == ["data.srcip"]
    assert unmapped == []


def test_trailing_space_in_match_is_kept(tmp_path: Path) -> None:
    # Oracle (wazuh-logtest 4.14.6): <match>zzqq </match> fires on
    # "test: zzqq yes" but not on "test: zzqq".
    rule = _rule(
        tmp_path,
        '<rule id="99600" level="5"><match>zzqq </match><description>t</description></rule>',
        99600,
    )
    assert _sel_terms(rule) == [[("full_log", ["zzqq "])]]


# ---------------------------------------------------------------------------
# --exclusive: Wazuh one-rule-per-event attribution
# ---------------------------------------------------------------------------
# Lab shape (sshd, Wazuh 4.14.6): 5700 root, children in file order 5710
# ("invalid user") then 5716 ("Failed"); 5760 is a child of 5716. Wazuh
# attributed "Failed password for invalid user" to 5710 and "Failed
# password for root" to 5760; 5716 got nothing.
_SSHD_TREE = (
    '<rule id="99700" level="0"><decoded_as>sshd</decoded_as><description>root</description></rule>'
    '<rule id="99710" level="5"><if_sid>99700</if_sid><match>illegal user|invalid user</match>'
    "<description>5710</description></rule>"
    '<rule id="99716" level="5"><if_sid>99700</if_sid><match>Failed|error: PAM: Authentication</match>'
    "<description>5716</description></rule>"
    '<rule id="99760" level="5"><if_sid>99700,99716</if_sid>'
    "<match>Failed password|Failed keyboard</match><description>5760</description></rule>"
)


def _exclusive_rule(tmp_path: Path, rule_id: int):
    parser = WazuhParser(exclusive=True)
    path = _write(tmp_path, _SSHD_TREE)
    parser.prepare([path])
    return next(r for r in parser.parse(path).rules if r.source_meta["rule_id"] == rule_id)


def _eval(rule, event: dict) -> bool:
    """Tiny evaluator for the IR condition, enough for these tests."""
    import re as _re

    def match(m) -> bool:
        val = event
        for part in m.field.split("."):
            val = val.get(part, {}) if isinstance(val, dict) else {}
        val = val if isinstance(val, str) else ""
        hit = False
        for v in m.values:
            if Modifier.CONTAINS in m.modifiers:
                hit |= str(v).lower() in val.lower()
            elif Modifier.EQUALS in m.modifiers:
                hit |= str(v).lower() == val.lower()
            elif Modifier.RE in m.modifiers:
                hit |= _re.search(str(v), val) is not None
        return hit != m.negated

    env = {n: all(match(m) for m in s.matches) for n, s in rule.detection.selections.items()}
    expr = _re.sub(r"[A-Za-z_][A-Za-z0-9_]*", lambda t: t.group(0) if t.group(0) in
                   ("and", "or", "not") else str(env[t.group(0)]), rule.detection.condition)
    return bool(eval(expr, {"__builtins__": {}}, {}))


_INVALID = {"decoder": {"name": "sshd"}, "full_log": "sshd[1]: Failed password for invalid user x"}
_ROOT = {"decoder": {"name": "sshd"}, "full_log": "sshd[1]: Failed password for root"}
_PAM = {"decoder": {"name": "sshd"}, "full_log": "sshd[1]: error: PAM: Authentication failure"}


def test_exclusive_attribution_matches_wazuh(tmp_path: Path) -> None:
    r5710 = _exclusive_rule(tmp_path, 99710)
    r5716 = _exclusive_rule(tmp_path, 99716)
    r5760 = _exclusive_rule(tmp_path, 99760)
    owner = {
        "invalid": [r.source_meta["rule_id"] for r in (r5710, r5716, r5760) if _eval(r, _INVALID)],
        "root": [r.source_meta["rule_id"] for r in (r5710, r5716, r5760) if _eval(r, _ROOT)],
        "pam": [r.source_meta["rule_id"] for r in (r5710, r5716, r5760) if _eval(r, _PAM)],
    }
    assert owner == {"invalid": [99710], "root": [99760], "pam": [99716]}


def test_independent_mode_unchanged(tmp_path: Path) -> None:
    parser = WazuhParser()
    path = _write(tmp_path, _SSHD_TREE)
    parser.prepare([path])
    r5716 = next(r for r in parser.parse(path).rules if r.source_meta["rule_id"] == 99716)
    assert _eval(r5716, _INVALID) and _eval(r5716, _ROOT) and _eval(r5716, _PAM)


def test_exclusive_skips_stateful_children_with_note(tmp_path: Path) -> None:
    parser = WazuhParser(exclusive=True)
    path = _write(
        tmp_path,
        '<rule id="99800" level="5"><match>Failed</match><description>p</description></rule>'
        '<rule id="99801" level="10" frequency="5" timeframe="60">'
        "<if_matched_sid>99800</if_matched_sid><description>c</description></rule>",
    )
    parser.prepare([path])
    p = next(r for r in parser.parse(path).rules if r.source_meta["rule_id"] == 99800)
    assert p.detection.condition == "selection"
    assert any("99801 is stateful" in n for n in p.approximations)


def test_cli_exclusive_flag(tmp_path: Path) -> None:
    rep = convert_path(_write(tmp_path, _SSHD_TREE), tmp_path / "out", "wazuh", "splunk",
                       exclusive=True)
    spl = Path(next(r.output_path for r in rep.rules if r.output_path.endswith("99716.spl"))).read_text()
    assert "NOT" in spl and "invalid user" in spl and "Failed password" in spl
    assert any("exclusive mode" in w for w in rep.global_warnings)


def test_exclusive_rejected_for_other_sources(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    import pytest

    sigma = Path(__file__).parent / "fixtures" / "sigma" / "simple_process_create.yml"
    with pytest.raises(ValueError, match="not supported"):
        convert_path(sigma, tmp_path / "out", "sigma", "splunk", exclusive=True)


# ---------------------------------------------------------------------------
# Native | where mode + regex validation + fidelity never raised
# ---------------------------------------------------------------------------
def _ir_rule(condition: str, selections: dict):
    from rule_translator.ir import Detection, FieldMatch, LogSource, Rule, Selection

    return Rule(
        id="5b2b6d36-9d9f-4b3b-9a3e-0c8a7d4f2a11", title="t", source_format="wazuh",
        logsource=LogSource(product="linux"),
        detection=Detection(
            condition=condition,
            selections={
                n: Selection(name=n, matches=[FieldMatch(**m) for m in ms])
                for n, ms in selections.items()
            },
        ),
    )


def test_native_where_mode_for_regex_in_or() -> None:
    rule = _ir_rule(
        "a or (b and not c)",
        {
            "a": [{"field": "full_log", "modifiers": [Modifier.RE], "values": ["user \\S+ from"]}],
            "b": [{"field": "decoder.name", "modifiers": [Modifier.EQUALS], "values": ["sshd"]}],
            "c": [{"field": "data.srcip", "modifiers": [Modifier.CIDR], "values": ["10.0.0.0/8"]}],
        },
    )
    spl = SplunkNativeEmitter().emit(rule).output
    assert spl.startswith("*\n| where ")
    assert 'match(coalesce(full_log, ""), "user \\\\S+ from")' in spl
    assert "match(coalesce('decoder.name', \"\"), \"(?i)^sshd$\")" in spl
    assert 'NOT cidrmatch("10.0.0.0/8", coalesce(\'data.srcip\', ""))' in spl


def test_invalid_pcre_is_unsupported_not_approximate() -> None:
    # OS_Regex '\p' (punctuation class) is not valid PCRE.
    rule = _ir_rule(
        "s",
        {"s": [{"field": "full_log", "modifiers": [Modifier.RE], "values": ["ID:\\s+\\p*S-1"]}]},
    )
    for emitter in (SplunkNativeEmitter(), SplunkEmitter()):
        res = emitter.emit(rule)
        assert res.fidelity == Fidelity.UNSUPPORTED
        assert res.output == ""
