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
    # Like sshd 5700: decoder-only root rule, nothing translatable.
    rep = _report(
        tmp_path,
        '<rule id="99430" level="0" noalert="1"><decoded_as>sshd</decoded_as>'
        "<description>t</description></rule>",
    )
    assert rep.rules[0].fidelity == Fidelity.UNSUPPORTED


def test_dropped_element_caps_to_approximate(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99431" level="5"><program_name>sshd</program_name>'
        "<match>Failed</match><description>t</description></rule>",
    )
    r = rep.rules[0]
    assert r.fidelity == Fidelity.APPROXIMATE
    assert any("<program_name>" in n for n in r.notes)


def test_if_sid_child_is_approximate(tmp_path: Path) -> None:
    rep = _report(
        tmp_path,
        '<rule id="99432" level="3"><match>x</match><description>p</description></rule>'
        '<rule id="99433" level="5"><if_sid>99432</if_sid><match>y</match>'
        "<description>c</description></rule>",
    )
    child = next(r for r in rep.rules if r.output_path and r.output_path.endswith("99433.spl"))
    assert child.fidelity == Fidelity.APPROXIMATE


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
