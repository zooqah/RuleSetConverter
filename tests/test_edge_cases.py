"""Grab-bag of edge cases spanning pipeline, mapping, verify, CLI, emitters."""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rule_translator.cli import app
from rule_translator.emitters.elastic.native_eql import NativeEQLEmitter
from rule_translator.emitters.splunk.native import SplunkNativeEmitter
from rule_translator.emitters.splunk.savedsearches import SplunkSavedsearchesEmitter
from rule_translator.ir import (
    Correlation,
    CorrelationType,
    Detection,
    FieldMatch,
    Fidelity,
    Level,
    LogSource,
    Modifier,
    Rule,
    RuleRef,
    Selection,
    Status,
)
from rule_translator.mapping import apply_mapping, load_mapping
from rule_translator.parsers.sigma.parser import SigmaParser
from rule_translator.parsers.wazuh.parser import WazuhParser
from rule_translator.pipeline import convert_path
from rule_translator.registry import get_emitter, get_parser
from rule_translator.verify.sigma_eval import SigmaEvalError, evaluate

RUNNER = CliRunner()
REPO_ROOT = Path(__file__).parent.parent


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
def test_unknown_format_name() -> None:
    with pytest.raises(KeyError, match="splunk"):
        get_emitter("nonexistent")
    with pytest.raises(KeyError, match="wazuh"):
        get_parser("nonexistent")


# ---------------------------------------------------------------------------
# Pipeline resilience
# ---------------------------------------------------------------------------
def test_empty_directory(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "out"
    report = convert_path(empty, out, "wazuh", "sigma")
    assert report.rules == []
    assert any("no files matched" in w for w in report.global_warnings)


def test_mixed_valid_invalid_files(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "ok.xml").write_bytes((wazuh_fixtures_dir / "sysmon_process_create.xml").read_bytes())
    (src / "broken.xml").write_text("<group><rule id='x unclosed")
    out = tmp_path / "out"
    report = convert_path(src, out, "wazuh", "sigma")
    # Good file emits one rule; broken file records a parse-error report entry.
    fidelities = {r.fidelity for r in report.rules}
    assert Fidelity.UNSUPPORTED in fidelities  # the broken one
    assert any(r.error and "parse" in r.error.lower() for r in report.rules)
    assert any(r.fidelity == Fidelity.EXACT for r in report.rules)


def test_report_summary_counts(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    report = convert_path(wazuh_fixtures_dir, out, "wazuh", "sigma")
    s = report.summary()
    assert s["total"] == len(report.rules)
    assert sum(v for k, v in s.items() if k != "total") == s["total"]


# ---------------------------------------------------------------------------
# Round-trip Wazuh → Sigma → IR → Splunk
# ---------------------------------------------------------------------------
def test_wazuh_sigma_splunk_chain(wazuh_fixtures_dir: Path, tmp_path: Path) -> None:
    from rule_translator.emitters.sigma.emitter import SigmaEmitter
    from rule_translator.emitters.splunk.pysigma_backend import SplunkEmitter

    wazuh_rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sysmon_process_create.xml").rules
    )
    sigma_text = SigmaEmitter().emit(wazuh_rule).output
    yml_path = tmp_path / "rt.yml"
    yml_path.write_text(sigma_text, encoding="utf-8")

    parsed = SigmaParser().parse(yml_path).rules[0]
    result = SplunkEmitter().emit(parsed)
    # With the multi-regex pySigma-backend workaround, we always get
    # SOME SPL (either backend's output or the native fallback).
    assert result.output, f"expected SPL output; notes={result.notes}"
    assert "powershell" in result.output.lower()


# ---------------------------------------------------------------------------
# Mapping edge cases
# ---------------------------------------------------------------------------
def test_mapping_missing_extends(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text(
        "name: bad\nversion: 1\nsource: s\ntarget: t\n"
        "extends: [nonexistent.yml]\n"
    )
    with pytest.raises(FileNotFoundError):
        load_mapping(path)


def test_mapping_invalid_yaml_root(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text("- just\n- a\n- list\n")
    with pytest.raises(ValueError, match="did not parse"):
        load_mapping(path)


def test_mapping_on_sigma_source(tmp_path: Path) -> None:
    sigma_src = REPO_ROOT / "tests" / "fixtures" / "sigma" / "simple_process_create.yml"
    rule = SigmaParser().parse(sigma_src).rules[0]
    fm = load_mapping(REPO_ROOT / "mappings" / "wazuh_to_cim.yml")
    # Sigma field names (Image, User) aren't in our wazuh→cim map;
    # should pass through and show up as unmapped.
    mapped, unmapped = apply_mapping(rule, fm)
    assert "Image" in unmapped
    assert "User" in unmapped
    # Fields are unchanged since pass-through.
    all_fields = [
        m.field for s in mapped.detection.selections.values() for m in s.matches
    ]
    assert "Image" in all_fields


# ---------------------------------------------------------------------------
# CLI error paths
# ---------------------------------------------------------------------------
def test_cli_verify_fail_exits_1(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    from rule_translator.emitters.sigma.emitter import SigmaEmitter

    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
        if r.source_meta["rule_id"] == 99002
    )
    sigma = tmp_path / "rule.yml"
    sigma.write_text(SigmaEmitter().emit(rule).output, encoding="utf-8")

    # Lie about expected hits.
    wrong_expected = tmp_path / "expected.json"
    wrong_expected.write_text('{"fires_on_indices":[99]}', encoding="utf-8")

    result = RUNNER.invoke(
        app,
        [
            "verify",
            str(sigma),
            str(wazuh_fixtures_dir / "sshd_bruteforce" / "events.jsonl"),
            str(wrong_expected),
        ],
    )
    assert result.exit_code == 1


def test_cli_unknown_target() -> None:
    result = RUNNER.invoke(
        app, ["convert", str(REPO_ROOT / "tests" / "fixtures" / "wazuh"), "--to", "frobnitz"]
    )
    assert result.exit_code != 0


def test_cli_convert_sigma_to_elastic(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = RUNNER.invoke(
        app,
        [
            "convert",
            str(REPO_ROOT / "tests" / "fixtures" / "sigma" / "simple_process_create.yml"),
            "--from", "sigma",
            "--to", "elastic",
            "-o", str(out),
        ],
    )
    assert result.exit_code == 0, result.stdout
    files = list(out.iterdir())
    assert any(f.suffix == ".kql" for f in files)


def test_cli_savedsearches_with_mapping(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    result = RUNNER.invoke(
        app,
        [
            "convert",
            str(wazuh_fixtures_dir / "sshd_bruteforce.xml"),
            "--from", "wazuh",
            "--to", "splunk-savedsearches",
            "--map", str(REPO_ROOT / "mappings" / "wazuh_to_cim.yml"),
            "-o", str(out),
            "--report", str(out / "report.json"),
        ],
    )
    assert result.exit_code == 0, result.stdout
    conf = out / "savedsearches.conf"
    assert conf.exists()
    body = conf.read_text(encoding="utf-8")
    # CIM-mapped field `src` should appear (from same_source_ip -> src_ip -> src).
    assert "src" in body
    # Report JSON exists.
    report_doc = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report_doc["mapping_applied"] is True


# ---------------------------------------------------------------------------
# Verify evaluator edges
# ---------------------------------------------------------------------------
def test_verify_iso8601_time() -> None:
    sigma = """
title: t
id: 00000000-0000-0000-0000-000000000000
logsource: {product: linux}
detection:
  selection:
    message|contains: boom
  condition: selection
level: low
"""
    events = [
        {"_time": "2026-01-01T00:00:00Z", "message": "nope"},
        {"_time": "2026-01-01T00:00:01Z", "message": "boom!"},
    ]
    assert evaluate(sigma, events) == [1]


def test_verify_missing_time_raises() -> None:
    """Correlation needs _time; a base event lacking it must raise."""
    sigma = """
title: b
name: b
id: 00000000-0000-0000-0000-000000000001
logsource: {}
detection:
  s:
    a: 1
  condition: s
level: low
---
title: c
id: 00000000-0000-0000-0000-000000000002
correlation:
  type: event_count
  rules: [b]
  timespan: 10s
  condition: {gte: 2}
level: medium
"""
    with pytest.raises(SigmaEvalError, match="_time"):
        evaluate(sigma, [{"a": 1}])  # matches base but no _time


def test_verify_unknown_modifier_raises() -> None:
    sigma = "title: t\nid: 00000000-0000-0000-0000-000000000000\nlogsource: {}\ndetection: {s: {a|absurd: 1}, condition: s}\nlevel: low\n"
    with pytest.raises(SigmaEvalError, match="unknown modifier"):
        evaluate(sigma, [{"_time": 1, "a": 1}])


def test_verify_nested_field_lookup() -> None:
    sigma = """
title: nested
id: 00000000-0000-0000-0000-000000000000
logsource: {}
detection:
  s:
    data.win.eventdata.image|endswith: \\\\powershell.exe
  condition: s
level: low
"""
    events = [
        {"_time": 1, "data": {"win": {"eventdata": {"image": "C:\\\\x\\\\notepad.exe"}}}},
        {"_time": 2, "data": {"win": {"eventdata": {"image": "C:\\\\x\\\\powershell.exe"}}}},
    ]
    assert evaluate(sigma, events) == [1]


def test_verify_value_count_correlation() -> None:
    sigma = """
title: base
name: base_rule
id: 00000000-0000-0000-0000-000000000001
logsource: {}
detection:
  s:
    hit|contains: y
  condition: s
level: low
---
title: val-count
id: 00000000-0000-0000-0000-000000000002
correlation:
  type: value_count
  rules: [base_rule]
  group-by: [src]
  timespan: 10s
  condition:
    field: url
    gte: 3
level: medium
"""
    events = [
        {"_time": 1, "hit": "y", "url": "/a", "src": "x"},
        {"_time": 2, "hit": "y", "url": "/b", "src": "x"},
        {"_time": 3, "hit": "y", "url": "/c", "src": "x"},  # 3 distinct urls → fire
        {"_time": 4, "hit": "y", "url": "/a", "src": "x"},  # dc still 3 → fire
        {"_time": 20, "hit": "y", "url": "/a", "src": "x"},  # window reset, dc=1
    ]
    actual = evaluate(sigma, events)
    assert actual == [2, 3]


# ---------------------------------------------------------------------------
# Native emitters — additional shapes
# ---------------------------------------------------------------------------
def _simple_rule(correlation: Correlation | None = None) -> Rule:
    return Rule(
        id="e" * 36,
        title="t",
        level=Level.MEDIUM,
        status=Status.EXPERIMENTAL,
        logsource=LogSource(product="linux"),
        detection=Detection(
            selections={
                "selection": Selection(
                    name="selection",
                    matches=[
                        FieldMatch(field="message", modifiers=[Modifier.CONTAINS], values=["B"])
                    ],
                )
            },
            condition="selection",
        ),
        correlation=correlation,
        source_format="synthetic",
    )


def test_eql_sample_unordered_temporal() -> None:
    rule = _simple_rule(
        Correlation(
            type=CorrelationType.TEMPORAL,
            rules=[RuleRef(name="A"), RuleRef(name="B")],
            group_by=["user"],
            timeframe=timedelta(minutes=5),
        )
    )
    result = NativeEQLEmitter(related_predicates={"A": 'message : "*A*"'}).emit(rule)
    assert result.fidelity == Fidelity.EXACT
    assert result.output.startswith("sample by user with maxspan=300s")


def test_eql_value_count_threshold_comment() -> None:
    rule = _simple_rule(
        Correlation(
            type=CorrelationType.VALUE_COUNT,
            rules=[],
            group_by=["src"],
            timeframe=timedelta(seconds=60),
            condition_op="gte",
            condition_count=10,
            condition_field="url",
        )
    )
    result = NativeEQLEmitter().emit(rule)
    assert result.fidelity == Fidelity.APPROXIMATE
    assert "threshold.cardinality" in result.output
    assert "value: 10" in result.output


def test_splunk_native_temporal_ordered_four_steps() -> None:
    rule = _simple_rule(
        Correlation(
            type=CorrelationType.TEMPORAL_ORDERED,
            rules=[RuleRef(name="A"), RuleRef(name="B"), RuleRef(name="C"), RuleRef(name="D")],
            group_by=["user"],
            timeframe=timedelta(minutes=10),
        )
    )
    emitter = SplunkNativeEmitter(
        related_predicates={
            "A": 'message="*A*"',
            "B": 'message="*B*"',
            "C": 'message="*C*"',
            # D = base_search
        }
    )
    result = emitter.emit(rule)
    assert result.fidelity == Fidelity.EXACT
    # 3 preceding-step streamstats (for A, B, C); final step 4.
    assert result.output.count("streamstats count(eval(_rt_step=") == 3
    assert "_rt_step=4" in result.output


# ---------------------------------------------------------------------------
# Savedsearches — correlation + Sigma-source + unsupported paths
# ---------------------------------------------------------------------------
def test_savedsearches_from_sigma_source(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = RUNNER.invoke(
        app,
        [
            "convert",
            str(REPO_ROOT / "tests" / "fixtures" / "sigma" / "simple_process_create.yml"),
            "--from", "sigma",
            "--to", "splunk-savedsearches",
            "-o", str(out),
        ],
    )
    assert result.exit_code == 0, result.stdout
    conf = (out / "savedsearches.conf").read_text(encoding="utf-8")
    assert "[ruletr -" in conf
    assert "ruletr.rule_id = " in conf


def test_savedsearches_unsupported_stanza_disabled() -> None:
    """When inner SPL emission fails / returns empty, savedsearches
    writes a disabled stanza with UNSUPPORTED note — not a broken
    `search=` line."""
    rule = _simple_rule(
        Correlation(
            type=CorrelationType.TEMPORAL_ORDERED,  # unsupported without predicates
            rules=[RuleRef(name="X"), RuleRef(name="Y")],
            group_by=[],
            timeframe=timedelta(seconds=60),
        )
    )
    # Force the emitter to go through its UNSUPPORTED path by using the
    # pySigma backend (will fail on temporal_ordered) and have no
    # related_predicates on the native fallback.
    result = SplunkSavedsearchesEmitter().emit(rule)
    text = result.output
    assert "disabled = 1" in text
    # Either the pySigma path produced something OR the native path
    # produced UNSUPPORTED. Either way the stanza must not contain
    # an empty or stub `search = ` line.
    if result.fidelity == Fidelity.UNSUPPORTED:
        assert "search = " not in text
        assert "UNSUPPORTED" in text
