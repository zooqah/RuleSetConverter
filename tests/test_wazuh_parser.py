"""Wazuh parser tests."""
from __future__ import annotations

from pathlib import Path

from rule_translator.ir import CorrelationType
from rule_translator.parsers.wazuh.parser import WazuhParser


def _parse(path: Path):
    return WazuhParser().parse(path)


def test_sshd_bruteforce(wazuh_fixtures_dir: Path) -> None:
    r = _parse(wazuh_fixtures_dir / "sshd_bruteforce.xml")
    assert not any("unresolved" in w for w in r.warnings)
    assert len(r.rules) == 2

    parent = next(x for x in r.rules if x.source_meta["rule_id"] == 99001)
    assert parent.correlation is None
    parent_terms = [(m.field, m.values) for m in parent.detection.selections["selection"].matches]
    assert ("decoder.name", ["sshd"]) in parent_terms
    assert ("full_log", ["Failed password"]) in parent_terms

    child = next(x for x in r.rules if x.source_meta["rule_id"] == 99002)
    assert child.correlation is not None
    assert child.correlation.type == CorrelationType.EVENT_COUNT
    assert child.correlation.condition_count == 5
    assert child.correlation.group_by == ["src_ip"]
    # Parent matches must be inlined into the child's selection.
    assert any(
        "Failed password" in m.values
        for m in child.detection.selections["selection"].matches
    )


def test_sysmon_fields(wazuh_fixtures_dir: Path) -> None:
    r = _parse(wazuh_fixtures_dir / "sysmon_process_create.xml")
    assert len(r.rules) == 1
    rule = r.rules[0]
    fields = [m.field for m in rule.detection.selections["selection"].matches]
    assert "win.system.providerName" in fields
    assert "win.eventdata.image" in fields
    assert rule.logsource.service == "sysmon"


def test_if_sid_chain_does_not_build_correlation(wazuh_fixtures_dir: Path) -> None:
    r = _parse(wazuh_fixtures_dir / "if_sid_chain.xml")
    child = next(x for x in r.rules if x.source_meta["rule_id"] == 99101)
    assert child.correlation is None  # pure dependency, not correlation
    wz = child.wazuh()
    assert wz is not None and 99100 in wz.if_sid


def test_if_matched_sid_temporal(wazuh_fixtures_dir: Path) -> None:
    r = _parse(wazuh_fixtures_dir / "if_matched_sid_temporal.xml")
    child = next(x for x in r.rules if x.source_meta["rule_id"] == 99201)
    assert child.correlation is not None
    assert child.correlation.type == CorrelationType.TEMPORAL
    assert child.correlation.timeframe.total_seconds() == 60


def test_unresolved_if_sid_is_reported(wazuh_fixtures_dir: Path) -> None:
    r = _parse(wazuh_fixtures_dir / "unresolved_if_sid.xml")
    assert r.rules
    rule = r.rules[0]
    wz = rule.wazuh()
    assert wz is not None
    assert 12345 in wz.unresolved_refs
    assert any("unresolved" in w for w in r.warnings)
