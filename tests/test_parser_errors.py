"""Parser error paths — malformed input should degrade gracefully, not crash."""
from __future__ import annotations

from pathlib import Path

import pytest

from rule_translator.parsers.sigma.parser import SigmaParser
from rule_translator.parsers.wazuh.parser import WazuhParser
from rule_translator.parsers.wazuh.xml_loader import load_wazuh_xml


def test_wazuh_malformed_xml(tmp_path: Path) -> None:
    path = tmp_path / "bad.xml"
    path.write_text("<group><rule id='1' level='1'><match>unclosed")
    with pytest.raises(ValueError, match="malformed XML"):
        load_wazuh_xml(path)


def test_wazuh_rule_without_id_recorded_as_warning(tmp_path: Path) -> None:
    path = tmp_path / "no_id.xml"
    path.write_text(
        "<group name='t'><rule level='3'><match>x</match>"
        "<description>d</description></rule>"
        "<rule id='2' level='3'><match>y</match><description>ok</description></rule>"
        "</group>"
    )
    result = WazuhParser().parse(path)
    # One good rule survives; bad one recorded in warnings.
    assert len(result.rules) == 1
    assert result.rules[0].source_meta["rule_id"] == 2
    assert any("missing id" in w for w in result.warnings)


def test_sigma_empty_yaml_is_empty_result(tmp_path: Path) -> None:
    path = tmp_path / "empty.yml"
    path.write_text("")
    result = SigmaParser().parse(path)
    assert result.rules == []
    assert result.warnings == []


def test_sigma_malformed_yaml_warning(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text("title: broken\n  bad indent: [unclosed")
    result = SigmaParser().parse(path)
    assert result.rules == []
    assert any("YAML parse error" in w for w in result.warnings)


def test_sigma_unknown_correlation_type_warning(tmp_path: Path) -> None:
    path = tmp_path / "bad_corr.yml"
    path.write_text(
        "title: inner\nname: inner\nid: 11111111-1111-1111-1111-111111111111\n"
        "logsource:\n  product: x\n"
        "detection:\n  s:\n    a: 1\n  condition: s\n"
        "---\n"
        "title: outer\nid: 22222222-2222-2222-2222-222222222222\n"
        "correlation:\n  type: absurdity\n  rules: [inner]\n  timespan: 1m\n"
    )
    result = SigmaParser().parse(path)
    # Inner parses fine; outer recorded as warning.
    assert any("absurdity" in w for w in result.warnings)


def test_sigma_correlation_unresolved_ref(tmp_path: Path) -> None:
    path = tmp_path / "unresolved.yml"
    path.write_text(
        "title: outer\nid: 33333333-3333-3333-3333-333333333333\n"
        "correlation:\n  type: event_count\n  rules: [does_not_exist]\n"
        "  timespan: 1m\n  condition:\n    gte: 3\n"
    )
    result = SigmaParser().parse(path)
    assert len(result.rules) == 1  # correlation still emitted
    assert any("unknown rule" in w for w in result.warnings)
