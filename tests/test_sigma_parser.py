"""Sigma parser tests."""
from __future__ import annotations

from pathlib import Path

from rule_translator.ir import CorrelationType, Modifier
from rule_translator.parsers.sigma.parser import SigmaParser

FIXTURES = Path(__file__).parent / "fixtures" / "sigma"


def test_simple_rule() -> None:
    result = SigmaParser().parse(FIXTURES / "simple_process_create.yml")
    assert len(result.rules) == 1
    rule = result.rules[0]
    assert rule.title.startswith("Suspicious powershell")
    assert rule.logsource.product == "windows"
    assert rule.logsource.category == "process_creation"
    assert "attack.t1059.001" in rule.tags
    assert rule.detection.condition == "selection_image and selection_user"
    # selection_image has Image|endswith
    img = rule.detection.selections["selection_image"].matches[0]
    assert img.field == "Image"
    assert Modifier.ENDSWITH in img.modifiers


def test_correlation_parse() -> None:
    result = SigmaParser().parse(FIXTURES / "correlation_bruteforce.yml")
    assert len(result.rules) == 2
    corr_rule = next(r for r in result.rules if r.correlation is not None)
    assert corr_rule.correlation is not None
    assert corr_rule.correlation.type == CorrelationType.EVENT_COUNT
    assert corr_rule.correlation.condition_count == 5
    assert corr_rule.correlation.group_by == ["src_ip"]
    # Inner selections must be inlined from the referenced base rule.
    fields = [m.field for m in corr_rule.detection.selections["selection"].matches]
    assert "full_log" in fields


def test_wazuh_to_sigma_roundtrip(wazuh_fixtures_dir: Path, tmp_path: Path) -> None:
    """Emit Sigma from a Wazuh rule, then re-parse it and compare key fields."""
    from rule_translator.emitters.sigma.emitter import SigmaEmitter
    from rule_translator.parsers.wazuh.parser import WazuhParser

    wazuh_rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    corr_rule_wazuh = next(r for r in wazuh_rules if r.source_meta["rule_id"] == 99002)

    sigma_yaml = SigmaEmitter().emit(corr_rule_wazuh).output
    yml_path = tmp_path / "rt.yml"
    yml_path.write_text(sigma_yaml, encoding="utf-8")

    reparsed = SigmaParser().parse(yml_path)
    # Must round-trip: base + correlation.
    assert len(reparsed.rules) == 2
    corr_rule_back = next(r for r in reparsed.rules if r.correlation is not None)
    assert corr_rule_back.correlation is not None
    assert corr_rule_back.correlation.type == CorrelationType.EVENT_COUNT
    assert corr_rule_back.correlation.condition_count == 5
    assert corr_rule_back.correlation.group_by == ["src_ip"]
