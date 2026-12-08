"""Field-mapping tests: composition, override, unmapped-field reporting."""
from __future__ import annotations

from pathlib import Path

import pytest

from rule_translator.ir import FieldMatch, Modifier
from rule_translator.mapping import apply_mapping, load_mapping
from rule_translator.parsers.wazuh.parser import WazuhParser

REPO_ROOT = Path(__file__).parent.parent
MAPPINGS = REPO_ROOT / "mappings"


def test_wazuh_to_ecs_load() -> None:
    fm = load_mapping(MAPPINGS / "wazuh_to_ecs.yml")
    assert fm.name == "wazuh_to_ecs"
    assert fm.resolve("srcip") == "source.ip"
    assert fm.resolve("win.eventdata.Image") == "process.executable"
    # Unknown field passes through.
    assert fm.resolve("something_unknown") == "something_unknown"


def test_wazuh_to_cim_extends_both_parents() -> None:
    fm = load_mapping(MAPPINGS / "wazuh_to_cim.yml")
    # Direct Wazuh override.
    assert fm.resolve("srcip") == "src"
    # Via chained wazuh→ecs→cim (no direct override): Windows eventdata
    # Image → process.executable → process_path.
    assert fm.resolve("win.eventdata.Image") == "process_path"
    # Group-by respects composition too.
    assert fm.resolve_group_by("src_ip") == "src"


def test_apply_mapping_on_wazuh_rule(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    rule = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    fm = load_mapping(MAPPINGS / "wazuh_to_cim.yml")
    mapped, unmapped = apply_mapping(rule, fm)

    # full_log should become _raw in the inner selection.
    fields = [m.field for m in mapped.detection.selections["selection"].matches]
    assert "_raw" in fields
    # Correlation group_by should have been rewritten to CIM 'src'.
    assert mapped.correlation is not None
    assert mapped.correlation.group_by == ["src"]
    # decoder.name (from <decoded_as>) has no CIM equivalent and is
    # reported as unmapped rather than silently dropped.
    assert unmapped == ["decoder.name"]


def test_apply_mapping_records_unmapped() -> None:
    # Build a tiny rule with a field the map doesn't know.
    from rule_translator.ir import (
        Detection,
        Level,
        LogSource,
        Rule,
        Selection,
        Status,
    )

    rule = Rule(
        id="x" * 36,
        title="t",
        level=Level.LOW,
        status=Status.EXPERIMENTAL,
        logsource=LogSource(product="linux"),
        detection=Detection(
            selections={
                "selection": Selection(
                    name="selection",
                    matches=[
                        FieldMatch(
                            field="my_custom_field",
                            modifiers=[Modifier.EQUALS],
                            values=["x"],
                        )
                    ],
                )
            },
            condition="selection",
        ),
        source_format="wazuh",
    )
    fm = load_mapping(MAPPINGS / "wazuh_to_cim.yml")
    _, unmapped = apply_mapping(rule, fm)
    assert "my_custom_field" in unmapped


def test_mapping_cycle_refused(tmp_path: Path) -> None:
    a = tmp_path / "a.yml"
    b = tmp_path / "b.yml"
    a.write_text("name: a\nversion: 1\nsource: s\ntarget: t\nextends: [b.yml]\n")
    b.write_text("name: b\nversion: 1\nsource: s\ntarget: t\nextends: [a.yml]\n")
    with pytest.raises(ValueError, match="cycle"):
        load_mapping(a)
