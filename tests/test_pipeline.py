"""End-to-end pipeline test (parser → native Splunk)."""
from __future__ import annotations

from pathlib import Path

from rule_translator.ir import Fidelity
from rule_translator.pipeline import convert_path


def test_convert_dir_native_splunk(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    report = convert_path(
        input_path=wazuh_fixtures_dir,
        output_dir=out,
        source="wazuh",
        target="splunk-native",
    )
    assert report.rules, "no rules emitted"
    # No mapping was given → global warning present.
    assert any("no field mapping" in w for w in report.global_warnings)

    # Every rule should have produced an output file or an error.
    for r in report.rules:
        if r.error is None:
            assert r.output_path and Path(r.output_path).exists()

    summary = report.summary()
    assert summary["total"] == len(report.rules)


def test_convert_single_file_sigma(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    report = convert_path(
        input_path=wazuh_fixtures_dir / "sysmon_process_create.xml",
        output_dir=out,
        source="wazuh",
        target="sigma",
    )
    assert len(report.rules) == 1
    rule = report.rules[0]
    assert rule.fidelity == Fidelity.EXACT
    assert Path(rule.output_path).read_text().startswith("title:")
