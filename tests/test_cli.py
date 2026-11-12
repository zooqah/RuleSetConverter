"""CLI smoke tests via Typer's runner."""
from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from rule_translator.cli import app

_runner = CliRunner()


def test_list_formats() -> None:
    result = _runner.invoke(app, ["list", "formats"])
    assert result.exit_code == 0
    assert "wazuh" in result.stdout
    assert "sigma" in result.stdout
    assert "splunk" in result.stdout


def test_convert_sigma(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    result = _runner.invoke(
        app,
        [
            "convert",
            str(wazuh_fixtures_dir / "sysmon_process_create.xml"),
            "--from", "wazuh",
            "--to", "sigma",
            "-o", str(out),
        ],
    )
    assert result.exit_code == 0, result.stdout
    assert list(out.iterdir()), "no output files produced"


def test_verify_cmd(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    # Build the Sigma YAML then verify.
    from rule_translator.emitters.sigma.emitter import SigmaEmitter
    from rule_translator.parsers.wazuh.parser import WazuhParser

    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
        if r.source_meta["rule_id"] == 99002
    )
    sigma_path = tmp_path / "rule.yml"
    sigma_path.write_text(SigmaEmitter().emit(rule).output, encoding="utf-8")

    result = _runner.invoke(
        app,
        [
            "verify",
            str(sigma_path),
            str(wazuh_fixtures_dir / "sshd_bruteforce" / "events.jsonl"),
            str(wazuh_fixtures_dir / "sshd_bruteforce" / "expected.json"),
        ],
    )
    assert result.exit_code == 0, result.stdout
    assert "PASS" in result.stdout
