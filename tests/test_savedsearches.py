"""savedsearches.conf emitter tests."""
from __future__ import annotations

from pathlib import Path

from rule_translator.emitters.splunk.savedsearches import SplunkSavedsearchesEmitter
from rule_translator.ir import Fidelity
from rule_translator.parsers.wazuh.parser import WazuhParser
from rule_translator.pipeline import convert_path


def test_single_stanza_fields(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    rule = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    emitter = SplunkSavedsearchesEmitter()
    result = emitter.emit(rule)

    stanza = result.output
    assert stanza.startswith("[ruletr - sshd:")
    assert "search = " in stanza
    assert "enableSched = 1" in stanza
    assert "disabled = 1" in stanza
    assert f"ruletr.rule_id = {rule.id}" in stanza
    assert "ruletr.fidelity = " in stanza
    # Earliest should be derived from the 120s timeframe → at least 5m.
    assert "dispatch.earliest_time = -" in stanza
    # Newlines in the SPL must have been collapsed in the search line.
    search_line = next(l for l in stanza.splitlines() if l.startswith("search = "))
    assert "\n" not in search_line


def test_batch_combined_conf(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    report = convert_path(
        input_path=wazuh_fixtures_dir / "sshd_bruteforce.xml",
        output_dir=out,
        source="wazuh",
        target="splunk-savedsearches",
    )
    conf_path = out / "savedsearches.conf"
    assert conf_path.exists()
    contents = conf_path.read_text(encoding="utf-8")
    assert contents.startswith("# savedsearches.conf")
    # Both rules (parent + correlation) must be present.
    assert "sshd: failed password" in contents.lower()
    assert "brute force" in contents.lower()
    # Combined-output emitters do not write per-rule main files.
    non_sigma = [p for p in out.iterdir() if p.suffix == ".conf" and p.name != "savedsearches.conf"]
    assert non_sigma == []
    # Sidecar sigma files exist.
    sigma_sidecars = list(out.glob("*.sigma.yml"))
    assert sigma_sidecars
    # Fidelity should not be UNSUPPORTED for these fixtures.
    assert all(r.fidelity != Fidelity.UNSUPPORTED for r in report.rules)
