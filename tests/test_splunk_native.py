"""Native Splunk SPL emitter tests."""
from __future__ import annotations

from pathlib import Path

from rule_translator.emitters.splunk.native import SplunkNativeEmitter
from rule_translator.ir import Fidelity
from rule_translator.parsers.wazuh.parser import WazuhParser


def test_native_event_count_sshd(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    corr_rule = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    result = SplunkNativeEmitter().emit(corr_rule)
    assert result.fidelity == Fidelity.EXACT
    spl = result.output
    assert "streamstats" in spl
    assert "time_window=120s" in spl
    assert "by src_ip" in spl
    assert ">= 5" in spl
    # Inlined parent match must be in the base search.
    assert "Failed password" in spl


def test_native_temporal(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "if_matched_sid_temporal.xml").rules
    corr_rule = next(r for r in rules if r.source_meta["rule_id"] == 99201)
    result = SplunkNativeEmitter().emit(corr_rule)
    assert result.fidelity == Fidelity.APPROXIMATE
    assert "streamstats" in result.output
    assert "time_window=60s" in result.output


def test_native_simple(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sysmon_process_create.xml").rules
    rule = rules[0]
    result = SplunkNativeEmitter().emit(rule)
    assert result.fidelity == Fidelity.EXACT
    # No correlation → no streamstats.
    assert "streamstats" not in result.output
