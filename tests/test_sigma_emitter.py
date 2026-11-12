"""Sigma emitter tests."""
from __future__ import annotations

from pathlib import Path

import yaml

from rule_translator.emitters.sigma.emitter import SigmaEmitter
from rule_translator.ir import Fidelity
from rule_translator.parsers.wazuh.parser import WazuhParser


def _emit(path: Path):
    rules = WazuhParser().parse(path).rules
    return [(r, SigmaEmitter().emit(r)) for r in rules]


def test_simple_rule_emits_single_doc(wazuh_fixtures_dir: Path) -> None:
    pairs = _emit(wazuh_fixtures_dir / "sysmon_process_create.xml")
    assert len(pairs) == 1
    result = pairs[0][1]
    assert result.fidelity == Fidelity.EXACT
    docs = list(yaml.safe_load_all(result.output))
    assert len(docs) == 1
    assert docs[0]["logsource"]["service"] == "sysmon"
    assert "win.eventdata.image|re" in docs[0]["detection"]["selection"]


def test_correlation_emits_two_docs(wazuh_fixtures_dir: Path) -> None:
    pairs = _emit(wazuh_fixtures_dir / "sshd_bruteforce.xml")
    # the correlation rule is 99002
    rule, result = next((r, e) for r, e in pairs if r.source_meta["rule_id"] == 99002)
    docs = [d for d in yaml.safe_load_all(result.output) if d]
    assert len(docs) == 2
    base_doc = next(d for d in docs if "correlation" not in d)
    corr_doc = next(d for d in docs if "correlation" in d)
    assert base_doc.get("name") == f"{rule.title}__inner"
    assert corr_doc["correlation"]["type"] == "event_count"
    assert corr_doc["correlation"]["group-by"] == ["src_ip"]
    assert corr_doc["correlation"]["condition"] == {"gte": 5}
    assert corr_doc["correlation"]["timespan"] == "2m"
