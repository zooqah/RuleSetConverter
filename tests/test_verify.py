"""Verify-harness tests: emit Sigma then run the evaluator against
synthetic events and expected hits."""
from __future__ import annotations

import json
from pathlib import Path

from rule_translator.emitters.sigma.emitter import SigmaEmitter
from rule_translator.parsers.wazuh.parser import WazuhParser
from rule_translator.verify.sigma_eval import evaluate


def _load_events(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _load_expected(path: Path):
    return sorted(json.loads(path.read_text(encoding="utf-8"))["fires_on_indices"])


def test_sshd_bruteforce_verify(wazuh_fixtures_dir: Path) -> None:
    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
        if r.source_meta["rule_id"] == 99002
    )
    sigma_yaml = SigmaEmitter().emit(rule).output

    events = _load_events(wazuh_fixtures_dir / "sshd_bruteforce" / "events.jsonl")
    expected = _load_expected(wazuh_fixtures_dir / "sshd_bruteforce" / "expected.json")

    actual = sorted(evaluate(sigma_yaml, events))
    assert actual == expected


def test_temporal_verify(wazuh_fixtures_dir: Path) -> None:
    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "if_matched_sid_temporal.xml").rules
        if r.source_meta["rule_id"] == 99201
    )
    sigma_yaml = SigmaEmitter().emit(rule).output

    events = _load_events(wazuh_fixtures_dir / "if_matched_sid_temporal" / "events.jsonl")
    expected = _load_expected(wazuh_fixtures_dir / "if_matched_sid_temporal" / "expected.json")

    actual = sorted(evaluate(sigma_yaml, events))
    assert actual == expected


def test_simple_match_verify() -> None:
    sigma = """
title: simple
id: 00000000-0000-0000-0000-000000000000
logsource:
  product: linux
detection:
  selection:
    full_log|contains: Failed password
  condition: selection
level: low
"""
    events = [
        {"_time": 1, "full_log": "ok"},
        {"_time": 2, "full_log": "Failed password for x"},
    ]
    assert evaluate(sigma, events) == [1]
