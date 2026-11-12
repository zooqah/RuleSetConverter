"""Verify harness entry point.

Given:
- a Sigma YAML path (produced by our emitter),
- an events.jsonl path (ordered event stream),
- an expected.json path (list of event indices on which the rule is
  expected to fire, in temporal order),

return a VerifyOutcome describing match vs. expectation.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from rule_translator.verify.sigma_eval import evaluate


@dataclass
class VerifyOutcome:
    passed: bool
    expected: list[int]
    actual: list[int]
    missing: list[int]
    extra: list[int]
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "passed": self.passed,
            "expected": self.expected,
            "actual": self.actual,
            "missing": self.missing,
            "extra": self.extra,
            "note": self.note,
        }


def verify_sigma(
    sigma_path: Path,
    events_path: Path,
    expected_path: Path,
) -> VerifyOutcome:
    yaml_text = sigma_path.read_text(encoding="utf-8")
    events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    expected_doc = json.loads(expected_path.read_text(encoding="utf-8"))
    expected = sorted(expected_doc.get("fires_on_indices", []))

    actual = sorted(evaluate(yaml_text, events))
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    return VerifyOutcome(
        passed=(not missing and not extra),
        expected=expected,
        actual=actual,
        missing=missing,
        extra=extra,
    )
