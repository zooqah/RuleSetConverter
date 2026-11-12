"""Verify: run an emitted Sigma rule against a pile of events and
compare matches against an expected-outcome file."""
from __future__ import annotations

from rule_translator.verify.runner import VerifyOutcome, verify_sigma

__all__ = ["VerifyOutcome", "verify_sigma"]
