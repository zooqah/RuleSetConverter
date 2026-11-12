"""Canonical IR for detection rules.

The IR is loosely based on the Sigma data model (logsource + detection + condition)
with first-class correlation nodes and format-specific extension bags.
"""
from __future__ import annotations

from rule_translator.ir.enums import (
    CorrelationType,
    Fidelity,
    Level,
    Modifier,
    Status,
)
from rule_translator.ir.models import (
    Correlation,
    Detection,
    FieldMatch,
    LogSource,
    Rule,
    RuleRef,
    Selection,
    WazuhExt,
)
from rule_translator.ir.report import (
    CollisionReport,
    ConversionReport,
    EmitResult,
    RuleReport,
)

__all__ = [
    "CollisionReport",
    "Correlation",
    "CorrelationType",
    "ConversionReport",
    "Detection",
    "EmitResult",
    "FieldMatch",
    "Fidelity",
    "Level",
    "LogSource",
    "Modifier",
    "Rule",
    "RuleRef",
    "RuleReport",
    "Selection",
    "Status",
    "WazuhExt",
]
