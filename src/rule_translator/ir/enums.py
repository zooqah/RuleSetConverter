"""Enumerations used across the IR."""
from __future__ import annotations

from enum import StrEnum


class Level(StrEnum):
    """Sigma-compatible severity level."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Status(StrEnum):
    """Sigma-compatible rule status."""

    STABLE = "stable"
    TEST = "test"
    EXPERIMENTAL = "experimental"
    DEPRECATED = "deprecated"
    UNSUPPORTED = "unsupported"


class Modifier(StrEnum):
    """Field-match modifiers (Sigma-aligned)."""

    EQUALS = "equals"
    CONTAINS = "contains"
    STARTSWITH = "startswith"
    ENDSWITH = "endswith"
    RE = "re"
    CIDR = "cidr"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    ALL = "all"
    BASE64 = "base64"
    BASE64OFFSET = "base64offset"


class CorrelationType(StrEnum):
    """Correlation node types (Sigma correlation-rule aligned)."""

    EVENT_COUNT = "event_count"
    VALUE_COUNT = "value_count"
    TEMPORAL = "temporal"
    TEMPORAL_ORDERED = "temporal_ordered"


class Fidelity(StrEnum):
    """Translation fidelity label for each emitted rule.

    EXACT       - semantics preserved (within target engine's abilities).
    APPROXIMATE - semantics shifted (e.g. tumbling bucket vs sliding window);
                  must include a `notes` entry explaining the drift.
    UNSUPPORTED - target engine (or our emitter) cannot express the rule;
                  no query emitted (or emitted but flagged do-not-use).
    UNVERIFIED  - produced by an unaudited path (e.g. LLM-assist) and
                  did not pass verify; user must audit before deployment.
    """

    EXACT = "exact"
    APPROXIMATE = "approximate"
    UNSUPPORTED = "unsupported"
    UNVERIFIED = "unverified"
