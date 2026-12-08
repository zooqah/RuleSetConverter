"""Canonical IR pydantic models."""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from rule_translator.ir.enums import (
    CorrelationType,
    Level,
    Modifier,
    Status,
)


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=False, validate_assignment=True)


class LogSource(_Frozen):
    """Sigma-aligned log source descriptor."""

    product: str | None = None
    service: str | None = None
    category: str | None = None
    # Free-form extra attributes (e.g. definition for Sigma).
    definition: str | None = None


class FieldMatch(_Frozen):
    """A single field→values predicate with optional modifiers.

    `values` is always a list; multi-value lists mean OR between values.
    """

    field: str
    modifiers: list[Modifier] = Field(default_factory=list)
    values: list[str | int | float | bool]
    # Modifier chain order matters in Sigma (contains|all etc.). Record it.
    all_of: bool = False  # Sigma's "|all" — require every value to match.
    negated: bool = False

    @field_validator("values", mode="before")
    @classmethod
    def _wrap_single(cls, v: Any) -> Any:
        if isinstance(v, (str, int, float, bool)):
            return [v]
        return v


class Selection(_Frozen):
    """A named group of field matches ANDed together (Sigma selection)."""

    name: str
    matches: list[FieldMatch]


class Detection(_Frozen):
    """Sigma-style detection section.

    `selections` is a dict of name → Selection, same as Sigma YAML.
    `condition` is the raw Sigma condition string; the parser may also
    provide a structured AST later. For Phase 1 string form is enough.
    """

    selections: dict[str, Selection]
    condition: str
    # Optional per-rule timeframe (used by Sigma `detection.timeframe`,
    # separate from correlation-level timeframe).
    timeframe: timedelta | None = None


class RuleRef(_Frozen):
    """Reference to another rule — used for correlation chains."""

    # Either a rule name (Sigma-style) or a source-format id (e.g. Wazuh rule id).
    name: str | None = None
    source_id: str | None = None


class Correlation(_Frozen):
    """First-class correlation node, Sigma correlation-rule aligned.

    event_count    : N events matching inner rule within timeframe.
    value_count    : N distinct values of `condition_field` within timeframe.
    temporal       : all referenced rules fire within timeframe (unordered).
    temporal_ordered: referenced rules fire in the given order within timeframe.
    """

    type: CorrelationType
    # Names/ids of the inner rule(s) this correlation observes.
    rules: list[RuleRef] = Field(default_factory=list)
    group_by: list[str] = Field(default_factory=list)
    timeframe: timedelta
    # For event_count / value_count:
    condition_op: Literal["gt", "gte", "lt", "lte", "eq"] | None = None
    condition_count: int | None = None
    # For value_count:
    condition_field: str | None = None
    # Notes from parser (e.g. "Wazuh same_source_ip inferred group_by=src_ip").
    notes: list[str] = Field(default_factory=list)


class WazuhExt(_Frozen):
    """Wazuh-specific IR extension."""

    rule_id: int
    if_sid: list[int] = Field(default_factory=list)
    if_group: list[str] = Field(default_factory=list)
    if_matched_sid: int | None = None
    if_matched_group: str | None = None
    same_source_ip: bool = False
    same_source_port: bool = False
    same_user: bool = False
    same_field: list[str] = Field(default_factory=list)
    different_url: bool = False
    different_srcip: bool = False
    rule_groups: list[str] = Field(default_factory=list)
    decoded_as: str | None = None
    # Whether the parser could resolve all referenced rule ids.
    unresolved_refs: list[int] = Field(default_factory=list)


class Rule(_Frozen):
    """Canonical rule.

    `extensions` holds format-specific details keyed by format name ("wazuh", …).
    """

    id: str
    title: str
    description: str | None = None
    author: str | None = None
    references: list[str] = Field(default_factory=list)
    level: Level = Level.MEDIUM
    status: Status = Status.EXPERIMENTAL
    logsource: LogSource
    detection: Detection
    correlation: Correlation | None = None
    fields: list[str] = Field(default_factory=list)
    falsepositives: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    source_format: str
    source_meta: dict[str, Any] = Field(default_factory=dict)
    extensions: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Parser-side fidelity caps. A parser that had to drop or relax part
    # of the source semantics records why here; the pipeline then caps the
    # emitter's fidelity (EXACT → APPROXIMATE, anything → UNSUPPORTED) so
    # the report can never claim more than the parser actually preserved.
    approximations: list[str] = Field(default_factory=list)
    unsupported_reasons: list[str] = Field(default_factory=list)

    def wazuh(self) -> WazuhExt | None:
        raw = self.extensions.get("wazuh")
        return WazuhExt.model_validate(raw) if raw is not None else None
