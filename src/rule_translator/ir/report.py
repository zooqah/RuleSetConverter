"""Conversion report models."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from rule_translator.ir.enums import Fidelity


class EmitResult(BaseModel):
    """A single emitter's output for a single rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    source_format: str
    target_format: str
    output: str  # the emitted query / YAML / conf fragment
    fidelity: Fidelity
    notes: list[str] = Field(default_factory=list)
    unmapped_fields: list[str] = Field(default_factory=list)
    # A secondary "always Sigma" output, for cases where the primary is
    # UNSUPPORTED or APPROXIMATE but the Sigma YAML is still exact. Written
    # alongside so operators can audit.
    sigma_yaml: str | None = None


class RuleReport(BaseModel):
    """Aggregated per-rule report entry."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    source_path: str
    source_format: str
    target_format: str
    fidelity: Fidelity
    notes: list[str] = Field(default_factory=list)
    unmapped_fields: list[str] = Field(default_factory=list)
    output_path: str | None = None
    error: str | None = None


class CollisionReport(BaseModel):
    """Record of a collision detected and auto-resolved in the batch."""

    model_config = ConfigDict(extra="forbid")

    kind: str  # "rule_id" | "stanza_name" | "file_name"
    original: str
    renamed_to: str
    rule_ids: list[str] = Field(default_factory=list)


class ConversionReport(BaseModel):
    """Full batch report."""

    model_config = ConfigDict(extra="forbid")

    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_format: str
    target_format: str
    namespace: str | None = None
    mapping_applied: bool = False
    mapping_file: str | None = None
    rules: list[RuleReport] = Field(default_factory=list)
    global_warnings: list[str] = Field(default_factory=list)
    collisions: list[CollisionReport] = Field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {f.value: 0 for f in Fidelity}
        counts["error"] = 0
        for r in self.rules:
            if r.error:
                counts["error"] += 1
            else:
                counts[r.fidelity.value] += 1
        counts["total"] = len(self.rules)
        return counts
