"""Emitter base class."""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from rule_translator.ir import EmitResult, Rule


class BaseEmitter(ABC):
    """Abstract emitter.

    Subclasses MUST declare ``name`` (plugin key) and ``output_format``
    (e.g. "spl", "yaml", "conf"). ``file_extension`` is the suggested
    on-disk extension for per-rule output.

    Optional ``finalize_batch`` runs once after the whole batch is
    emitted. Emitters that produce a single combined artifact
    (e.g. savedsearches.conf) override it; otherwise it is a no-op.
    """

    name: ClassVar[str] = ""
    output_format: ClassVar[str] = ""
    file_extension: ClassVar[str] = ".txt"
    # If true, pipeline skips writing per-rule files and lets
    # finalize_batch produce a single combined output file.
    combined_output: ClassVar[bool] = False

    @abstractmethod
    def emit(self, rule: Rule) -> EmitResult:
        """Emit a single rule."""

    def finalize_batch(
        self,
        results: list[tuple[Rule, EmitResult]],
        output_dir: Path,
    ) -> Path | None:
        """Run once after all per-rule emission finishes.

        Default: no-op. Override to produce a combined output file;
        return its path (or None).
        """
        return None
