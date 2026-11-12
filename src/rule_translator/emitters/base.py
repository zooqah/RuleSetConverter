"""Emitter base class."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from rule_translator.ir import EmitResult, Rule


class BaseEmitter(ABC):
    """Abstract emitter.

    Subclasses MUST declare `name` (plugin key) and `output_format`
    (e.g. "spl", "yaml", "conf"). `file_extension` is the suggested
    on-disk extension when writing per-rule files.
    """

    name: ClassVar[str] = ""
    output_format: ClassVar[str] = ""
    file_extension: ClassVar[str] = ".txt"

    @abstractmethod
    def emit(self, rule: Rule) -> EmitResult:
        """Emit a single rule."""
