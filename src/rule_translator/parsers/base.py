"""Parser base class + return types."""
from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field

from rule_translator.ir import Rule


class ParseResult(BaseModel):
    """Result of parsing one file (which may contain many rules)."""

    model_config = ConfigDict(extra="forbid")

    source_path: str
    rules: list[Rule] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class BaseParser(ABC):
    """Abstract parser.

    Subclasses MUST declare `name` and `file_patterns`. The registry uses
    them for CLI dispatch and directory-walking.
    """

    name: ClassVar[str] = ""
    file_patterns: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def parse(self, path: Path) -> ParseResult:
        """Parse one file."""
