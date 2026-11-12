"""Plugin registry.

Discovers parsers and emitters from two sources:

1. **Built-in modules** registered via `_register_builtins()` below.
2. **Entry points** declared by external packages under
   `rule_translator.parsers` / `rule_translator.emitters`.

Internal registration is deliberate rather than magic imports so static
analysers (mypy, pyflakes) can follow the graph.
"""
from __future__ import annotations

import importlib.metadata as md
import logging
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from rule_translator.emitters.base import BaseEmitter
    from rule_translator.parsers.base import BaseParser

_logger = logging.getLogger(__name__)

_PARSERS: dict[str, type["BaseParser"]] = {}
_EMITTERS: dict[str, type["BaseEmitter"]] = {}
_LOADED = False


def register_parser(cls: type["BaseParser"]) -> type["BaseParser"]:
    if not cls.name:
        raise ValueError(f"Parser {cls!r} must define a non-empty `name`.")
    _PARSERS[cls.name] = cls
    return cls


def register_emitter(cls: type["BaseEmitter"]) -> type["BaseEmitter"]:
    if not cls.name:
        raise ValueError(f"Emitter {cls!r} must define a non-empty `name`.")
    _EMITTERS[cls.name] = cls
    return cls


def _register_builtins() -> None:
    # Imported here so the registry module itself has no hard cycle.
    from rule_translator.emitters.elastic.kql import ElasticEmitter
    from rule_translator.emitters.elastic.native_eql import NativeEQLEmitter
    from rule_translator.emitters.sigma.emitter import SigmaEmitter
    from rule_translator.emitters.splunk.native import SplunkNativeEmitter
    from rule_translator.emitters.splunk.pysigma_backend import SplunkEmitter
    from rule_translator.emitters.splunk.savedsearches import SplunkSavedsearchesEmitter
    from rule_translator.parsers.sigma.parser import SigmaParser
    from rule_translator.parsers.wazuh.parser import WazuhParser

    register_parser(WazuhParser)
    register_parser(SigmaParser)
    register_emitter(SigmaEmitter)
    register_emitter(SplunkEmitter)
    register_emitter(SplunkNativeEmitter)
    register_emitter(SplunkSavedsearchesEmitter)
    register_emitter(ElasticEmitter)
    register_emitter(NativeEQLEmitter)


def _load_entry_points() -> None:
    try:
        parser_eps = md.entry_points(group="rule_translator.parsers")
        emitter_eps = md.entry_points(group="rule_translator.emitters")
    except TypeError:  # pragma: no cover — py<3.10 selection API fallback
        all_eps = md.entry_points()
        parser_eps = all_eps.select(group="rule_translator.parsers")  # type: ignore[attr-defined]
        emitter_eps = all_eps.select(group="rule_translator.emitters")  # type: ignore[attr-defined]

    for ep in parser_eps:
        try:
            cls = ep.load()
            register_parser(cast("type[BaseParser]", cls))
        except Exception as exc:  # pragma: no cover
            _logger.warning("failed to load parser entry point %s: %s", ep.name, exc)

    for ep in emitter_eps:
        try:
            cls = ep.load()
            register_emitter(cast("type[BaseEmitter]", cls))
        except Exception as exc:  # pragma: no cover
            _logger.warning("failed to load emitter entry point %s: %s", ep.name, exc)


def _ensure_loaded() -> None:
    global _LOADED
    if _LOADED:
        return
    _register_builtins()
    _load_entry_points()
    _LOADED = True


def get_parser(name: str) -> "BaseParser":
    _ensure_loaded()
    try:
        return _PARSERS[name]()
    except KeyError as exc:
        raise KeyError(f"Unknown parser format: {name!r}. Known: {sorted(_PARSERS)}") from exc


def get_emitter(name: str) -> "BaseEmitter":
    _ensure_loaded()
    try:
        return _EMITTERS[name]()
    except KeyError as exc:
        raise KeyError(f"Unknown emitter format: {name!r}. Known: {sorted(_EMITTERS)}") from exc


def list_parsers() -> list[str]:
    _ensure_loaded()
    return sorted(_PARSERS)


def list_emitters() -> list[str]:
    _ensure_loaded()
    return sorted(_EMITTERS)
