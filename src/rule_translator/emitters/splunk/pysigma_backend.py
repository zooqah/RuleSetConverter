"""Splunk SPL emitter via pySigma + pysigma-backend-splunk.

Strategy:

1. Serialize the IR rule to Sigma YAML via our ``SigmaEmitter``.
2. Feed it into ``SigmaCollection.from_yaml`` and run the Splunk backend.
3. If the rule has a correlation node:
   a. Try pySigma's correlation support (available in recent versions of
      the Splunk backend).
   b. If pySigma raises ``SigmaFeatureNotSupportedByBackend`` (or any
      other conversion error specific to correlation), fall back to the
      native emitter and tag the result accordingly.

When the primary conversion fails for non-correlation reasons, the error
is surfaced in the ``EmitResult.notes`` and ``fidelity`` becomes
``UNSUPPORTED``; the Sigma YAML is still attached so operators can audit.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from rule_translator.emitters.base import BaseEmitter
from rule_translator.emitters.sigma.emitter import SigmaEmitter
from rule_translator.ir import EmitResult, Fidelity, Rule

if TYPE_CHECKING:
    pass


class SplunkEmitter(BaseEmitter):
    name = "splunk"
    output_format = "spl"
    file_extension = ".spl"

    def __init__(self) -> None:
        self._sigma_emitter = SigmaEmitter()
        self._backend = None  # lazy-init

    def _get_backend(self):  # type: ignore[no-untyped-def]
        if self._backend is None:
            try:
                from sigma.backends.splunk import SplunkBackend
            except ImportError as exc:  # pragma: no cover
                raise RuntimeError(
                    "pysigma-backend-splunk is not installed. "
                    "Add `pysigma-backend-splunk` to your environment."
                ) from exc
            self._backend = SplunkBackend()
        return self._backend

    def emit(self, rule: Rule) -> EmitResult:
        sigma_result = self._sigma_emitter.emit(rule)
        sigma_yaml = sigma_result.output
        notes = list(sigma_result.notes)

        has_correlation = rule.correlation is not None

        try:
            from sigma.collection import SigmaCollection
        except ImportError as exc:  # pragma: no cover
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output="",
                fidelity=Fidelity.UNSUPPORTED,
                notes=[*notes, f"pysigma missing: {exc}"],
                sigma_yaml=sigma_yaml,
            )

        try:
            collection = SigmaCollection.from_yaml(sigma_yaml)
            backend = self._get_backend()
            queries = backend.convert(collection)
        except Exception as exc:
            if has_correlation:
                # Hand off to native emitter.
                from rule_translator.emitters.splunk.native import SplunkNativeEmitter

                native = SplunkNativeEmitter()
                native_result = native.emit(rule)
                native_result.notes.insert(
                    0,
                    f"pySigma Splunk backend could not convert correlation "
                    f"({type(exc).__name__}: {exc}); used native emitter",
                )
                native_result.sigma_yaml = sigma_yaml
                return native_result

            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output="",
                fidelity=Fidelity.UNSUPPORTED,
                notes=[*notes, f"pySigma conversion failed: {type(exc).__name__}: {exc}"],
                sigma_yaml=sigma_yaml,
            )

        if not queries:
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output="",
                fidelity=Fidelity.UNSUPPORTED,
                notes=[*notes, "pySigma Splunk backend returned no queries"],
                sigma_yaml=sigma_yaml,
            )

        output = "\n".join(str(q) for q in queries)
        fidelity = sigma_result.fidelity  # inherit from Sigma stage
        if has_correlation:
            notes.append("correlation converted via pySigma-backend-splunk")
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="splunk",
            output=output,
            fidelity=fidelity,
            notes=notes,
            sigma_yaml=sigma_yaml,
        )
