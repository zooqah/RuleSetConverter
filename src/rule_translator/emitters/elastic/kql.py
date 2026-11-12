"""Elastic KQL emitter via pySigma + pysigma-backend-elasticsearch.

Mirrors the Splunk emitter's dispatch pattern:

1. Serialize IR to Sigma YAML via ``SigmaEmitter``.
2. Run the Elasticsearch backend (``LuceneBackend`` →  KQL / Lucene /
   ES|QL depending on selected format — we pick KQL by default).
3. On correlation-conversion failure, fall back to the native EQL
   emitter.

KQL itself cannot express cross-event correlation; Elastic's EQL is the
language for that. When the backend can't produce KQL for a correlation
rule, the fallback writes an EQL ``sequence`` / ``sample`` query
instead and the ``target_format`` becomes ``"elastic-eql"`` in the
EmitResult.
"""
from __future__ import annotations

from rule_translator.emitters.base import BaseEmitter
from rule_translator.emitters.sigma.emitter import SigmaEmitter
from rule_translator.ir import EmitResult, Fidelity, Rule


class ElasticEmitter(BaseEmitter):
    name = "elastic"
    output_format = "kql"
    file_extension = ".kql"

    def __init__(self) -> None:
        self._sigma = SigmaEmitter()
        self._backend = None

    def _get_backend(self):  # type: ignore[no-untyped-def]
        if self._backend is None:
            try:
                from sigma.backends.elasticsearch import LuceneBackend
            except ImportError as exc:  # pragma: no cover
                raise RuntimeError(
                    "pysigma-backend-elasticsearch is not installed. "
                    "Add `pysigma-backend-elasticsearch` to your environment."
                ) from exc
            self._backend = LuceneBackend()
        return self._backend

    def emit(self, rule: Rule) -> EmitResult:
        sigma_result = self._sigma.emit(rule)
        sigma_yaml = sigma_result.output
        notes = list(sigma_result.notes)
        has_correlation = rule.correlation is not None

        try:
            from sigma.collection import SigmaCollection
        except ImportError as exc:  # pragma: no cover
            return self._unsupported(rule, sigma_yaml, [*notes, f"pysigma missing: {exc}"])

        try:
            collection = SigmaCollection.from_yaml(sigma_yaml)
            backend = self._get_backend()
            # LuceneBackend has output formats: "default" (Lucene),
            # "kibana_ndjson", "siem_rule", etc. Plain conversion
            # returns Lucene — which Kibana also accepts as KQL-ish.
            # For a true KQL converter we could use dsl_lucene->kql
            # elsewhere; for now the Lucene output is the pragmatic
            # target.
            queries = backend.convert(collection)
        except Exception as exc:
            if has_correlation:
                from rule_translator.emitters.elastic.native_eql import NativeEQLEmitter

                native = NativeEQLEmitter()
                native_result = native.emit(rule)
                native_result.notes.insert(
                    0,
                    f"pySigma Elastic backend could not convert correlation "
                    f"({type(exc).__name__}: {exc}); used native EQL emitter",
                )
                native_result.sigma_yaml = sigma_yaml
                return native_result
            return self._unsupported(
                rule,
                sigma_yaml,
                [*notes, f"pySigma Elastic conversion failed: {type(exc).__name__}: {exc}"],
            )

        if not queries:
            return self._unsupported(rule, sigma_yaml, [*notes, "no queries emitted"])

        output = "\n".join(str(q) for q in queries)
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="elastic",
            output=output,
            fidelity=sigma_result.fidelity,
            notes=notes,
            sigma_yaml=sigma_yaml,
        )

    def _unsupported(self, rule: Rule, sigma_yaml: str, notes: list[str]) -> EmitResult:
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="elastic",
            output="",
            fidelity=Fidelity.UNSUPPORTED,
            notes=notes,
            sigma_yaml=sigma_yaml,
        )
