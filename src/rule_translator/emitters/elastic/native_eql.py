"""Native Elastic EQL / threshold-rule emitter.

Elastic's query languages split responsibilities:

- **KQL / Lucene** express single-event predicates.
- **EQL** expresses multi-event sequences (``sequence``, ``sample``)
  with ``with maxspan=…``.
- **Elastic Security detection rules** layer "threshold" and
  "new_terms" rule types on top — these express ``event_count`` /
  ``value_count`` semantics but as rule *metadata*, not as a query.

This emitter therefore produces one of two shapes per correlation
type:

- ``temporal`` / ``temporal_ordered`` → an EQL ``sample`` / ``sequence``
  query. Fully self-contained; EXACT when every referenced predicate
  is available.
- ``event_count`` / ``value_count`` → the base KQL-style predicate
  plus a ``# threshold: …`` comment block the operator pastes into
  the Elastic Security rule UI. APPROXIMATE because the resulting
  behaviour depends on correct rule-type selection in Kibana.
"""
from __future__ import annotations

from typing import ClassVar

from rule_translator.emitters.base import BaseEmitter
from rule_translator.ir import (
    Correlation,
    CorrelationType,
    EmitResult,
    FieldMatch,
    Fidelity,
    Modifier,
    Rule,
    Selection,
)


def _kql_term(m: FieldMatch) -> str:
    """Render a single FieldMatch as a KQL fragment."""
    mods = set(m.modifiers)
    pieces: list[str] = []
    for v in m.values:
        value = str(v)
        if Modifier.CONTAINS in mods:
            pieces.append(f'{m.field} : "*{value}*"')
        elif Modifier.STARTSWITH in mods:
            pieces.append(f'{m.field} : "{value}*"')
        elif Modifier.ENDSWITH in mods:
            pieces.append(f'{m.field} : "*{value}"')
        elif Modifier.RE in mods:
            # KQL has no regex; approximate with a wildcard match and
            # record the pattern in a trailing comment. The native EQL
            # emitter is used only for correlation, so this edge is
            # rare.
            pieces.append(f'{m.field} : *  /* regex: {value} */')
        elif Modifier.CIDR in mods:
            pieces.append(f'{m.field} : "{value}"')
        elif Modifier.GT in mods:
            pieces.append(f"{m.field} > {value}")
        elif Modifier.GTE in mods:
            pieces.append(f"{m.field} >= {value}")
        elif Modifier.LT in mods:
            pieces.append(f"{m.field} < {value}")
        elif Modifier.LTE in mods:
            pieces.append(f"{m.field} <= {value}")
        else:
            pieces.append(f'{m.field} : "{value}"')
    joined = " or ".join(pieces)
    if m.negated:
        return f"not ({joined})"
    return f"({joined})" if len(pieces) > 1 else joined


def _selection_to_kql(selection: Selection) -> str:
    return " and ".join(_kql_term(m) for m in selection.matches)


def _by_clause(group_by: list[str]) -> str:
    return f" by {', '.join(group_by)}" if group_by else ""


class NativeEQLEmitter(BaseEmitter):
    name: ClassVar[str] = "elastic-native"
    output_format: ClassVar[str] = "eql"
    file_extension: ClassVar[str] = ".eql"

    def __init__(self, related_predicates: dict[str, str] | None = None) -> None:
        self._related = dict(related_predicates or {})

    def emit(self, rule: Rule) -> EmitResult:
        base_kql = " and ".join(
            _selection_to_kql(s) for s in rule.detection.selections.values()
        )

        if rule.correlation is None:
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="elastic-native",
                output=base_kql,
                fidelity=Fidelity.EXACT,
                notes=[],
            )

        corr = rule.correlation
        output, fidelity, notes = self._correlation_to_eql(rule, corr, base_kql)
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="elastic-native",
            output=output,
            fidelity=fidelity,
            notes=notes,
        )

    # ------------------------------------------------------------------
    def _correlation_to_eql(
        self,
        rule: Rule,
        corr: Correlation,
        base_kql: str,
    ) -> tuple[str, Fidelity, list[str]]:
        notes: list[str] = list(corr.notes)
        window_s = int(corr.timeframe.total_seconds())
        group_by = corr.group_by or []

        if corr.type == CorrelationType.EVENT_COUNT:
            threshold = corr.condition_count or 1
            text = (
                f"# Elastic Security threshold rule config:\n"
                f"#   rule_type: threshold\n"
                f"#   threshold.field: {group_by or ['<global>']}\n"
                f"#   threshold.value: {threshold}\n"
                f"#   duration: {window_s}s\n"
                f"{base_kql}"
            )
            notes.append(
                "event_count rendered as KQL base query + threshold config comment; "
                "configure as an Elastic Security 'threshold' rule."
            )
            return text, Fidelity.APPROXIMATE, notes

        if corr.type == CorrelationType.VALUE_COUNT:
            field = corr.condition_field
            if field is None:
                notes.append("value_count missing condition_field; cannot emit EQL")
                return "", Fidelity.UNSUPPORTED, notes
            threshold = corr.condition_count or 1
            text = (
                f"# Elastic Security threshold rule config:\n"
                f"#   rule_type: threshold\n"
                f"#   threshold.field: {group_by or ['<global>']}\n"
                f"#   threshold.cardinality: [{{field: {field}, value: {threshold}}}]\n"
                f"#   duration: {window_s}s\n"
                f"{base_kql}"
            )
            notes.append(
                f"value_count rendered as KQL base + threshold cardinality config for {field}."
            )
            return text, Fidelity.APPROXIMATE, notes

        if corr.type == CorrelationType.TEMPORAL:
            # EQL sample: unordered, within maxspan.
            predicates = self._collect_predicates(rule, corr, base_kql, notes, require_order=False)
            if predicates is None:
                return "", Fidelity.UNSUPPORTED, notes
            steps = "\n  ".join(f"[any where {p}]" for p in predicates)
            by = _by_clause(group_by)
            eql = f"sample{by} with maxspan={window_s}s\n  {steps}"
            notes.append(f"temporal via EQL sample with maxspan={window_s}s")
            return eql, Fidelity.EXACT, notes

        if corr.type == CorrelationType.TEMPORAL_ORDERED:
            predicates = self._collect_predicates(rule, corr, base_kql, notes, require_order=True)
            if predicates is None:
                return "", Fidelity.UNSUPPORTED, notes
            steps = "\n  ".join(f"[any where {p}]" for p in predicates)
            by = _by_clause(group_by)
            eql = f"sequence{by} with maxspan={window_s}s\n  {steps}"
            notes.append(f"temporal_ordered via EQL sequence with maxspan={window_s}s")
            return eql, Fidelity.EXACT, notes

        notes.append(f"unknown correlation type: {corr.type}")
        return "", Fidelity.UNSUPPORTED, notes

    def _collect_predicates(
        self,
        rule: Rule,
        corr: Correlation,
        base_kql: str,
        notes: list[str],
        *,
        require_order: bool,
    ) -> list[str] | None:
        refs = corr.rules or []
        if not refs:
            # Single-rule temporal: just self.
            return [base_kql]
        predicates: list[str] = []
        for idx, ref in enumerate(refs, start=1):
            key = ref.name or ref.source_id or f"step{idx}"
            if ref.name is not None and ref.name in self._related:
                predicates.append(self._related[ref.name])
            elif idx == len(refs):
                predicates.append(base_kql)
            else:
                notes.append(
                    f"EQL correlation missing predicate for {key!r}; "
                    "pass related_predicates to NativeEQLEmitter."
                )
                return None
        return predicates
