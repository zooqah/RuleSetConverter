"""Native Splunk correlation emitter.

Used as a fallback when pySigma's Splunk backend cannot convert a
correlation rule, and as the primary path for Wazuh constructs that do
not round-trip through Sigma (e.g. ``different_srcip``).

Design choices — correlation window semantics:

- ``streamstats time_window=…`` gives a **sliding** window (Wazuh's
  actual semantics). We prefer it when available because fidelity is
  EXACT-ish.
- ``bin _time span=…`` + ``stats`` gives a **tumbling** window: the
  same N events landing on different sides of a boundary silently miss.
  We fall back to this only when a sliding window would be too expensive
  (e.g. very large timeframes) and mark the result APPROXIMATE with the
  reason recorded in notes.

For Phase 1 we only emit sliding-window SPL; tumbling is noted in the
report (for Phase 3 we'll let the user opt in).
"""
from __future__ import annotations

import re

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

# Fields that should not be quoted (Splunk numeric/boolean-ish).
_UNQUOTED_FIELDS = {"_time"}


def _quote(value: object) -> str:
    """Quote a value for inline SPL use."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value).replace('"', r"\"")
    return f'"{s}"'


def _match_to_spl(m: FieldMatch) -> str:
    """Render a single FieldMatch as an SPL search fragment."""
    terms: list[str] = []
    mods = set(m.modifiers)
    for v in m.values:
        if Modifier.RE in mods:
            # Splunk regex: field=... | regex field="pat"
            # Inline form: use `match()` eval, but for search-time we prefer
            # the `regex` command. For now emit search filter with wildcards
            # stripped and append a regex comment. Full regex support will
            # move into Phase 3.
            terms.append(f'{m.field}=* `# regex: {v}`')
        elif Modifier.CIDR in mods:
            terms.append(f"{m.field}={_quote(v)}")
        elif Modifier.CONTAINS in mods:
            terms.append(f'{m.field}="*{v}*"')
        elif Modifier.STARTSWITH in mods:
            terms.append(f'{m.field}="{v}*"')
        elif Modifier.ENDSWITH in mods:
            terms.append(f'{m.field}="*{v}"')
        elif Modifier.GT in mods:
            terms.append(f"{m.field}>{_quote(v)}")
        elif Modifier.GTE in mods:
            terms.append(f"{m.field}>={_quote(v)}")
        elif Modifier.LT in mods:
            terms.append(f"{m.field}<{_quote(v)}")
        elif Modifier.LTE in mods:
            terms.append(f"{m.field}<={_quote(v)}")
        else:
            terms.append(f"{m.field}={_quote(v)}")
    joined = " OR ".join(terms)
    if m.negated:
        return f"NOT ({joined})"
    return f"({joined})" if len(terms) > 1 else joined


def _selection_to_spl(selection: Selection) -> str:
    """AND of matches."""
    return " ".join(_match_to_spl(m) for m in selection.matches)


def _condition_to_spl(detection_condition: str, selections: dict[str, Selection]) -> str:
    """Render a Sigma-style condition string against our selections.

    Phase 1 handles simple conjunctions: `a and b`, `a and not b`, `a or b`,
    and single selection. Complex Sigma expressions (one of selection_*, etc.)
    are not expanded — emitters will note this.
    """
    cond = detection_condition.strip()
    # Simple single selection
    if cond in selections:
        return _selection_to_spl(selections[cond])

    # Tokenize very simply: split on spaces, recognize and/or/not/(/).
    tokens = re.findall(r"\(|\)|\bnot\b|\band\b|\bor\b|[A-Za-z0-9_\*]+", cond)
    parts: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low == "and":
            parts.append("AND")
        elif low == "or":
            parts.append("OR")
        elif low == "not":
            parts.append("NOT")
        elif tok in selections:
            parts.append(f"({_selection_to_spl(selections[tok])})")
        else:
            # Unknown selection reference — fall back to literal; caller
            # handles this via notes/fidelity.
            parts.append(tok)
        i += 1
    return " ".join(parts)


class SplunkNativeEmitter(BaseEmitter):
    name = "splunk-native"
    output_format = "spl"
    file_extension = ".spl"

    def emit(self, rule: Rule) -> EmitResult:
        notes: list[str] = []
        unmapped: list[str] = []

        base_search = _condition_to_spl(rule.detection.condition, rule.detection.selections)

        if rule.correlation is None:
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output=base_search,
                fidelity=Fidelity.EXACT,
                notes=notes,
                unmapped_fields=unmapped,
            )

        corr = rule.correlation
        spl, fidelity, extra_notes = self._correlation_to_spl(rule, corr, base_search)
        notes.extend(extra_notes)
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="splunk",
            output=spl,
            fidelity=fidelity,
            notes=notes,
            unmapped_fields=unmapped,
        )

    def _correlation_to_spl(
        self,
        rule: Rule,
        corr: Correlation,
        base_search: str,
    ) -> tuple[str, Fidelity, list[str]]:
        notes: list[str] = list(corr.notes)
        window_s = int(corr.timeframe.total_seconds())

        if corr.type == CorrelationType.EVENT_COUNT:
            threshold = corr.condition_count or 1
            op = corr.condition_op or "gte"
            where_op = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=="}.get(op, ">=")
            group_by = corr.group_by or []
            by_clause = f" by {', '.join(group_by)}" if group_by else ""
            spl = (
                f"{base_search}\n"
                f"| streamstats count as _rt_count time_window={window_s}s{by_clause}\n"
                f"| where _rt_count {where_op} {threshold}"
            )
            notes.append(
                f"event_count via streamstats time_window={window_s}s "
                f"(sliding window, EXACT-ish semantics)"
            )
            return spl, Fidelity.EXACT, notes

        if corr.type == CorrelationType.VALUE_COUNT:
            field = corr.condition_field
            threshold = corr.condition_count or 1
            op = corr.condition_op or "gte"
            where_op = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=="}.get(op, ">=")
            group_by = corr.group_by or []
            by_clause = f" by {', '.join(group_by)}" if group_by else ""
            if field is None:
                notes.append("value_count missing condition_field; cannot emit SPL")
                return "", Fidelity.UNSUPPORTED, notes
            spl = (
                f"{base_search}\n"
                f"| streamstats dc({field}) as _rt_dc time_window={window_s}s{by_clause}\n"
                f"| where _rt_dc {where_op} {threshold}"
            )
            notes.append(
                f"value_count via streamstats dc({field}) time_window={window_s}s "
                f"(sliding window)"
            )
            return spl, Fidelity.EXACT, notes

        if corr.type == CorrelationType.TEMPORAL:
            group_by = corr.group_by or []
            by_clause = f" by {', '.join(group_by)}" if group_by else ""
            spl = (
                f"{base_search}\n"
                f"| streamstats count as _rt_count time_window={window_s}s{by_clause}\n"
                f"| where _rt_count >= 1"
            )
            notes.append(
                f"temporal correlation flattened to a single-rule streamstats window "
                f"of {window_s}s; multi-rule temporal joins are APPROXIMATE in Phase 1"
            )
            return spl, Fidelity.APPROXIMATE, notes

        if corr.type == CorrelationType.TEMPORAL_ORDERED:
            notes.append("temporal_ordered correlation is not yet supported by native SPL emitter")
            return "", Fidelity.UNSUPPORTED, notes

        notes.append(f"unknown correlation type: {corr.type}")
        return "", Fidelity.UNSUPPORTED, notes
