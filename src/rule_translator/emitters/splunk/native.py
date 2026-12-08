"""Native Splunk correlation emitter.

Used as a fallback when pySigma's Splunk backend cannot convert a
correlation rule, and as the primary path for Wazuh constructs that do
not round-trip through Sigma (``different_srcip`` / ``different_url``
become ``VALUE_COUNT`` correlations in the IR and emit real SPL here).

Window modes
------------

``window_mode="sliding"`` (default) uses ``streamstats time_window=…``,
which is a true sliding window and matches Wazuh's runtime semantics
closely enough to be labelled EXACT.

``window_mode="tumbling"`` uses ``bin _time span=…`` + ``stats``. This
is cheaper at scale but is a tumbling window: N events landing on
different sides of a boundary silently miss. Results are labelled
APPROXIMATE with the drift explicitly recorded in ``notes``.

Temporal-ordered
----------------

``CorrelationType.TEMPORAL_ORDERED`` (Sigma 2.x) requires the
referenced rules to fire in order. Because the emitter only sees one
rule at a time, callers (or tests) must pass a mapping from referenced
rule name → SPL predicate to the constructor via
``related_predicates``. Without that mapping, temporal_ordered rules
emit UNSUPPORTED. The Wazuh parser does not currently produce
temporal_ordered, so this path becomes live when the Sigma parser
lands in Phase 4.
"""
from __future__ import annotations

import re
from typing import ClassVar, Literal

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

WindowMode = Literal["sliding", "tumbling"]
_WHERE_OP = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=="}


def _escape(value: object) -> str:
    """Escape a value for a double-quoted SPL string."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _quote(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return f'"{_escape(value)}"'


def _match_to_spl(m: FieldMatch) -> str:
    """Render a non-regex FieldMatch as a search-command predicate."""
    terms: list[str] = []
    mods = set(m.modifiers)
    if Modifier.RE in mods:  # pragma: no cover - guarded by callers
        raise ValueError("regex matches must be rendered with _regex_to_spl")
    for v in m.values:
        if Modifier.CIDR in mods:
            terms.append(f"{m.field}={_quote(v)}")
        elif Modifier.CONTAINS in mods:
            terms.append(f'{m.field}="*{_escape(v)}*"')
        elif Modifier.STARTSWITH in mods:
            terms.append(f'{m.field}="{_escape(v)}*"')
        elif Modifier.ENDSWITH in mods:
            terms.append(f'{m.field}="*{_escape(v)}"')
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


def _regex_to_spl(m: FieldMatch) -> str:
    """Render a regex FieldMatch as a ``| regex`` pipeline stage.

    Multiple values are ORed, so they become one alternation.
    """
    values = [str(v) for v in m.values]
    pattern = values[0] if len(values) == 1 else "|".join(f"(?:{v})" for v in values)
    op = "!=" if m.negated else "="
    return f'| regex {m.field}{op}"{_escape(pattern)}"'


def _is_regex(m: FieldMatch) -> bool:
    return Modifier.RE in m.modifiers


def _selection_to_spl(selection: Selection) -> str:
    if any(_is_regex(m) for m in selection.matches):  # pragma: no cover - guarded
        raise ValueError("selection with regex must be rendered with _single_selection_to_spl")
    return " ".join(_match_to_spl(m) for m in selection.matches)


def _single_selection_to_spl(selection: Selection) -> str:
    """Search predicates first, then one ``| regex`` stage per regex match."""
    plain = [m for m in selection.matches if not _is_regex(m)]
    regexes = [m for m in selection.matches if _is_regex(m)]
    head = " ".join(_match_to_spl(m) for m in plain) or "*"
    return "\n".join([head, *(_regex_to_spl(m) for m in regexes)])


def _condition_to_spl(detection_condition: str, selections: dict[str, Selection]) -> str:
    cond = detection_condition.strip()
    if cond in selections:
        return _single_selection_to_spl(selections[cond])

    tokens = re.findall(r"\(|\)|\bnot\b|\band\b|\bor\b|[A-Za-z0-9_\*]+", cond)
    parts: list[str] = []
    for tok in tokens:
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
            parts.append(tok)
    return " ".join(parts)


def _has_regex_in_complex_condition(rule: Rule) -> bool:
    cond = rule.detection.condition.strip()
    if cond in rule.detection.selections:
        return False
    return any(_is_regex(m) for sel in rule.detection.selections.values() for m in sel.matches)


def _invalid_regexes(rule: Rule) -> list[tuple[str, str]]:
    """Regex values that do not compile. Python's ``re`` is close enough to
    PCRE to catch the OS_Regex constructs Splunk rejects (``\\p``, ``^+``)."""
    bad: list[tuple[str, str]] = []
    for sel in rule.detection.selections.values():
        for m in sel.matches:
            if not _is_regex(m):
                continue
            for v in m.values:
                try:
                    re.compile(str(v))
                except re.error as exc:
                    bad.append((str(v), str(exc)))
    return bad


# ---------------------------------------------------------------------------
# ``| where`` mode: any condition shape, regex anywhere.
# ---------------------------------------------------------------------------
_EVAL_SAFE_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _eval_field(name: str) -> str:
    """Field reference inside eval/where (quote dotted names)."""
    if _EVAL_SAFE_FIELD.match(name):
        return name
    return "'" + name.replace("'", "\\'") + "'"


def _value_predicate(m: FieldMatch, v: object) -> str:
    # coalesce: a missing field must make match() false, not NULL, or
    # NOT(...) would silently drop the event too.
    val = f'coalesce({_eval_field(m.field)}, "")'
    mods = set(m.modifiers)
    lit = re.escape(str(v))
    if Modifier.RE in mods:
        return f'match({val}, "{_escape(v)}")'
    if Modifier.CIDR in mods:
        return f'cidrmatch("{_escape(v)}", {val})'
    if Modifier.CONTAINS in mods:
        return f'match({val}, "{_escape("(?i)" + lit)}")'
    if Modifier.STARTSWITH in mods:
        return f'match({val}, "{_escape("(?i)^" + lit)}")'
    if Modifier.ENDSWITH in mods:
        return f'match({val}, "{_escape("(?i)" + lit + "$")}")'
    for mod, op in ((Modifier.GT, ">"), (Modifier.GTE, ">="), (Modifier.LT, "<"), (Modifier.LTE, "<=")):
        if mod in mods:
            return f"tonumber({_eval_field(m.field)}) {op} {_quote(v)}"
    # equality: Splunk search equality is case-insensitive, keep that.
    return f'match({val}, "{_escape("(?i)^" + lit + "$")}")'


def _match_to_where(m: FieldMatch) -> str:
    preds = [_value_predicate(m, v) for v in m.values]
    expr = preds[0] if len(preds) == 1 else "(" + " OR ".join(preds) + ")"
    return f"NOT {expr}" if m.negated else expr


def _selection_to_where(selection: Selection) -> str:
    parts = [_match_to_where(m) for m in selection.matches]
    return parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"


def _condition_to_where(detection_condition: str, selections: dict[str, Selection]) -> str:
    tokens = re.findall(r"\(|\)|\bnot\b|\band\b|\bor\b|[A-Za-z0-9_\*]+", detection_condition)
    parts: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in ("and", "or", "not"):
            parts.append(low.upper())
        elif tok in selections:
            parts.append(_selection_to_where(selections[tok]))
        elif tok in "()":
            parts.append(tok)
        else:
            raise ValueError(f"unsupported condition token {tok!r}")
    return " ".join(parts).replace("( ", "(").replace(" )", ")")


class SplunkNativeEmitter(BaseEmitter):
    name: ClassVar[str] = "splunk-native"
    output_format: ClassVar[str] = "spl"
    file_extension: ClassVar[str] = ".spl"

    def __init__(
        self,
        window_mode: WindowMode = "sliding",
        related_predicates: dict[str, str] | None = None,
    ) -> None:
        self._window_mode: WindowMode = window_mode
        self._related: dict[str, str] = dict(related_predicates or {})

    def emit(self, rule: Rule) -> EmitResult:
        invalid = _invalid_regexes(rule)
        if invalid:
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output="",
                fidelity=Fidelity.UNSUPPORTED,
                notes=[
                    f"regex {r!r} is not valid PCRE ({err}); Splunk would reject the "
                    "query. Likely OS_Regex syntax that needs translation."
                    for r, err in invalid
                ],
                unmapped_fields=[],
            )
        where_notes: list[str] = []
        if _has_regex_in_complex_condition(rule):
            # A regex cannot sit inside a search expression (OR / NOT
            # groups), so evaluate the whole condition with | where.
            expr = _condition_to_where(rule.detection.condition, rule.detection.selections)
            base_search = f"*\n| where {expr}"
            where_notes.append("condition evaluated with | where (regex inside OR/NOT)")
        else:
            base_search = _condition_to_spl(rule.detection.condition, rule.detection.selections)

        if rule.correlation is None:
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="splunk",
                output=base_search,
                fidelity=Fidelity.EXACT,
                notes=where_notes,
                unmapped_fields=[],
            )

        spl, fidelity, notes = self._correlation_to_spl(rule, rule.correlation, base_search)
        notes = [*where_notes, *notes]
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="splunk",
            output=spl,
            fidelity=fidelity,
            notes=notes,
            unmapped_fields=[],
        )

    # ------------------------------------------------------------------
    def _correlation_to_spl(
        self,
        rule: Rule,
        corr: Correlation,
        base_search: str,
    ) -> tuple[str, Fidelity, list[str]]:
        notes: list[str] = list(corr.notes)
        window_s = int(corr.timeframe.total_seconds())

        if corr.type == CorrelationType.EVENT_COUNT:
            return self._emit_event_count(corr, base_search, window_s, notes)
        if corr.type == CorrelationType.VALUE_COUNT:
            return self._emit_value_count(corr, base_search, window_s, notes)
        if corr.type == CorrelationType.TEMPORAL:
            return self._emit_temporal(corr, base_search, window_s, notes)
        if corr.type == CorrelationType.TEMPORAL_ORDERED:
            return self._emit_temporal_ordered(rule, corr, base_search, window_s, notes)

        notes.append(f"unknown correlation type: {corr.type}")
        return "", Fidelity.UNSUPPORTED, notes

    # ------------------------------------------------------------------
    # Event / value count
    # ------------------------------------------------------------------
    def _emit_event_count(
        self,
        corr: Correlation,
        base_search: str,
        window_s: int,
        notes: list[str],
    ) -> tuple[str, Fidelity, list[str]]:
        threshold = corr.condition_count or 1
        where_op = _WHERE_OP.get(corr.condition_op or "gte", ">=")
        group_by = corr.group_by or []
        by_clause = f" by {', '.join(group_by)}" if group_by else ""

        if self._window_mode == "tumbling":
            spl = (
                f"{base_search}\n"
                f"| bin _time span={window_s}s\n"
                f"| stats count as _rt_count by _time{', ' + ', '.join(group_by) if group_by else ''}\n"
                f"| where _rt_count {where_op} {threshold}"
            )
            notes.append(
                f"event_count via tumbling bin+stats span={window_s}s — "
                "events on different sides of a boundary are NOT counted together; "
                "APPROXIMATE drift vs Wazuh's sliding behaviour."
            )
            return spl, Fidelity.APPROXIMATE, notes

        spl = (
            f"{base_search}\n"
            f"| streamstats count as _rt_count time_window={window_s}s{by_clause}\n"
            f"| where _rt_count {where_op} {threshold}"
        )
        notes.append(f"event_count via streamstats time_window={window_s}s (sliding, EXACT)")
        return spl, Fidelity.EXACT, notes

    def _emit_value_count(
        self,
        corr: Correlation,
        base_search: str,
        window_s: int,
        notes: list[str],
    ) -> tuple[str, Fidelity, list[str]]:
        field = corr.condition_field
        if field is None:
            notes.append("value_count missing condition_field; cannot emit SPL")
            return "", Fidelity.UNSUPPORTED, notes
        threshold = corr.condition_count or 1
        where_op = _WHERE_OP.get(corr.condition_op or "gte", ">=")
        group_by = corr.group_by or []
        by_clause = f" by {', '.join(group_by)}" if group_by else ""

        if self._window_mode == "tumbling":
            spl = (
                f"{base_search}\n"
                f"| bin _time span={window_s}s\n"
                f"| stats dc({field}) as _rt_dc by _time{', ' + ', '.join(group_by) if group_by else ''}\n"
                f"| where _rt_dc {where_op} {threshold}"
            )
            notes.append(
                f"value_count via tumbling bin+stats span={window_s}s on dc({field}); "
                "distinct-count may miss cross-boundary duplicates — APPROXIMATE."
            )
            return spl, Fidelity.APPROXIMATE, notes

        spl = (
            f"{base_search}\n"
            f"| streamstats dc({field}) as _rt_dc time_window={window_s}s{by_clause}\n"
            f"| where _rt_dc {where_op} {threshold}"
        )
        notes.append(
            f"value_count via streamstats dc({field}) time_window={window_s}s (sliding)"
        )
        return spl, Fidelity.EXACT, notes

    # ------------------------------------------------------------------
    # Temporal / temporal_ordered
    # ------------------------------------------------------------------
    def _emit_temporal(
        self,
        corr: Correlation,
        base_search: str,
        window_s: int,
        notes: list[str],
    ) -> tuple[str, Fidelity, list[str]]:
        group_by = corr.group_by or []
        by_clause = f" by {', '.join(group_by)}" if group_by else ""
        spl = (
            f"{base_search}\n"
            f"| streamstats count as _rt_count time_window={window_s}s{by_clause}\n"
            f"| where _rt_count >= 1"
        )
        notes.append(
            f"temporal correlation flattened to a single-rule streamstats window "
            f"of {window_s}s; multi-rule unordered temporal joins require Phase 4 "
            "Rule-collection access."
        )
        return spl, Fidelity.APPROXIMATE, notes

    def _emit_temporal_ordered(
        self,
        rule: Rule,
        corr: Correlation,
        base_search: str,
        window_s: int,
        notes: list[str],
    ) -> tuple[str, Fidelity, list[str]]:
        # Resolve each referenced rule name to an SPL predicate.
        # The current rule's own base_search is the final step (last ref);
        # earlier refs must be present in ``self._related``.
        refs = corr.rules or []
        if not refs:
            notes.append("temporal_ordered with no rules[] references; nothing to order")
            return "", Fidelity.UNSUPPORTED, notes

        resolved: list[tuple[str, str]] = []  # (step_label, predicate)
        for idx, ref in enumerate(refs, start=1):
            key = ref.name or ref.source_id or f"step{idx}"
            if ref.name is not None and ref.name in self._related:
                pred = self._related[ref.name]
            elif idx == len(refs):
                # Final step defaults to the current rule's own search.
                pred = base_search
            else:
                notes.append(
                    f"temporal_ordered: no predicate available for {key!r}; "
                    "pass related_predicates to SplunkNativeEmitter to resolve."
                )
                return "", Fidelity.UNSUPPORTED, notes
            resolved.append((f"step{idx}", pred))

        group_by = corr.group_by or []
        by_clause = f" by {', '.join(group_by)}" if group_by else ""

        # Union of all step predicates.
        union = " OR ".join(f"({pred})" for _, pred in resolved)
        # eval case() statement tagging each event with its step number.
        case_parts = ", ".join(f"({pred}), {idx + 1}" for idx, (_, pred) in enumerate(resolved))
        # Cascading streamstats: for each intermediate step i, count how
        # many step-i events have been seen in the preceding window;
        # final predicate requires _rt_seen_i >= 1 for every i < last.
        preceding_counts = [
            f"| streamstats count(eval(_rt_step={i + 1})) as _rt_seen_{i + 1} "
            f"time_window={window_s}s{by_clause}"
            for i in range(len(resolved) - 1)
        ]
        preceding_checks = " AND ".join(
            f"_rt_seen_{i + 1} >= 1" for i in range(len(resolved) - 1)
        )
        final_step = len(resolved)

        spl_lines = [
            union,
            f"| eval _rt_step=case({case_parts})",
            "| sort 0 _time",
            *preceding_counts,
            f"| where _rt_step={final_step}"
            + (f" AND {preceding_checks}" if preceding_checks else ""),
        ]
        spl = "\n".join(spl_lines)
        notes.append(
            f"temporal_ordered via cascading streamstats over {len(resolved)} steps, "
            f"window={window_s}s (sliding, EXACT)"
        )
        return spl, Fidelity.EXACT, notes
