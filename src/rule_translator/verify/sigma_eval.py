"""A minimal, embedded Sigma rule evaluator.

This is **not** a complete Sigma implementation — it is a pragmatic
test oracle for our verify harness. Supports:

- modifiers: (default)=equals, ``contains``, ``startswith``, ``endswith``,
  ``re``, ``gt``/``gte``/``lt``/``lte``, ``cidr`` (IPv4 only).
- condition: ``selectionA``, ``not selectionA``, ``selectionA and selectionB``,
  ``selectionA or selectionB``, parentheses, ``1 of selection_*`` /
  ``all of selection_*``.
- correlation: ``event_count`` with group-by, ``value_count`` (gte/gt/eq),
  sliding timespan interpretation based on the ``_time`` field in events.
  ``_time`` must be a unix seconds int/float or an ISO-8601 string.

Nested field lookup: dotted paths like ``data.win.eventdata.Image`` are
descended into nested dicts.

Event stream: ``list[dict]`` ordered by ``_time`` ascending. The harness
sorts for the caller.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

import yaml


class SigmaEvalError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Field access
# ---------------------------------------------------------------------------

def _get(event: dict, path: str) -> Any:
    obj: Any = event
    for part in path.split("."):
        if isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return None
    return obj


def _event_time(event: dict) -> float:
    t = event.get("_time")
    if t is None:
        raise SigmaEvalError("event missing '_time' field")
    if isinstance(t, (int, float)):
        return float(t)
    if isinstance(t, str):
        try:
            # Accept 'Z' suffix
            s = t.replace("Z", "+00:00")
            return datetime.fromisoformat(s).replace(tzinfo=datetime.fromisoformat(s).tzinfo or timezone.utc).timestamp()
        except ValueError as exc:
            raise SigmaEvalError(f"cannot parse _time={t!r}") from exc
    raise SigmaEvalError(f"unsupported _time type: {type(t).__name__}")


# ---------------------------------------------------------------------------
# Match evaluation
# ---------------------------------------------------------------------------

_KNOWN_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "re",
    "gt",
    "gte",
    "lt",
    "lte",
    "cidr",
    "all",
}


def _parse_key(key: str) -> tuple[str, list[str]]:
    parts = key.split("|")
    field = parts[0]
    modifiers = [m for m in parts[1:] if m in _KNOWN_MODIFIERS]
    unknown = [m for m in parts[1:] if m not in _KNOWN_MODIFIERS]
    if unknown:
        raise SigmaEvalError(f"unknown modifier(s) on '{field}': {unknown}")
    return field, modifiers


def _match_one(actual: Any, expected: Any, modifier: str | None) -> bool:
    if modifier == "contains":
        return actual is not None and str(expected) in str(actual)
    if modifier == "startswith":
        return actual is not None and str(actual).startswith(str(expected))
    if modifier == "endswith":
        return actual is not None and str(actual).endswith(str(expected))
    if modifier == "re":
        return actual is not None and re.search(str(expected), str(actual)) is not None
    if modifier in {"gt", "gte", "lt", "lte"}:
        if actual is None:
            return False
        try:
            a = float(actual)
            e = float(expected)
        except (TypeError, ValueError):
            return False
        return {
            "gt": a > e,
            "gte": a >= e,
            "lt": a < e,
            "lte": a <= e,
        }[modifier]
    if modifier == "cidr":
        if actual is None:
            return False
        try:
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            return False
    # No modifier: equality (loose string compare).
    if actual is None:
        return False
    return str(actual) == str(expected)


def _match_key(event: dict, key: str, value: Any) -> bool:
    field, modifiers = _parse_key(key)
    actual = _get(event, field)
    mod = next((m for m in modifiers if m != "all"), None)
    all_mode = "all" in modifiers

    if isinstance(value, list):
        results = [_match_one(actual, v, mod) for v in value]
        return all(results) if all_mode else any(results)
    return _match_one(actual, value, mod)


def _match_selection(event: dict, selection: dict) -> bool:
    return all(_match_key(event, k, v) for k, v in selection.items())


# ---------------------------------------------------------------------------
# Condition parsing (tiny)
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|\b1\s+of\b|\ball\s+of\b|[A-Za-z0-9_\*]+")


def _eval_condition(cond: str, selections: dict[str, dict], event: dict) -> bool:
    tokens = _TOKEN_RE.findall(cond)
    # Expand wildcards and "1 of" / "all of"
    expanded: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower().strip()
        if low in {"1 of", "all of"}:
            i += 1
            pattern = tokens[i].replace("*", ".*")
            matching = [name for name in selections if re.fullmatch(pattern, name)]
            if not matching:
                expanded.append("False")
            else:
                joiner = " or " if low == "1 of" else " and "
                expanded.append("(" + joiner.join(matching) + ")")
            i += 1
            continue
        expanded.append(tok)
        i += 1

    # Second pass: substitute selection names with their truth value.
    py_tokens: list[str] = []
    for tok in expanded:
        if tok.lower() in {"and", "or", "not"} or tok in {"(", ")"}:
            py_tokens.append(tok.lower() if tok.lower() in {"and", "or", "not"} else tok)
        elif tok in selections:
            py_tokens.append("True" if _match_selection(event, selections[tok]) else "False")
        elif tok in {"True", "False"}:
            py_tokens.append(tok)
        else:
            # Unknown: treat as False.
            py_tokens.append("False")
    expr = " ".join(py_tokens)
    # eval is used on a tightly controlled expression built from a
    # whitelist of tokens — no user data flows in.
    return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------

def _load_sigma(yaml_text: str) -> list[dict]:
    """Parse a possibly multi-document Sigma YAML string."""
    docs: list[dict] = []
    for doc in yaml.safe_load_all(yaml_text):
        if doc:
            docs.append(doc)
    return docs


def evaluate(yaml_text: str, events: list[dict]) -> list[int]:
    """Return the sorted list of event indices for which the rule fires.

    If the rule is a Sigma Collection with a correlation document, the
    returned indices are those events that triggered the correlation
    (i.e. the Nth event that made the count threshold pass).
    """
    docs = _load_sigma(yaml_text)
    if not docs:
        raise SigmaEvalError("no documents in Sigma YAML")

    # Split base vs correlation docs.
    corr_docs = [d for d in docs if "correlation" in d]
    base_docs = [d for d in docs if "correlation" not in d]
    if not base_docs:
        raise SigmaEvalError("no base rule document in Sigma YAML")

    base = base_docs[0]
    base_name = base.get("name")
    selections = {
        k: v
        for k, v in base.get("detection", {}).items()
        if k not in {"condition", "timeframe"} and isinstance(v, dict)
    }
    condition = base["detection"]["condition"]

    base_hits = [i for i, e in enumerate(events) if _eval_condition(condition, selections, e)]

    if not corr_docs:
        return base_hits

    corr = corr_docs[0]["correlation"]
    ctype = corr["type"]
    timespan_s = _timespan_to_seconds(corr["timespan"])
    group_by: list[str] = corr.get("group-by", [])
    rules_ref = corr.get("rules", [])
    if base_name is not None and rules_ref and rules_ref[0] != base_name:
        raise SigmaEvalError(
            f"correlation rules={rules_ref} does not reference base name={base_name!r}"
        )

    cond_block = corr.get("condition", {})
    threshold = next((v for k, v in cond_block.items() if k != "field"), None)
    cond_op = next((k for k in cond_block if k != "field"), "gte")
    cond_field = cond_block.get("field")

    firings: list[int] = []
    # For each base hit, apply the correlation window ending at that event.
    base_hit_set = set(base_hits)
    for idx, event in enumerate(events):
        if idx not in base_hit_set:
            continue
        t_end = _event_time(event)
        t_start = t_end - timespan_s
        key = tuple(_get(event, g) for g in group_by)
        in_window = [
            events[j]
            for j in base_hits
            if j <= idx
            and t_start <= _event_time(events[j]) <= t_end
            and tuple(_get(events[j], g) for g in group_by) == key
        ]
        if _correlation_passes(ctype, in_window, threshold, cond_op, cond_field):
            firings.append(idx)

    return firings


def _correlation_passes(
    ctype: str,
    window: list[dict],
    threshold: int | None,
    op: str,
    field: str | None,
) -> bool:
    if ctype == "event_count":
        if threshold is None:
            return False
        return _compare(len(window), op, threshold)
    if ctype == "value_count":
        if threshold is None or field is None:
            return False
        distinct = {str(_get(e, field)) for e in window if _get(e, field) is not None}
        return _compare(len(distinct), op, threshold)
    if ctype in {"temporal", "temporal_ordered"}:
        return len(window) >= 1
    return False


def _compare(a: int, op: str, b: int) -> bool:
    return {
        "gt": a > b,
        "gte": a >= b,
        "lt": a < b,
        "lte": a <= b,
        "eq": a == b,
    }.get(op, False)


_UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _timespan_to_seconds(ts: str) -> int:
    ts = str(ts).strip()
    if ts[-1] in _UNIT_S:
        return int(ts[:-1]) * _UNIT_S[ts[-1]]
    return int(ts)
