"""Resolve Wazuh rule-id dependencies (if_sid / if_matched_sid / if_group).

A dependency resolver is useful for two reasons:

1. **Chain reconstruction** — a rule like ``<rule id="5712">`` with
   ``<if_matched_sid>5710</if_matched_sid>`` only makes sense if we can
   look up what 5710 matches. For temporal correlation we need both.
2. **Reporting unresolved references** — if a rule references an id we
   never saw (common when a ruleset directory is incomplete, or when the
   upstream ruleset removed the parent), we surface that as a warning
   rather than silently dropping the semantics.

This module works on the raw lxml tree, not the IR — it runs during
parse-time before IR construction so the parser can embed resolved
chains in the IR.
"""
from __future__ import annotations

from typing import Any


def build_rule_index(trees: list[Any]) -> dict[int, Any]:
    """Build an {int rule_id: rule_element} index across all parsed trees."""
    index: dict[int, Any] = {}
    for root in trees:
        for rule_el in root.iter("rule"):
            rid = rule_el.get("id")
            if rid is None:
                continue
            try:
                index[int(rid)] = rule_el
            except ValueError:
                continue
    return index


def resolve_refs(
    rule_el: Any,
    index: dict[int, Any],
) -> tuple[list[int], list[str], list[int]]:
    """Return (resolved_if_sid_ids, resolved_if_group_names, unresolved_ids).

    Note: ``if_group`` resolution returns the referenced group *names*, not
    the rule ids inside those groups — groups can span many rules and we
    don't materialize the full membership here. ``unresolved_ids`` lists
    any ``if_sid`` / ``if_matched_sid`` references not found in the index.
    """
    resolved_sids: list[int] = []
    resolved_groups: list[str] = []
    unresolved: list[int] = []

    for tag in ("if_sid", "if_matched_sid"):
        for el in rule_el.findall(tag):
            text = (el.text or "").strip()
            if not text:
                continue
            # Wazuh allows comma-separated ids in <if_sid>.
            for tok in [t.strip() for t in text.split(",") if t.strip()]:
                try:
                    rid = int(tok)
                except ValueError:
                    continue
                if rid in index:
                    resolved_sids.append(rid)
                else:
                    unresolved.append(rid)

    for tag in ("if_group", "if_matched_group"):
        for el in rule_el.findall(tag):
            text = (el.text or "").strip()
            if text:
                resolved_groups.append(text)

    return resolved_sids, resolved_groups, unresolved
