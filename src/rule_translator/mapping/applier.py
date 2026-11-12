"""Apply a FieldMap to an IR Rule.

Returns the rewritten Rule plus a list of *unmapped* fields encountered
during traversal, so the pipeline can surface them in the report rather
than silently dropping them.
"""
from __future__ import annotations

from rule_translator.ir import (
    Correlation,
    Detection,
    FieldMatch,
    Rule,
    Selection,
)
from rule_translator.mapping.loader import FieldMap


def apply_mapping(rule: Rule, fieldmap: FieldMap) -> tuple[Rule, list[str]]:
    unmapped: list[str] = []

    new_selections: dict[str, Selection] = {}
    for sel_name, sel in rule.detection.selections.items():
        new_matches: list[FieldMatch] = []
        for m in sel.matches:
            if m.field not in fieldmap.fields and m.field != "_wazuh_chain":
                unmapped.append(m.field)
            new_field = fieldmap.resolve(m.field)
            new_matches.append(m.model_copy(update={"field": new_field}))
        new_selections[sel_name] = sel.model_copy(update={"matches": new_matches})

    new_detection = rule.detection.model_copy(update={"selections": new_selections})

    new_correlation: Correlation | None = None
    if rule.correlation is not None:
        new_group_by: list[str] = []
        for g in rule.correlation.group_by:
            if g not in fieldmap.group_by and g not in fieldmap.fields:
                unmapped.append(g)
            new_group_by.append(fieldmap.resolve_group_by(g))
        new_correlation = rule.correlation.model_copy(update={"group_by": new_group_by})

    return rule.model_copy(update={"detection": new_detection, "correlation": new_correlation}), unmapped
