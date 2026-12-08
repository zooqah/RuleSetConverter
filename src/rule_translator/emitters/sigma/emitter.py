"""IR → Sigma YAML.

Emits two shapes:

- **Simple rule**: single Sigma document (``title``, ``logsource``,
  ``detection``, ``condition``).
- **Correlation rule**: SigmaCollection with two documents — the inner
  base rule and a correlation rule referencing it.

The YAML is structurally valid against the Sigma 2.x schema. We do not
try to emit every niche Sigma modifier; unsupported combinations are
marked and the ``Fidelity`` is downgraded by the caller as needed.
"""
from __future__ import annotations

import re
import uuid
from io import StringIO
from typing import Any

import yaml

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

__all__ = ["SigmaEmitter"]

# libyaml's C dumper is ~10x faster than the pure-Python one; large
# --exclusive detections spend most of their time here.
_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)


def _dump(doc: Any, stream: Any = None) -> Any:
    return yaml.dump(doc, stream, Dumper=_DUMPER, sort_keys=False, allow_unicode=True)


_MODIFIER_SUFFIX: dict[Modifier, str] = {
    Modifier.EQUALS: "",
    Modifier.CONTAINS: "contains",
    Modifier.STARTSWITH: "startswith",
    Modifier.ENDSWITH: "endswith",
    Modifier.RE: "re",
    Modifier.CIDR: "cidr",
    Modifier.GT: "gt",
    Modifier.GTE: "gte",
    Modifier.LT: "lt",
    Modifier.LTE: "lte",
    Modifier.BASE64: "base64",
    Modifier.BASE64OFFSET: "base64offset",
    Modifier.ALL: "all",
}


class SigmaEmitter(BaseEmitter):
    name = "sigma"
    output_format = "yaml"
    file_extension = ".yml"

    def emit(self, rule: Rule) -> EmitResult:
        notes: list[str] = []

        base_doc = self._build_base_doc(rule, notes)
        if rule.correlation is None:
            output = _dump(base_doc)
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format="sigma",
                output=output,
                fidelity=Fidelity.EXACT,
                notes=notes,
                sigma_yaml=output,
            )

        # Correlation → multi-doc Sigma Collection
        inner_name = f"{rule.title}__inner"
        base_doc["name"] = inner_name
        corr_doc = self._build_correlation_doc(rule, rule.correlation, inner_name, notes)

        buf = StringIO()
        _dump(base_doc, buf)
        buf.write("---\n")
        _dump(corr_doc, buf)
        output = buf.getvalue()

        # Correlation translation is EXACT when we have a direct Sigma
        # type (event_count / value_count / temporal / temporal_ordered).
        # `different_url` / `different_srcip` DO round-trip cleanly: our
        # Wazuh parser folds them into a VALUE_COUNT correlation with
        # ``condition_field``, which is a first-class Sigma correlation
        # shape. Only downgrade if the parser preserved the Wazuh flag
        # WITHOUT producing a matching value_count — i.e. different_*
        # appeared but no frequency was given, so we couldn't infer a
        # threshold.
        fidelity = Fidelity.EXACT
        wz = rule.wazuh()
        if (
            wz
            and (wz.different_srcip or wz.different_url)
            and rule.correlation is not None
            and rule.correlation.type != CorrelationType.VALUE_COUNT
        ):
            fidelity = Fidelity.APPROXIMATE
            notes.append(
                "Wazuh different_srcip/different_url without frequency: "
                "no distinct-count threshold inferred; downgraded to APPROXIMATE"
            )

        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format="sigma",
            output=output,
            fidelity=fidelity,
            notes=notes,
            sigma_yaml=output,
        )

    # ------------------------------------------------------------------
    def _build_base_doc(self, rule: Rule, notes: list[str]) -> dict[str, Any]:
        # Sigma spec: title <= 256 chars. Preserve the full text in
        # description so nothing is lost.
        title = rule.title
        if len(title) > 256:
            title = title[:253] + "..."
            notes.append(
                f"rule title truncated to 256 chars for Sigma compliance; "
                f"original length {len(rule.title)}"
            )
        doc: dict[str, Any] = {
            "title": title,
            "id": rule.id,
        }
        full_desc = rule.description if rule.description != rule.title else rule.title
        if full_desc and full_desc != title:
            doc["description"] = full_desc
        if rule.status:
            doc["status"] = rule.status.value
        if rule.author:
            doc["author"] = rule.author
        if rule.references:
            doc["references"] = list(rule.references)
        logsource: dict[str, Any] = {}
        if rule.logsource.product:
            logsource["product"] = rule.logsource.product
        if rule.logsource.service:
            logsource["service"] = rule.logsource.service
        if rule.logsource.category:
            logsource["category"] = rule.logsource.category
        if rule.logsource.definition:
            logsource["definition"] = rule.logsource.definition
        doc["logsource"] = logsource

        detection: dict[str, Any] = {}
        expansions: dict[str, str] = {}
        for sel_name, selection in rule.detection.selections.items():
            expansions[sel_name] = self._add_selection(detection, sel_name, selection)
        detection["condition"] = _rewrite_condition(rule.detection.condition, expansions)
        if rule.detection.timeframe is not None:
            detection["timeframe"] = _timedelta_to_sigma(rule.detection.timeframe)
        doc["detection"] = detection

        if rule.fields:
            doc["fields"] = list(rule.fields)
        if rule.falsepositives:
            doc["falsepositives"] = list(rule.falsepositives)
        if rule.level:
            doc["level"] = rule.level.value
        if rule.tags:
            doc["tags"] = list(rule.tags)
        return doc

    def _add_selection(
        self, detection: dict[str, Any], sel_name: str, selection: Selection
    ) -> str:
        """Render one IR selection into one or more Sigma selections.

        IR semantics: every FieldMatch in a selection is ANDed, values
        inside one FieldMatch are ORed, ``negated`` inverts one match.

        Sigma cannot hold two keys with the same field+modifier chain in
        one mapping (merging them would turn AND into OR), and has no
        per-key negation. So positive matches are packed into as few
        selections as possible without key clashes, each negated match
        goes into its own ``<sel>_not_<n>`` selection, and the returned
        expression replaces ``sel_name`` in the condition.
        """
        positives: list[dict[str, Any]] = []
        negatives: list[dict[str, Any]] = []
        for m in selection.matches:
            key = self._field_key(m)
            vals = list(m.values)
            value: Any = vals if len(vals) > 1 or m.all_of else vals[0]
            if m.negated:
                negatives.append({key: value})
                continue
            for part in positives:
                if key not in part:
                    part[key] = value
                    break
            else:
                positives.append({key: value})

        terms: list[str] = []
        for i, part in enumerate(positives):
            name = sel_name if i == 0 else f"{sel_name}_{i + 1}"
            detection[name] = part
            terms.append(name)
        for i, part in enumerate(negatives, start=1):
            name = f"{sel_name}_not_{i}"
            detection[name] = part
            terms.append(f"not {name}")
        if not terms:
            detection[sel_name] = {}
            return sel_name
        if len(terms) == 1 and not negatives:
            return terms[0]
        return "(" + " and ".join(terms) + ")"

    def _field_key(self, m: FieldMatch) -> str:
        parts: list[str] = [m.field]
        for mod in m.modifiers:
            suf = _MODIFIER_SUFFIX.get(mod, "")
            if suf:
                parts.append(suf)
        if m.all_of:
            parts.append("all")
        return "|".join(parts)

    def _build_correlation_doc(
        self,
        rule: Rule,
        corr: Correlation,
        inner_name: str,
        notes: list[str],
    ) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "title": rule.title,
            # Sigma (and pySigma) require rule ids to be UUIDs.
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"ruletr-corr:{rule.id}")),
            "correlation": {
                "type": corr.type.value,
                "rules": [inner_name],
                "timespan": _timedelta_to_sigma(corr.timeframe),
            },
        }
        corr_block: dict[str, Any] = doc["correlation"]
        if corr.group_by:
            corr_block["group-by"] = list(corr.group_by)
        if corr.type == CorrelationType.EVENT_COUNT:
            if corr.condition_op and corr.condition_count is not None:
                corr_block["condition"] = {corr.condition_op: corr.condition_count}
        elif corr.type == CorrelationType.VALUE_COUNT:
            if corr.condition_field:
                corr_block["condition"] = {
                    "field": corr.condition_field,
                    **(
                        {corr.condition_op: corr.condition_count}
                        if corr.condition_op and corr.condition_count is not None
                        else {}
                    ),
                }
        if rule.level:
            doc["level"] = rule.level.value
        notes.extend(corr.notes)
        return doc


def _timedelta_to_sigma(td: Any) -> str:
    """Render a timedelta as Sigma timespan string (e.g. '5m', '2h')."""
    total = int(td.total_seconds())
    if total % 3600 == 0 and total >= 3600:
        return f"{total // 3600}h"
    if total % 60 == 0 and total >= 60:
        return f"{total // 60}m"
    return f"{total}s"


def _rewrite_condition(condition: str, expansions: dict[str, str]) -> str:
    """Replace selection names in a Sigma condition with their expansions."""
    if all(k == v for k, v in expansions.items()):
        return condition
    if condition.strip() in expansions:
        expr = expansions[condition.strip()]
        return expr[1:-1] if expr.startswith("(") and expr.endswith(")") else expr

    def repl(m: re.Match[str]) -> str:
        return expansions.get(m.group(0), m.group(0))

    # Do not touch wildcard references such as "1 of selection*".
    return re.sub(r"[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_*])", repl, condition)
