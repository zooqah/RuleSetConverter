"""Sigma YAML → IR parser.

The IR's shape is already Sigma-aligned, so this parser is mostly a
structural copy. Handles:

- Single-document Sigma rules.
- Multi-document Sigma Collections containing a correlation rule plus
  the referenced inner rule(s). The correlation rule's inner-selection
  content is **inlined** from the referenced base rule, so each IR
  ``Rule`` stands alone (same strategy the Wazuh parser uses for
  ``if_matched_sid`` parents).
- Detection selections with Sigma modifiers (``field|contains|all``,
  ``field|re``, ``field|cidr``, ``field|gte``, …).
- Correlation types: event_count, value_count, temporal, temporal_ordered.

Not handled in Phase 4:

- ``fields:`` as output projection (recorded in IR but semantically not
  used by any current emitter).
- Transforms, filters, placeholders — not part of the core Sigma rule
  language.
"""
from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from rule_translator.ir import (
    Correlation,
    CorrelationType,
    Detection,
    FieldMatch,
    Level,
    LogSource,
    Modifier,
    Rule,
    RuleRef,
    Selection,
    Status,
)
from rule_translator.parsers.base import BaseParser, ParseResult

_MODIFIER_MAP: dict[str, Modifier] = {
    "contains": Modifier.CONTAINS,
    "startswith": Modifier.STARTSWITH,
    "endswith": Modifier.ENDSWITH,
    "re": Modifier.RE,
    "cidr": Modifier.CIDR,
    "gt": Modifier.GT,
    "gte": Modifier.GTE,
    "lt": Modifier.LT,
    "lte": Modifier.LTE,
    "base64": Modifier.BASE64,
    "base64offset": Modifier.BASE64OFFSET,
}

_LEVEL_MAP: dict[str, Level] = {
    "informational": Level.INFORMATIONAL,
    "low": Level.LOW,
    "medium": Level.MEDIUM,
    "high": Level.HIGH,
    "critical": Level.CRITICAL,
}

_STATUS_MAP: dict[str, Status] = {
    "stable": Status.STABLE,
    "test": Status.TEST,
    "experimental": Status.EXPERIMENTAL,
    "deprecated": Status.DEPRECATED,
    "unsupported": Status.UNSUPPORTED,
}

_UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _timespan_to_td(ts: Any) -> timedelta:
    s = str(ts).strip()
    if s[-1] in _UNIT_S:
        return timedelta(seconds=int(s[:-1]) * _UNIT_S[s[-1]])
    return timedelta(seconds=int(s))


def _stable_uuid(seed: str) -> str:
    h = hashlib.sha1(seed.encode()).hexdigest()  # noqa: S324
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


class SigmaParser(BaseParser):
    name = "sigma"
    file_patterns = ("*.yml", "*.yaml")

    def parse(self, path: Path) -> ParseResult:
        result = ParseResult(source_path=str(path))
        try:
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        except yaml.YAMLError as exc:
            result.warnings.append(f"{path}: YAML parse error: {exc}")
            return result

        if not docs:
            return result

        # Separate correlation docs from base rule docs.
        base_docs = [d for d in docs if "correlation" not in d]
        corr_docs = [d for d in docs if "correlation" in d]

        # Index base rules by name AND by id (correlation.rules can
        # reference either).
        index: dict[str, dict[str, Any]] = {}
        for d in base_docs:
            if "name" in d:
                index[d["name"]] = d
            if "id" in d:
                index[d["id"]] = d

        # Emit all base rules as-is (unless they're pure "inner" rules
        # referenced only by a correlation; still emit them so operators
        # can inspect them individually).
        for doc in base_docs:
            try:
                result.rules.append(self._parse_base(doc, path))
            except Exception as exc:
                result.warnings.append(f"{path}:{doc.get('title','?')}: {exc}")

        # Emit correlation rules with inlined inner selections.
        for doc in corr_docs:
            try:
                result.rules.append(self._parse_correlation(doc, index, path, result.warnings))
            except Exception as exc:
                result.warnings.append(f"{path}:{doc.get('title','?')}: {exc}")

        return result

    # ------------------------------------------------------------------
    def _parse_base(self, doc: dict[str, Any], path: Path) -> Rule:
        title = doc.get("title") or "Untitled Sigma rule"
        rule_id = doc.get("id") or _stable_uuid(f"sigma:{path}:{title}")
        description = doc.get("description")
        author = doc.get("author")
        references = list(doc.get("references") or [])
        level = _LEVEL_MAP.get(str(doc.get("level", "medium")).lower(), Level.MEDIUM)
        status = _STATUS_MAP.get(str(doc.get("status", "experimental")).lower(), Status.EXPERIMENTAL)
        tags = list(doc.get("tags") or [])
        fields = list(doc.get("fields") or [])
        falsepositives = list(doc.get("falsepositives") or [])

        ls = doc.get("logsource") or {}
        logsource = LogSource(
            product=ls.get("product"),
            service=ls.get("service"),
            category=ls.get("category"),
            definition=ls.get("definition"),
        )

        selections, condition = self._parse_detection(doc.get("detection") or {})
        detection = Detection(selections=selections, condition=condition)

        return Rule(
            id=rule_id,
            title=title,
            description=description,
            author=author,
            references=references,
            level=level,
            status=status,
            logsource=logsource,
            detection=detection,
            correlation=None,
            fields=fields,
            falsepositives=falsepositives,
            tags=tags,
            source_format="sigma",
            source_meta={
                "source_path": str(path),
                "sigma_name": doc.get("name"),
            },
        )

    def _parse_detection(
        self, det: dict[str, Any]
    ) -> tuple[dict[str, Selection], str]:
        condition = str(det.get("condition", "selection"))
        selections: dict[str, Selection] = {}
        for sel_name, sel_body in det.items():
            if sel_name in {"condition", "timeframe"}:
                continue
            if not isinstance(sel_body, dict):
                # Skip Sigma's rare list-of-maps form here; it belongs
                # in a future phase.
                continue
            matches = self._parse_selection(sel_body)
            selections[sel_name] = Selection(name=sel_name, matches=matches)
        if not selections:
            # Make sure the IR is well-formed: a tautology selection.
            selections["selection"] = Selection(
                name="selection",
                matches=[
                    FieldMatch(field="_sigma_empty", modifiers=[Modifier.EQUALS], values=["true"])
                ],
            )
        return selections, condition

    def _parse_selection(self, sel: dict[str, Any]) -> list[FieldMatch]:
        matches: list[FieldMatch] = []
        for key, value in sel.items():
            field, modifiers, all_of = self._parse_key(key)
            values = value if isinstance(value, list) else [value]
            matches.append(
                FieldMatch(
                    field=field,
                    modifiers=modifiers,
                    values=values,
                    all_of=all_of,
                )
            )
        return matches

    def _parse_key(self, key: str) -> tuple[str, list[Modifier], bool]:
        parts = key.split("|")
        field = parts[0]
        modifiers: list[Modifier] = []
        all_of = False
        for token in parts[1:]:
            if token == "all":
                all_of = True
                continue
            mod = _MODIFIER_MAP.get(token)
            if mod is not None:
                modifiers.append(mod)
        return field, modifiers, all_of

    # ------------------------------------------------------------------
    def _parse_correlation(
        self,
        doc: dict[str, Any],
        index: dict[str, dict[str, Any]],
        path: Path,
        warnings: list[str],
    ) -> Rule:
        title = doc.get("title") or "Untitled correlation"
        rule_id = doc.get("id") or _stable_uuid(f"sigma-corr:{path}:{title}")
        corr_block = doc.get("correlation") or {}
        c_type_str = str(corr_block.get("type", "event_count"))
        try:
            c_type = CorrelationType(c_type_str)
        except ValueError:
            raise ValueError(f"unknown correlation type: {c_type_str!r}") from None

        rules_refs = corr_block.get("rules") or []
        if isinstance(rules_refs, str):
            rules_refs = [rules_refs]

        inner_matches: list[FieldMatch] = []
        inner_logsource = LogSource()
        inner_condition = "selection"
        resolved_refs: list[RuleRef] = []
        for ref_name in rules_refs:
            ref_doc = index.get(ref_name)
            if ref_doc is None:
                warnings.append(
                    f"{path}: correlation references unknown rule {ref_name!r}; inlining skipped"
                )
                resolved_refs.append(RuleRef(name=ref_name))
                continue
            resolved_refs.append(RuleRef(name=ref_name))
            sels, cond = self._parse_detection(ref_doc.get("detection") or {})
            # Flatten the referenced selections into our inner matches —
            # all matches ANDed together (same simplification the Wazuh
            # parser uses). Adopt first referenced rule's logsource.
            if not inner_matches:
                ls = ref_doc.get("logsource") or {}
                inner_logsource = LogSource(
                    product=ls.get("product"),
                    service=ls.get("service"),
                    category=ls.get("category"),
                    definition=ls.get("definition"),
                )
                inner_condition = cond
            for sel in sels.values():
                inner_matches.extend(sel.matches)

        if not inner_matches:
            inner_matches = [
                FieldMatch(
                    field="_sigma_corr_empty",
                    modifiers=[Modifier.EQUALS],
                    values=["true"],
                )
            ]

        detection = Detection(
            selections={"selection": Selection(name="selection", matches=inner_matches)},
            condition=inner_condition or "selection",
        )

        timespan = corr_block.get("timespan")
        if timespan is None:
            raise ValueError("correlation.timespan is required")
        timeframe = _timespan_to_td(timespan)

        cond_block = corr_block.get("condition") or {}
        cond_field = cond_block.get("field")
        cond_op: str | None = None
        cond_count: int | None = None
        for k, v in cond_block.items():
            if k == "field":
                continue
            cond_op = k
            cond_count = int(v)
            break

        correlation = Correlation(
            type=c_type,
            rules=resolved_refs,
            group_by=list(corr_block.get("group-by") or []),
            timeframe=timeframe,
            condition_op=cond_op,  # type: ignore[arg-type]
            condition_count=cond_count,
            condition_field=cond_field,
        )

        level = _LEVEL_MAP.get(str(doc.get("level", "medium")).lower(), Level.MEDIUM)
        status = _STATUS_MAP.get(
            str(doc.get("status", "experimental")).lower(),
            Status.EXPERIMENTAL,
        )

        return Rule(
            id=rule_id,
            title=title,
            description=doc.get("description"),
            level=level,
            status=status,
            logsource=inner_logsource,
            detection=detection,
            correlation=correlation,
            tags=list(doc.get("tags") or []),
            source_format="sigma",
            source_meta={
                "source_path": str(path),
                "sigma_type": "correlation",
            },
        )
