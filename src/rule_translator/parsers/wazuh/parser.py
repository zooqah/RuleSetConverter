"""Wazuh XML → IR parser.

Supported Wazuh elements (Phase 1):

- ``<rule id level>`` attributes
- ``<description>`` → title
- ``<match>`` (substring on full_log)
- ``<regex>`` (regex on full_log)
- ``<field name="…">regex</field>`` (regex on a named decoded field)
- ``<srcip>`` (source IP equality / CIDR)
- ``<if_sid>``, ``<if_group>`` (dependency chain)
- ``<if_matched_sid>`` + ``<frequency>`` + ``<timeframe>`` (event-count correlation)
- ``<if_matched_group>`` (group-level correlation)
- ``<same_source_ip/>`` / ``<same_user/>`` / ``<same_field>…</same_field>``
  (correlation group-by)
- ``<mitre><id>…</id></mitre>`` → ``attack.<id>`` tags
- ``<group>`` container attribute (rule group memberships)

Correlation mapping — Wazuh → IR ``Correlation``:

1. ``frequency`` + ``if_matched_sid``[+``timeframe``] →
   ``event_count(rules=[sid], gte frequency, within timeframe, group_by=same_*)``.

2. ``if_matched_sid`` **without** frequency → ``temporal`` with the
   parent sid and this rule, within timeframe.

3. ``different_url`` / ``different_srcip`` are preserved in ``WazuhExt``
   but not yet expressed in IR correlation; emitters surface them as
   APPROXIMATE/UNSUPPORTED.

Semantics note — inlined parent matches:

Wazuh ``if_matched_sid`` rules typically have no own ``<match>`` or
``<regex>``; the referenced parent rule's match terms are what
Wazuh actually counts. To preserve this in Sigma output, when a rule
has ``if_matched_sid`` and no own primitive matches, we **inline** the
parent's match terms as this rule's inner selection. If the parent is
not in the rule index (unresolved), the rule is emitted with a tautology
selection and reported as a partial resolution in the warnings.
"""
from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path
from typing import Any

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
from rule_translator.parsers.wazuh.osmatch import translate_osmatch
from rule_translator.parsers.wazuh.resolver import build_rule_index, resolve_refs
from rule_translator.parsers.wazuh.xml_loader import load_wazuh_xml

_LEVEL_MAP: list[tuple[int, Level]] = [
    (3, Level.INFORMATIONAL),
    (6, Level.LOW),
    (9, Level.MEDIUM),
    (12, Level.HIGH),
    (15, Level.CRITICAL),
]

# Tags whose presence in a rule element counts as the rule having its
# own primitive matches (i.e. not relying on a parent for match terms).
_PRIMITIVE_MATCH_TAGS = ("match", "regex", "field", "srcip", "user")

# Child elements whose semantics the parser fully understands (match logic
# or correlation) or that carry metadata only. Anything else inside a
# <rule> is match logic we drop, so the rule is capped at APPROXIMATE.
_KNOWN_TAGS = frozenset(
    {
        # match logic we translate
        "match", "regex", "field", "srcip", "user",
        # dependency / correlation
        "if_sid", "if_group", "if_matched_sid", "if_matched_group",
        "frequency", "timeframe", "same_source_ip", "same_source_port",
        "same_user", "same_field", "different_url", "different_srcip",
        # metadata / output only
        "description", "mitre", "group", "info", "options", "compliance",
        "pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc", "gpg13",
    }
)

# OS_Regex constructs whose meaning differs from PCRE: \w also matches
# '-' and '@', \p is a punctuation class, \. means "any character".
_OSREGEX_DIALECT = ("\\w", "\\W", "\\p", "\\.")


def _map_level(raw: str | None) -> Level:
    if raw is None:
        return Level.MEDIUM
    try:
        n = int(raw)
    except ValueError:
        return Level.MEDIUM
    for threshold, lvl in _LEVEL_MAP:
        if n <= threshold:
            return lvl
    return Level.CRITICAL


def _text(el: Any) -> str:
    return (el.text or "").strip()


def _stable_rule_uuid(rule_id: int, title: str) -> str:
    h = hashlib.sha1(f"wazuh:{rule_id}:{title}".encode()).hexdigest()  # noqa: S324
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


class WazuhParser(BaseParser):
    """Wazuh XML parser."""

    name = "wazuh"
    file_patterns = ("*.xml",)

    def parse(self, path: Path) -> ParseResult:
        root = load_wazuh_xml(path)
        rule_index = build_rule_index([root])

        result = ParseResult(source_path=str(path))

        for rule_el in root.iter("rule"):
            try:
                rule = self._parse_rule(rule_el, rule_index, path)
            except Exception as exc:
                rid = rule_el.get("id", "<no-id>")
                result.warnings.append(f"rule id={rid}: {exc}")
                continue
            result.rules.append(rule)

        for r in result.rules:
            wz = r.wazuh()
            if wz and wz.unresolved_refs:
                result.warnings.append(
                    f"rule id={wz.rule_id}: unresolved if_sid/if_matched_sid refs: {wz.unresolved_refs}"
                )

        return result

    # ------------------------------------------------------------------
    def _parse_rule(self, rule_el: Any, rule_index: dict[int, Any], path: Path) -> Rule:
        raw_id = rule_el.get("id")
        if raw_id is None:
            raise ValueError("<rule> missing id attribute")
        rule_id = int(raw_id)

        title = _text(rule_el.find("description")) or f"Wazuh rule {rule_id}"
        level = _map_level(rule_el.get("level"))
        groups = self._collect_groups(rule_el)

        _, _, unresolved = resolve_refs(rule_el, rule_index)
        approximations: list[str] = []
        unsupported: list[str] = []

        # Primitive matches: from this rule first.
        selection_matches = self._matches_from_rule(rule_el, approximations)

        # If this rule relies on a parent (if_matched_sid) and has no own
        # match terms, inline the parent's matches so the Sigma inner
        # selection still has content.
        ims_el = rule_el.find("if_matched_sid")
        if (
            ims_el is not None
            and _text(ims_el).isdigit()
            and not self._has_own_matches(rule_el)
        ):
            parent_id = int(_text(ims_el))
            parent = rule_index.get(parent_id)
            if parent is not None:
                parent_matches = self._matches_from_rule(parent, approximations)
                # Parent matches go first so the inner selection reads
                # naturally ("failed password" + child-specific extras).
                selection_matches = parent_matches + selection_matches

        selections: dict[str, Selection] = {}
        if selection_matches:
            selections["selection"] = Selection(name="selection", matches=selection_matches)
            condition = "selection"
        else:
            # Pure dependency rule with unresolved parent — placeholder.
            unsupported.append(
                "rule has no own match terms (it relies on a parent rule, decoder or "
                "elements not yet translated); emitted query is a placeholder that "
                "matches nothing"
            )
            selections["selection"] = Selection(
                name="selection",
                matches=[
                    FieldMatch(
                        field="_wazuh_chain",
                        modifiers=[Modifier.EQUALS],
                        values=["true"],
                    )
                ],
            )
            condition = "selection"

        approximations.extend(self._semantic_gaps(rule_el))

        detection = Detection(selections=selections, condition=condition)
        correlation = self._extract_correlation(rule_el)
        tags = self._collect_mitre_tags(rule_el)
        wazuh_ext = self._build_wazuh_ext(rule_el, rule_id, groups, unresolved)
        logsource = self._infer_logsource(groups, wazuh_ext["decoded_as"])

        return Rule(
            id=_stable_rule_uuid(rule_id, title),
            title=title,
            description=title,
            level=level,
            status=Status.EXPERIMENTAL,
            logsource=logsource,
            detection=detection,
            correlation=correlation,
            tags=tags,
            source_format="wazuh",
            source_meta={"rule_id": rule_id, "source_path": str(path)},
            extensions={"wazuh": wazuh_ext},
            approximations=list(dict.fromkeys(approximations)),
            unsupported_reasons=unsupported,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _has_own_matches(self, rule_el: Any) -> bool:
        return any(rule_el.find(tag) is not None for tag in _PRIMITIVE_MATCH_TAGS)

    def _semantic_gaps(self, rule_el: Any) -> list[str]:
        """Source semantics this parser does not (yet) carry into the IR."""
        gaps: list[str] = []
        dropped = sorted(
            {c.tag for c in rule_el if isinstance(c.tag, str) and c.tag not in _KNOWN_TAGS}
        )
        if dropped:
            gaps.append(
                "Wazuh elements not translated (their conditions are missing from the "
                f"query): {', '.join('<' + t + '>' for t in dropped)}"
            )
        if rule_el.find("if_sid") is not None or rule_el.find("if_group") is not None:
            gaps.append(
                "if_sid/if_group parent conditions are not inlined; the query is broader "
                "than the Wazuh rule"
            )
        if rule_el.get("level") == "0":
            gaps.append(
                "Wazuh level 0 rule: in Wazuh this suppresses matching events instead of "
                "alerting; deploying it as a detection inverts its purpose"
            )
        if rule_el.get("overwrite") == "yes":
            gaps.append("overwrite=\"yes\": this rule replaces another rule of the same id")
        return gaps

    def _matches_from_rule(self, rule_el: Any, notes: list[str]) -> list[FieldMatch]:
        out: list[FieldMatch] = []

        for match_el in rule_el.findall("match"):
            text = _text(match_el)
            if not text:
                continue
            negated = match_el.get("negate") == "yes"
            mtype = (match_el.get("type") or "osmatch").lower()
            if mtype == "pcre2":
                out.append(
                    FieldMatch(field="full_log", modifiers=[Modifier.RE], values=[text],
                               negated=negated)
                )
                continue
            if mtype == "osregex":
                out.append(self._osregex_match("full_log", text, negated, notes))
                continue
            res = translate_osmatch(text, "full_log", negated)
            notes.extend(res.approximations)
            if res.match is not None:
                out.append(res.match)

        for regex_el in rule_el.findall("regex"):
            text = _text(regex_el)
            if not text:
                continue
            negated = regex_el.get("negate") == "yes"
            if (regex_el.get("type") or "osregex").lower() == "pcre2":
                out.append(
                    FieldMatch(field="full_log", modifiers=[Modifier.RE], values=[text],
                               negated=negated)
                )
            else:
                out.append(self._osregex_match("full_log", text, negated, notes))

        for field_el in rule_el.findall("field"):
            fname = field_el.get("name")
            text = _text(field_el)
            if not fname or not text:
                continue
            negated = field_el.get("negate") == "yes"
            if (field_el.get("type") or "osregex").lower() == "pcre2":
                out.append(
                    FieldMatch(field=fname, modifiers=[Modifier.RE], values=[text],
                               negated=negated)
                )
            else:
                out.append(self._osregex_match(fname, text, negated, notes))

        for srcip_el in rule_el.findall("srcip"):
            text = _text(srcip_el)
            if not text:
                continue
            mod = Modifier.CIDR if "/" in text else Modifier.EQUALS
            out.append(
                FieldMatch(
                    field="src_ip",
                    modifiers=[mod],
                    values=[text],
                    negated=(srcip_el.get("negate") == "yes"),
                )
            )

        for user_el in rule_el.findall("user"):
            text = _text(user_el)
            if text:
                out.append(
                    FieldMatch(
                        field="user",
                        modifiers=[Modifier.EQUALS],
                        values=[text],
                        negated=(user_el.get("negate") == "yes"),
                    )
                )
                notes.append(
                    "<user> is an OS_Match against Wazuh's decoded user fields "
                    "(srcuser/dstuser); emitted as equality on 'user'"
                )

        return out

    def _osregex_match(
        self, field_name: str, text: str, negated: bool, notes: list[str]
    ) -> FieldMatch:
        if any(tok in text for tok in _OSREGEX_DIALECT):
            notes.append(
                f"OS_Regex {text!r} passed through as PCRE; \\w/\\W/\\p/\\. have "
                "different meanings in OS_Regex"
            )
        return FieldMatch(field=field_name, modifiers=[Modifier.RE], values=[text], negated=negated)

    def _collect_groups(self, rule_el: Any) -> list[str]:
        groups: list[str] = []
        parent = rule_el.getparent() if hasattr(rule_el, "getparent") else None
        if parent is not None and parent.tag == "group":
            attr = parent.get("name", "")
            groups = [g.strip() for g in attr.split(",") if g.strip()]
        for g in rule_el.findall("group"):
            text = _text(g)
            if text:
                groups.extend(t.strip() for t in text.split(",") if t.strip())
        return groups

    def _collect_mitre_tags(self, rule_el: Any) -> list[str]:
        tags: list[str] = []
        for mitre_el in rule_el.findall("mitre"):
            for id_el in mitre_el.findall("id"):
                mid = _text(id_el).lower()
                if mid:
                    tags.append(f"attack.{mid}")
        return tags

    def _build_wazuh_ext(
        self,
        rule_el: Any,
        rule_id: int,
        groups: list[str],
        unresolved: list[int],
    ) -> dict[str, Any]:
        if_sid_list: list[int] = []
        for el in rule_el.findall("if_sid"):
            for tok in [t.strip() for t in (_text(el)).split(",") if t.strip()]:
                try:
                    if_sid_list.append(int(tok))
                except ValueError:
                    pass

        if_group_list = [_text(el) for el in rule_el.findall("if_group") if _text(el)]

        if_matched_sid = None
        _m = rule_el.find("if_matched_sid")
        if _m is not None and _text(_m):
            try:
                if_matched_sid = int(_text(_m))
            except ValueError:
                pass

        if_matched_group = None
        _m = rule_el.find("if_matched_group")
        if _m is not None and _text(_m):
            if_matched_group = _text(_m)

        decoded_el = rule_el.find("decoded_as")
        decoded_as = _text(decoded_el) if decoded_el is not None else None

        return {
            "rule_id": rule_id,
            "if_sid": if_sid_list,
            "if_group": if_group_list,
            "if_matched_sid": if_matched_sid,
            "if_matched_group": if_matched_group,
            "same_source_ip": rule_el.find("same_source_ip") is not None,
            "same_source_port": rule_el.find("same_source_port") is not None,
            "same_user": rule_el.find("same_user") is not None,
            "same_field": [_text(el) for el in rule_el.findall("same_field") if _text(el)],
            "different_url": rule_el.find("different_url") is not None,
            "different_srcip": rule_el.find("different_srcip") is not None,
            "rule_groups": groups,
            "decoded_as": decoded_as,
            "unresolved_refs": unresolved,
        }

    def _extract_correlation(self, rule_el: Any) -> Correlation | None:
        # Wazuh accepts frequency / timeframe as either attributes on
        # <rule ...> (modern) or as child elements (legacy). Check both.
        freq_attr = rule_el.get("frequency")
        tf_attr = rule_el.get("timeframe")
        freq_el = rule_el.find("frequency")
        tf_el = rule_el.find("timeframe")
        ims_el = rule_el.find("if_matched_sid")
        img_el = rule_el.find("if_matched_group")

        freq_text_raw = freq_attr or (_text(freq_el) if freq_el is not None else "")
        tf_text_raw = tf_attr or (_text(tf_el) if tf_el is not None else "")
        freq_text = freq_text_raw if freq_text_raw.isdigit() else ""
        tf_text = tf_text_raw if tf_text_raw.isdigit() else ""

        has_freq = bool(freq_text)
        has_tf = bool(tf_text)
        freq_is_variable = (not has_freq) and freq_text_raw.startswith("$")
        tf_is_variable = (not has_tf) and tf_text_raw.startswith("$")

        if not (has_freq or freq_is_variable or ims_el is not None or img_el is not None):
            return None

        notes: list[str] = []
        if freq_is_variable:
            notes.append(
                f"Wazuh frequency was the variable reference {freq_text_raw!r}; "
                "numeric threshold unknown — downstream emitters will mark APPROXIMATE."
            )
        if tf_is_variable:
            notes.append(
                f"Wazuh timeframe was the variable reference {tf_text_raw!r}; "
                "window length unknown — defaulting to 60s."
            )

        if has_tf:
            timeframe = timedelta(seconds=int(tf_text))
        elif has_freq:
            timeframe = timedelta(seconds=10)
            notes.append("timeframe not specified; using Wazuh default of 10s")
        else:
            timeframe = timedelta(seconds=60)
            if not tf_is_variable:
                notes.append("no timeframe on if_matched_sid; defaulted to 60s")

        group_by: list[str] = []
        if rule_el.find("same_source_ip") is not None:
            group_by.append("src_ip")
        if rule_el.find("same_user") is not None:
            group_by.append("user")
        if rule_el.find("same_source_port") is not None:
            group_by.append("src_port")
        for sf in rule_el.findall("same_field"):
            txt = _text(sf)
            if txt:
                group_by.append(txt)

        rules: list[RuleRef] = []
        if ims_el is not None:
            for tok in [t.strip() for t in _text(ims_el).split(",") if t.strip()]:
                rules.append(RuleRef(source_id=tok))
        if img_el is not None and _text(img_el):
            rules.append(RuleRef(name=_text(img_el)))

        # ``different_url`` / ``different_srcip`` turn Wazuh's "count
        # events" into "count distinct values of X". When present with a
        # frequency we emit VALUE_COUNT instead of EVENT_COUNT so the
        # native emitter can produce a `streamstats dc(X)` query.
        different_fields: list[str] = []
        if rule_el.find("different_url") is not None:
            different_fields.append("url")
        if rule_el.find("different_srcip") is not None:
            different_fields.append("src_ip")

        if has_freq and different_fields:
            if len(different_fields) > 1:
                notes.append(
                    "multiple different_* fields present; value_count on first "
                    f"({different_fields[0]}) — refine via post-filter if needed"
                )
            return Correlation(
                type=CorrelationType.VALUE_COUNT,
                rules=rules,
                group_by=group_by,
                timeframe=timeframe,
                condition_op="gte",
                condition_count=int(freq_text),
                condition_field=different_fields[0],
                notes=notes,
            )

        if has_freq:
            return Correlation(
                type=CorrelationType.EVENT_COUNT,
                rules=rules,
                group_by=group_by,
                timeframe=timeframe,
                condition_op="gte",
                condition_count=int(freq_text),
                notes=notes,
            )

        if ims_el is not None or img_el is not None:
            return Correlation(
                type=CorrelationType.TEMPORAL,
                rules=rules,
                group_by=group_by,
                timeframe=timeframe,
                notes=notes,
            )

        return None

    def _infer_logsource(self, groups: list[str], decoded_as: str | None) -> LogSource:
        product: str | None = None
        service: str | None = None
        category: str | None = None

        g = {x.lower() for x in groups}
        if "windows" in g or (decoded_as and decoded_as.startswith("windows")):
            product = "windows"
        if "linux" in g or "syslog" in g:
            product = product or "linux"
        if "sshd" in g or "ssh" in g:
            service = "sshd"
        if "sysmon" in g:
            service = "sysmon"
        if {"authentication_success", "authentication_failed", "authentication_failures"} & g:
            category = "authentication"
        if {"web", "apache", "nginx"} & g:
            category = "webserver"

        # Sigma + pySigma require a non-empty logsource. If our
        # heuristics failed, derive a best-effort fallback so downstream
        # backends can still convert the rule.
        if product is None and service is None and category is None:
            if decoded_as:
                service = decoded_as.lower()
            elif groups:
                # Use the first Wazuh group as category — not perfect
                # Sigma taxonomy, but stable and informative.
                category = groups[0].lower()
            else:
                category = "wazuh"

        return LogSource(product=product, service=service, category=category)
