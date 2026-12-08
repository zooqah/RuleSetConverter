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
import re
from dataclasses import dataclass, field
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
# Rule elements that are an OS_Match against one decoded / static field.
# Names are Wazuh's own (as in alerts.json: ``data.id``, ``location``, …);
# use a mapping file to target other schemas.
_STATIC_FIELD_TAGS = {
    "id": "id",
    "status": "status",
    "action": "action",
    "url": "url",
    "extra_data": "extra_data",
    "location": "location",
}

_PRIMITIVE_MATCH_TAGS = (
    "match", "regex", "field", "srcip", "user", "decoded_as", "program_name",
    *_STATIC_FIELD_TAGS,
)

# Upper bound on OR-alternatives produced by flattening multi-parent
# if_sid chains. Beyond this we keep only the rule's own terms.
_MAX_ALTERNATIVES = 16

_VAR_REF = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")

# Rule attributes / elements that make a rule stateful (it only matches
# once a count / earlier event is reached), so it cannot be expressed as a
# per-event exclusion predicate.
_STATEFUL_TAGS = ("if_matched_sid", "if_matched_group", "frequency", "timeframe")


@dataclass
class _Alt:
    """One OR-alternative of a flattened predicate.

    ``pos`` terms are ANDed. Each entry of ``neg`` is (rule id, terms): the
    event must NOT match that rule's terms (``--exclusive`` mode).
    """

    pos: list[FieldMatch] = field(default_factory=list)
    neg: list[tuple[int, list[FieldMatch]]] = field(default_factory=list)

# Child elements whose semantics the parser fully understands (match logic
# or correlation) or that carry metadata only. Anything else inside a
# <rule> is match logic we drop, so the rule is capped at APPROXIMATE.
_KNOWN_TAGS = frozenset(
    {
        # match logic we translate
        "match", "regex", "field", "srcip", "user", "decoded_as", "program_name",
        "id", "status", "action", "url", "extra_data", "location",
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


def _pattern_text(el: Any) -> str:
    """Pattern text with significant spaces kept.

    Upstream rules deliberately use leading/trailing spaces in patterns
    (``<match>INFO: </match>``), so only line breaks / tabs from XML
    indentation are trimmed, never spaces. Verified with wazuh-logtest
    4.14.6: ``<match>zzqq </match>`` fires on "test: zzqq yes" but not
    on "test: zzqq".
    """
    return (el.text or "").strip("\r\n\t")


def _stable_rule_uuid(rule_id: int, title: str) -> str:
    h = hashlib.sha1(f"wazuh:{rule_id}:{title}".encode()).hexdigest()  # noqa: S324
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


class WazuhParser(BaseParser):
    """Wazuh XML parser."""

    name = "wazuh"
    file_patterns = ("*.xml",)

    def __init__(self, exclusive: bool = False) -> None:
        # ``exclusive``: reproduce Wazuh's one-rule-per-event attribution.
        # A rule's query additionally excludes events that one of its
        # children (deepest match wins) or an earlier sibling under the
        # same parent (first match wins) would take.
        self.exclusive = exclusive
        self._roots: dict[Path, Any] = {}
        self._global_index: dict[int, Any] = {}
        self._global_vars: dict[str, str] = {}
        self._children: dict[int, list[Any]] = {}
        # id(rule element) → (terms or None, note); exclusion predicates are
        # reused by every sibling / parent that needs them.
        self._excl_cache: dict[int, tuple[list[FieldMatch] | None, str | None]] = {}

    def prepare(self, paths: list[Path]) -> list[str]:
        """Pre-pass over the whole batch.

        Wazuh resolves ``if_sid`` / ``if_matched_sid`` across *all* loaded
        rule files (e.g. sshd rules hang off syslog rules defined in other
        files), so the rule index and ``<var>`` table must be global.
        Returns warnings for files that could not be loaded; the per-file
        ``parse`` call reports those again as parse errors.
        """
        warnings: list[str] = []
        roots: list[Any] = []
        for path in paths:
            try:
                root = load_wazuh_xml(path)
            except ValueError as exc:
                warnings.append(str(exc))
                continue
            self._roots[path] = root
            roots.append(root)
            self._global_vars.update(_collect_vars(root))
        for root in roots:
            _expand_vars(root, self._global_vars)
        self._global_index = build_rule_index(roots)
        self._children = build_children(roots)
        return warnings

    def parse(self, path: Path) -> ParseResult:
        root = self._roots.get(path)
        if root is None:
            root = load_wazuh_xml(path)
            _expand_vars(root, {**self._global_vars, **_collect_vars(root)})
        rule_index = {**self._global_index, **build_rule_index([root])}
        if not self._children:
            self._children = build_children([root])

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

        # Wazuh only evaluates a rule after one of its if_sid parents
        # matched, so the parents' conditions are part of this rule's
        # predicate. Flatten the chain into OR-alternatives of AND-terms.
        alternatives = self._flatten(rule_el, rule_index, approximations, set())

        # if_matched_sid rules usually have no own match terms; Wazuh counts
        # events that matched the referenced parent, so inline the parent's
        # (flattened) predicate. In exclusive mode that is the predicate of
        # events *attributed* to the parent, including its child exclusions.
        ims_el = rule_el.find("if_matched_sid")
        if (
            ims_el is not None
            and _text(ims_el).isdigit()
            and not self._has_own_matches(rule_el)
        ):
            parent = rule_index.get(int(_text(ims_el)))
            if parent is not None:
                parent_alts = self._flatten(parent, rule_index, approximations, set())
                if self.exclusive:
                    parent_alts = self._with_child_exclusions(
                        parent, parent_alts, approximations, skip=rule_el
                    )
                alternatives = _combine(parent_alts, alternatives, approximations)

        if self.exclusive:
            alternatives = self._with_child_exclusions(rule_el, alternatives, approximations)

        alternatives = [a for a in alternatives if a.pos] or [_Alt()]
        selections: dict[str, Selection] = {}
        if alternatives[0].pos:
            terms: list[str] = []
            single = len(alternatives) == 1
            for i, alt in enumerate(alternatives, start=1):
                base = "selection" if single else f"alt_{i}"
                selections[base] = Selection(name=base, matches=alt.pos)
                parts = [base]
                for rid, neg_terms in alt.neg:
                    name = f"{base}_ex_{rid}"
                    selections[name] = Selection(name=name, matches=neg_terms)
                    parts.append(f"not {name}")
                expr = " and ".join(parts)
                terms.append(expr if single or len(parts) == 1 else f"({expr})")
            condition = " or ".join(terms)
        else:
            unsupported.append(
                "rule has no translatable match terms (neither its own nor via its "
                "if_sid parents); emitted query is a placeholder that matches nothing"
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

        approximations.extend(self._semantic_gaps(rule_el, is_self=True))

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

    def _semantic_gaps(self, rule_el: Any, is_self: bool) -> list[str]:
        """Source semantics this parser does not (yet) carry into the IR.

        ``is_self`` is False when ``rule_el`` is an if_sid ancestor being
        inlined: its untranslated match elements still weaken this rule,
        but its level / overwrite attributes do not apply.
        """
        gaps: list[str] = []
        dropped = sorted(
            {c.tag for c in rule_el if isinstance(c.tag, str) and c.tag not in _KNOWN_TAGS}
        )
        if dropped:
            who = "" if is_self else f" (in parent rule {rule_el.get('id')})"
            gaps.append(
                f"Wazuh elements not translated{who} (their conditions are missing from "
                f"the query): {', '.join('<' + t + '>' for t in dropped)}"
            )
        if rule_el.find("if_group") is not None:
            gaps.append(
                "if_group parent conditions are not inlined; the query is broader than "
                "the Wazuh rule"
            )
        if not is_self:
            return gaps
        if rule_el.get("level") == "0":
            gaps.append(
                "Wazuh level 0 rule: in Wazuh this suppresses matching events instead of "
                "alerting; deploying it as a detection inverts its purpose"
            )
        if rule_el.get("overwrite") == "yes":
            gaps.append("overwrite=\"yes\": this rule replaces another rule of the same id")
        return gaps

    def _flatten(
        self,
        rule_el: Any,
        index: dict[int, Any],
        notes: list[str],
        visiting: set[int],
    ) -> list[_Alt]:
        """Return this rule's predicate as OR-alternatives of AND-terms,
        including every if_sid ancestor (and, in exclusive mode, the
        earlier siblings it must not be beaten by at each level)."""
        own = self._matches_from_rule(rule_el, notes)
        rid = int(rule_el.get("id", "-1"))
        if rid in visiting:
            notes.append(f"if_sid cycle through rule {rid}; chain cut")
            return [_Alt(pos=own)]

        parent_ids: list[int] = []
        for el in rule_el.findall("if_sid"):
            for tok in (t.strip() for t in _text(el).split(",")):
                if tok.isdigit():
                    parent_ids.append(int(tok))
        if not parent_ids:
            return [_Alt(pos=own)]

        parent_alts: list[_Alt] = []
        for pid in parent_ids:
            parent = index.get(pid)
            if parent is None:
                notes.append(
                    f"if_sid parent {pid} not found; its conditions are missing from the query"
                )
                parent_alts.append(_Alt())
                continue
            notes.extend(self._semantic_gaps(parent, is_self=False))
            sib_negs = self._earlier_sibling_exclusions(pid, rule_el, notes)
            for alt in self._flatten(parent, index, notes, visiting | {rid}):
                parent_alts.append(_Alt(pos=alt.pos, neg=[*alt.neg, *sib_negs]))

        return _combine(parent_alts, [_Alt(pos=own)], notes)

    # ------------------------------------------------------------------
    # --exclusive helpers
    # ------------------------------------------------------------------
    def _exclusion_terms(
        self, other: Any, why: str, notes: list[str]
    ) -> list[FieldMatch] | None:
        """Per-event predicate of ``other`` given that its parent matched,
        or None if it cannot be expressed (then it is not excluded)."""
        key = id(other)
        if key not in self._excl_cache:
            self._excl_cache[key] = self._compute_exclusion_terms(other)
        terms, reason = self._excl_cache[key]
        if reason is not None:
            notes.append(f"exclusive: {why} {other.get('id')} {reason}; "
                         "events it would take are not excluded")
        return terms

    def _compute_exclusion_terms(self, other: Any) -> tuple[list[FieldMatch] | None, str | None]:
        if any(other.find(t) is not None for t in _STATEFUL_TAGS) or other.get("frequency"):
            return None, "is stateful (frequency / if_matched_*)"
        scratch: list[str] = []
        terms = self._matches_from_rule(other, scratch)
        if not terms or scratch or self._semantic_gaps(other, is_self=False):
            return None, "cannot be expressed exactly"
        return terms, None

    def _earlier_sibling_exclusions(
        self, parent_id: int, rule_el: Any, notes: list[str]
    ) -> list[tuple[int, list[FieldMatch]]]:
        if not self.exclusive:
            return []
        out: list[tuple[int, list[FieldMatch]]] = []
        for sib in self._children.get(parent_id, []):
            if sib is rule_el:
                break
            terms = self._exclusion_terms(sib, "earlier sibling", notes)
            if terms is not None:
                out.append((int(sib.get("id")), terms))
        return out

    def _with_child_exclusions(
        self, rule_el: Any, alts: list[_Alt], notes: list[str], skip: Any = None
    ) -> list[_Alt]:
        rid = int(rule_el.get("id", "-1"))
        negs: list[tuple[int, list[FieldMatch]]] = []
        for child in self._children.get(rid, []):
            if child is skip:
                continue
            terms = self._exclusion_terms(child, "child rule", notes)
            if terms is not None:
                negs.append((int(child.get("id")), terms))
        return [_Alt(pos=a.pos, neg=_dedupe_negs([*a.neg, *negs])) for a in alts]

    def _matches_from_rule(self, rule_el: Any, notes: list[str]) -> list[FieldMatch]:
        out: list[FieldMatch] = []

        # Decoder / pre-decoder constraints. Field names follow Wazuh's own
        # alert/archive JSON (``decoder.name``, ``predecoder.program_name``).
        decoded_el = rule_el.find("decoded_as")
        if decoded_el is not None and _text(decoded_el):
            out.append(
                FieldMatch(field="decoder.name", modifiers=[Modifier.EQUALS],
                           values=[_text(decoded_el)])
            )
        for pn_el in rule_el.findall("program_name"):
            text = _pattern_text(pn_el)
            if not text.strip():
                continue
            if (pn_el.get("type") or "osmatch").lower() == "pcre2":
                out.append(FieldMatch(field="predecoder.program_name",
                                      modifiers=[Modifier.RE], values=[text],
                                      negated=pn_el.get("negate") == "yes"))
                continue
            # program_name is isolated by the pre-decoder, so anchors are exact.
            res = translate_osmatch(text, "predecoder.program_name",
                                    pn_el.get("negate") == "yes", exact_anchors=True)
            notes.extend(res.approximations)
            if res.match is not None:
                out.append(res.match)

        for tag, target in _STATIC_FIELD_TAGS.items():
            for el in rule_el.findall(tag):
                text = _pattern_text(el)
                if not text.strip():
                    continue
                negated = el.get("negate") == "yes"
                if (el.get("type") or "osmatch").lower() == "pcre2":
                    out.append(FieldMatch(field=target, modifiers=[Modifier.RE],
                                          values=[text], negated=negated))
                    continue
                # Decoded fields hold just the value, so anchors are exact.
                res = translate_osmatch(text, target, negated, exact_anchors=True)
                notes.extend(res.approximations)
                if res.match is not None:
                    out.append(res.match)

        for match_el in rule_el.findall("match"):
            text = _pattern_text(match_el)
            if not text.strip():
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
            text = _pattern_text(regex_el)
            if not text.strip():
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
            text = _pattern_text(field_el)
            if not fname or not text.strip():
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


def _dedupe_negs(
    negs: list[tuple[int, list[FieldMatch]]],
) -> list[tuple[int, list[FieldMatch]]]:
    seen: set[int] = set()
    out = []
    for rid, terms in negs:
        if rid not in seen:
            seen.add(rid)
            out.append((rid, terms))
    return out


def _combine(left: list[_Alt], right: list[_Alt], notes: list[str]) -> list[_Alt]:
    """AND two predicates given as OR-alternatives (cross product)."""
    combined: list[_Alt] = []
    seen: set[str] = set()
    for a in left:
        for b in right:
            alt = _Alt(pos=[*a.pos, *b.pos], neg=_dedupe_negs([*a.neg, *b.neg]))
            key = repr(
                ([m.model_dump() for m in alt.pos], [rid for rid, _ in alt.neg])
            )
            if key not in seen:
                seen.add(key)
                combined.append(alt)
    if len(combined) > _MAX_ALTERNATIVES:
        notes.append(
            f"if_sid chain expands to {len(combined)} alternatives (> {_MAX_ALTERNATIVES}); "
            "parent conditions dropped, the query is broader than the Wazuh rule"
        )
        return list(right) or [_Alt()]
    return combined


def build_children(roots: list[Any]) -> dict[int, list[Any]]:
    """Parent id → child rule elements, in Wazuh load order.

    A rule is a child of every id in its ``if_sid`` and of its
    ``if_matched_sid``; Wazuh evaluates children in this order and the
    first one that matches takes the event.
    """
    children: dict[int, list[Any]] = {}
    for root in roots:
        for rule_el in root.iter("rule"):
            parents: list[int] = []
            for tag in ("if_sid", "if_matched_sid"):
                for el in rule_el.findall(tag):
                    parents.extend(
                        int(t.strip()) for t in (el.text or "").split(",") if t.strip().isdigit()
                    )
            for pid in dict.fromkeys(parents):
                children.setdefault(pid, []).append(rule_el)
    return children


def _collect_vars(root: Any) -> dict[str, str]:
    return {
        el.get("name"): (el.text or "").strip()
        for el in root.iter("var")
        if el.get("name")
    }


def _expand_vars(root: Any, variables: dict[str, str]) -> None:
    """Substitute ``$NAME`` references to declared ``<var>`` values in place.

    Only names that are actually declared are replaced, so OS_Match /
    OS_Regex end anchors (``$``) are left alone.
    """
    if not variables:
        return

    def sub(text: str) -> str:
        return _VAR_REF.sub(lambda m: variables.get(m.group(1), m.group(0)), text)

    for rule_el in root.iter("rule"):
        for attr, val in list(rule_el.attrib.items()):
            if "$" in val:
                rule_el.set(attr, sub(val))
        for el in rule_el.iter():
            if el.text and "$" in el.text:
                el.text = sub(el.text)

