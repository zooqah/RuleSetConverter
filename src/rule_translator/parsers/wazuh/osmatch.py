"""Wazuh OS_Match (``<match>``, default ``type="osmatch"``) → IR predicates.

OS_Match is *not* a plain substring. Its special characters are:

- ``|``  logical OR between alternatives
- ``^``  anchor: alternative must appear at the start of the text
- ``$``  anchor: alternative must appear at the end of the text
- ``!``  negation (leading)

Example: ``<match>^Failed|^error: PAM: Authentication</match>`` means
"starts with 'Failed' OR starts with 'error: PAM: Authentication'",
not the literal string ``^Failed|^error: PAM: Authentication``.

Anchor caveat
-------------
Wazuh evaluates ``<match>`` against the log *message* left after the
pre-decoder has stripped the syslog header (timestamp, hostname,
program name). Our IR field is ``full_log``, which still contains the
header. A start anchor (``^``) therefore cannot be expressed exactly
against ``full_log``; we relax it to ``contains`` and record an
approximation note. An end anchor (``$``) is exact, because the message
and ``full_log`` end at the same character.

Case sensitivity
----------------
OS_Match is case-insensitive. Verified with ``wazuh-logtest`` on Wazuh
4.14.6: rule 5710 (``<match>illegal user|invalid user</match>``) fired
on "... for INVALID USER test ...". Splunk search terms and Sigma
``contains``/``startswith``/``endswith`` are case-insensitive already;
only the regex fallback needs an explicit ``(?i)``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from rule_translator.ir import FieldMatch, Modifier

CASE_INSENSITIVE = True


@dataclass
class OsMatchResult:
    match: FieldMatch | None
    approximations: list[str] = field(default_factory=list)


def _split_alternatives(pattern: str) -> list[str]:
    return pattern.split("|")


def translate_osmatch(pattern: str, target_field: str, negated: bool) -> OsMatchResult:
    """Translate one OS_Match pattern into a single IR ``FieldMatch``."""
    notes: list[str] = []
    text = pattern.strip()

    if text.startswith("!"):
        negated = not negated
        text = text[1:]
        notes.append("OS_Match leading '!' negation applied to the whole pattern")

    parsed: list[tuple[str, str]] = []  # (kind, literal); kind in contains|start|end|exact
    for alt in _split_alternatives(text):
        if alt == "":
            notes.append(
                f"OS_Match pattern {pattern!r} has an empty alternative; "
                "it was ignored (Wazuh behaviour for empty alternatives unverified)"
            )
            continue
        starts = alt.startswith("^")
        ends = alt.endswith("$") and not alt.endswith("\\$")
        lit = alt[1 if starts else 0 : -1 if ends else None]
        if lit == "":
            continue
        if starts and ends:
            kind = "exact"
        elif starts:
            kind = "start"
        elif ends:
            kind = "end"
        else:
            kind = "contains"
        parsed.append((kind, lit))

    if not parsed:
        return OsMatchResult(match=None, approximations=notes)

    if any(k in ("start", "exact") for k, _ in parsed):
        notes.append(
            "OS_Match start anchor '^' relaxed to 'contains': Wazuh anchors to the "
            "pre-decoded message, which full_log does not isolate"
        )

    kinds = {k for k, _ in parsed}
    # Relaxed kinds: start → contains, exact → end.
    relaxed = [("contains" if k == "start" else "end" if k == "exact" else k, v) for k, v in parsed]
    relaxed_kinds = {k for k, _ in relaxed}

    if len(relaxed_kinds) == 1:
        kind = relaxed_kinds.pop()
        modifier = Modifier.CONTAINS if kind == "contains" else Modifier.ENDSWITH
        return OsMatchResult(
            match=FieldMatch(
                field=target_field,
                modifiers=[modifier],
                values=[v for _, v in relaxed],
                negated=negated,
            ),
            approximations=notes,
        )

    # Mixed kinds (e.g. "^Accepted|authenticated.$") → one regex.
    del kinds
    parts = [re.escape(v) + ("$" if k == "end" else "") for k, v in relaxed]
    regex = ("(?i)" if CASE_INSENSITIVE else "") + "(?:" + "|".join(parts) + ")"
    return OsMatchResult(
        match=FieldMatch(
            field=target_field, modifiers=[Modifier.RE], values=[regex], negated=negated
        ),
        approximations=notes,
    )
