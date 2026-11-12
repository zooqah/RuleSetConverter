"""Namespace helpers.

A namespace is an optional operator-chosen string that gets stirred
into every identifier a batch produces — rule UUIDs, Splunk stanza
names, output file names, etc. It prevents two independent rulesets
from colliding in the target SIEM when they're deployed side by side.

Format: lowercase letters, digits, dash, underscore, 1-32 chars.
"""
from __future__ import annotations

import hashlib
import re

_NAMESPACE_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def validate_namespace(ns: str) -> str:
    """Validate a namespace, return it unchanged on success."""
    if not _NAMESPACE_RE.fullmatch(ns):
        raise ValueError(
            f"invalid namespace {ns!r}: must match ^[a-z0-9_-]{{1,32}}$"
        )
    return ns


def namespaced_uuid(namespace: str | None, rule_id: str) -> str:
    """Rewrite an IR rule.id so it is unique within the namespace.

    When no namespace is given the id is returned unchanged; otherwise
    it is hashed with the namespace prefix so two sources never collide
    even if their raw ids match.
    """
    if not namespace:
        return rule_id
    h = hashlib.sha1(f"{namespace}:{rule_id}".encode()).hexdigest()  # noqa: S324
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def namespaced_file_stem(namespace: str | None, stem: str) -> str:
    """Prefix a file stem with the namespace, if any."""
    return f"{namespace}__{stem}" if namespace else stem


def namespaced_stanza_prefix(namespace: str | None) -> str:
    """Return the ``[ruletr - ...]`` prefix with optional namespace segment."""
    return f"ruletr/{namespace}" if namespace else "ruletr"
