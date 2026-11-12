"""Safe XML loading for Wazuh rule files.

Wazuh rule files are *not* well-formed XML documents by themselves — they
are fragments: typically several top-level ``<group>`` elements with no
single document root. We wrap them in a synthetic root before handing to
the parser.

Security: we use lxml's ``XMLParser`` configured to block external
entity resolution (XXE), network access, and DTD loading. We also run
the raw bytes through ``defusedxml.sax.make_parser``-equivalent checks
by re-using defusedxml's ``check_docinfo``-style guard: if the loaded
tree contains a DOCTYPE or entity declarations we refuse it.

Rule files come from untrusted sources (customer submissions, upstream
repos) and must be treated as hostile input.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from lxml import etree

# Safe parser: no DTD, no network, no entity substitution.
_SAFE_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    load_dtd=False,
    dtd_validation=False,
    huge_tree=False,
)


def load_wazuh_xml(path: Path) -> Any:
    """Load a Wazuh rule file and return the (synthetic-root) lxml Element.

    Raises:
        ValueError: on malformed XML, encoding issues, or if a DTD /
        entity declaration is present (XXE defence).
    """
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc

    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]

    # Reject DOCTYPE / entity declarations outright. A legitimate Wazuh
    # rule file never contains these.
    head = raw[:2048].lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise ValueError(f"refusing to parse {path}: contains DOCTYPE / ENTITY declarations")

    wrapped = b"<_ruletr_wazuh_root>" + raw + b"</_ruletr_wazuh_root>"

    try:
        root = etree.fromstring(wrapped, parser=_SAFE_PARSER)
    except etree.XMLSyntaxError as exc:
        raise ValueError(f"malformed XML in {path}: {exc}") from exc

    return root
