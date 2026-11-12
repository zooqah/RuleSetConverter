"""Security tests: hostile input rejection.

Rule files come from untrusted sources. We must refuse DOCTYPE,
external entities, and entity-expansion payloads outright — never
let them touch an XML parser that could resolve them.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from rule_translator.parsers.wazuh.xml_loader import load_wazuh_xml


def test_rejects_doctype(tmp_path: Path) -> None:
    path = tmp_path / "evil.xml"
    path.write_bytes(
        b'<?xml version="1.0"?>\n'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
        b"<group><rule id='1' level='1'><match>x</match></rule></group>\n"
    )
    with pytest.raises(ValueError, match="DOCTYPE"):
        load_wazuh_xml(path)


def test_rejects_entity_declaration(tmp_path: Path) -> None:
    path = tmp_path / "evil.xml"
    path.write_bytes(
        b'<?xml version="1.0"?>\n'
        b'<!ENTITY xxe "boom">\n'
        b"<group><rule id='1' level='1'><match>x</match></rule></group>\n"
    )
    with pytest.raises(ValueError, match="ENTITY"):
        load_wazuh_xml(path)


def test_rejects_billion_laughs(tmp_path: Path) -> None:
    """Classic entity-expansion DoS. We refuse on the DOCTYPE itself,
    well before any expansion can happen."""
    path = tmp_path / "evil.xml"
    path.write_bytes(
        b'<?xml version="1.0"?>\n'
        b"<!DOCTYPE lolz [\n"
        b'  <!ENTITY lol "lol">\n'
        b'  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        b"]>\n"
        b"<group><rule id='1' level='1'><match>&lol1;</match></rule></group>\n"
    )
    with pytest.raises(ValueError, match="DOCTYPE"):
        load_wazuh_xml(path)


def test_utf8_bom_tolerated(tmp_path: Path) -> None:
    path = tmp_path / "bom.xml"
    path.write_bytes(
        b"\xef\xbb\xbf"
        b"<group name='t'><rule id='9' level='3'><match>ok</match>"
        b"<description>bom tolerated</description></rule></group>"
    )
    root = load_wazuh_xml(path)
    # Should parse cleanly — synthetic root wraps the group.
    assert root.find(".//rule").get("id") == "9"
