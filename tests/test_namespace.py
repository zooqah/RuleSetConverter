"""Namespace + collision tests."""
from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from rule_translator.cli import app
from rule_translator.namespace import (
    namespaced_file_stem,
    namespaced_stanza_prefix,
    namespaced_uuid,
    validate_namespace,
)
from rule_translator.pipeline import convert_path

RUNNER = CliRunner()


# ---------------------------------------------------------------------------
# namespace primitives
# ---------------------------------------------------------------------------
def test_validate_namespace_accepts_valid() -> None:
    for ns in ["customer-a", "cust_42", "abc", "a1_b2-c3"]:
        assert validate_namespace(ns) == ns


def test_validate_namespace_rejects_invalid() -> None:
    for ns in ["", "UPPER", "with space", "has.dot", "x" * 33, "ok!"]:
        with pytest.raises(ValueError, match="invalid namespace"):
            validate_namespace(ns)


def test_uuid_differs_across_namespaces() -> None:
    base = "073903ac-2c18-2bf7-a7bc-64f78668ff01"
    a = namespaced_uuid("customer-a", base)
    b = namespaced_uuid("customer-b", base)
    plain = namespaced_uuid(None, base)
    assert a != b != plain
    # Deterministic
    assert namespaced_uuid("customer-a", base) == a


def test_file_stem_and_stanza_prefix() -> None:
    assert namespaced_file_stem(None, "x") == "x"
    assert namespaced_file_stem("tenant-1", "x") == "tenant-1__x"
    assert namespaced_stanza_prefix(None) == "ruletr"
    assert namespaced_stanza_prefix("tenant-1") == "ruletr/tenant-1"


# ---------------------------------------------------------------------------
# Pipeline isolation under namespaces
# ---------------------------------------------------------------------------
def test_different_namespaces_produce_different_ids(
    tmp_path: Path, wazuh_fixtures_dir: Path
) -> None:
    out_a = tmp_path / "a"
    out_b = tmp_path / "b"
    r_a = convert_path(
        wazuh_fixtures_dir / "sshd_bruteforce.xml",
        out_a,
        source="wazuh",
        target="sigma",
        namespace="customer-a",
    )
    r_b = convert_path(
        wazuh_fixtures_dir / "sshd_bruteforce.xml",
        out_b,
        source="wazuh",
        target="sigma",
        namespace="customer-b",
    )
    ids_a = {r.rule_id for r in r_a.rules}
    ids_b = {r.rule_id for r in r_b.rules}
    assert ids_a.isdisjoint(ids_b)
    assert r_a.namespace == "customer-a"
    assert r_b.namespace == "customer-b"


def test_namespace_prefixes_output_filenames(
    tmp_path: Path, wazuh_fixtures_dir: Path
) -> None:
    out = tmp_path / "out"
    convert_path(
        wazuh_fixtures_dir / "sshd_bruteforce.xml",
        out,
        source="wazuh",
        target="sigma",
        namespace="tenant-7",
    )
    produced = [p.name for p in out.iterdir()]
    assert all(name.startswith("tenant-7__") for name in produced), produced


# ---------------------------------------------------------------------------
# Collision detection + auto-resolution
# ---------------------------------------------------------------------------
def test_rule_id_collision_auto_suffixed(tmp_path: Path) -> None:
    # Two synthetic Wazuh files containing the same rule_id + title →
    # same IR UUID. Pipeline must rename the second occurrence and
    # record a CollisionReport entry.
    src = tmp_path / "src"
    src.mkdir()
    rule_xml = (
        "<group name='test,'>\n"
        "  <rule id='40001' level='5'>\n"
        "    <match>same match</match>\n"
        "    <description>Duplicate rule</description>\n"
        "  </rule>\n"
        "</group>\n"
    )
    (src / "a.xml").write_text(rule_xml)
    (src / "b.xml").write_text(rule_xml)

    out = tmp_path / "out"
    report = convert_path(src, out, source="wazuh", target="sigma")
    assert len(report.rules) == 2
    assert len(report.collisions) == 1
    col = report.collisions[0]
    assert col.kind == "rule_id"
    assert col.renamed_to.endswith("-2")

    # Both files are written — second one carries the renamed id.
    files = list(out.iterdir())
    assert len(files) == 2


def test_savedsearches_duplicate_stanza_gets_counter(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    # Two rules with different ids but identical description → same
    # stanza title. Finalize must dedupe with ` (2)`.
    (src / "a.xml").write_text(
        "<group name='t,'><rule id='50001' level='5'>"
        "<match>x</match><description>Duplicate name</description></rule></group>"
    )
    (src / "b.xml").write_text(
        "<group name='t,'><rule id='50002' level='5'>"
        "<match>y</match><description>Duplicate name</description></rule></group>"
    )
    out = tmp_path / "out"
    convert_path(src, out, source="wazuh", target="splunk-savedsearches")
    conf = (out / "savedsearches.conf").read_text(encoding="utf-8")
    assert "[ruletr - Duplicate name]" in conf
    assert "[ruletr - Duplicate name (2)]" in conf


def test_savedsearches_namespace_in_stanza(tmp_path: Path, wazuh_fixtures_dir: Path) -> None:
    out = tmp_path / "out"
    convert_path(
        wazuh_fixtures_dir / "sshd_bruteforce.xml",
        out,
        source="wazuh",
        target="splunk-savedsearches",
        namespace="tenant-9",
    )
    conf = (out / "savedsearches.conf").read_text(encoding="utf-8")
    assert "[ruletr/tenant-9 -" in conf


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def test_cli_rejects_invalid_namespace(wazuh_fixtures_dir: Path, tmp_path: Path) -> None:
    result = RUNNER.invoke(
        app,
        [
            "convert",
            str(wazuh_fixtures_dir / "sshd_bruteforce.xml"),
            "--from", "wazuh",
            "--to", "sigma",
            "-o", str(tmp_path / "out"),
            "--namespace", "UPPERCASE",
        ],
    )
    assert result.exit_code != 0
    assert "invalid namespace" in result.stdout.lower()


def test_cli_accepts_valid_namespace(wazuh_fixtures_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = RUNNER.invoke(
        app,
        [
            "convert",
            str(wazuh_fixtures_dir / "sshd_bruteforce.xml"),
            "--from", "wazuh",
            "--to", "sigma",
            "-o", str(out),
            "--namespace", "tenant-x",
        ],
    )
    assert result.exit_code == 0, result.stdout
    assert any(p.name.startswith("tenant-x__") for p in out.iterdir())
