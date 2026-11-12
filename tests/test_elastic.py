"""Elastic emitter tests (KQL via pySigma + native EQL fallback)."""
from __future__ import annotations

from pathlib import Path

from rule_translator.emitters.elastic.kql import ElasticEmitter
from rule_translator.emitters.elastic.native_eql import NativeEQLEmitter
from rule_translator.ir import Fidelity
from rule_translator.parsers.sigma.parser import SigmaParser
from rule_translator.parsers.wazuh.parser import WazuhParser

FIXTURES = Path(__file__).parent / "fixtures" / "sigma"


def test_elastic_kql_simple() -> None:
    rule = SigmaParser().parse(FIXTURES / "simple_process_create.yml").rules[0]
    result = ElasticEmitter().emit(rule)
    assert result.fidelity == Fidelity.EXACT, result.notes
    assert "powershell.exe" in result.output.lower()


def test_elastic_correlation_falls_back_to_eql(wazuh_fixtures_dir: Path) -> None:
    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
        if r.source_meta["rule_id"] == 99002
    )
    result = ElasticEmitter().emit(rule)
    # Either the backend emitted correlation natively OR we fell back
    # to EQL. Both are acceptable outcomes for Phase 4 — we just
    # assert there is some output and the sigma side-car is attached.
    assert result.output
    assert result.sigma_yaml


def test_native_eql_temporal_ordered() -> None:
    # Build a temporal_ordered rule via Sigma fixture + patch.
    from datetime import timedelta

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

    rule = Rule(
        id="e" * 36,
        title="A then B",
        level=Level.MEDIUM,
        status=Status.EXPERIMENTAL,
        logsource=LogSource(product="linux"),
        detection=Detection(
            selections={
                "selection": Selection(
                    name="selection",
                    matches=[
                        FieldMatch(field="message", modifiers=[Modifier.CONTAINS], values=["B"])
                    ],
                )
            },
            condition="selection",
        ),
        correlation=Correlation(
            type=CorrelationType.TEMPORAL_ORDERED,
            rules=[RuleRef(name="A"), RuleRef(name="B")],
            group_by=["user.name"],
            timeframe=timedelta(minutes=5),
        ),
        source_format="synthetic",
    )
    emitter = NativeEQLEmitter(related_predicates={"A": 'message : "*A*"'})
    result = emitter.emit(rule)
    assert result.fidelity == Fidelity.EXACT
    out = result.output
    assert out.startswith("sequence by user.name with maxspan=300s")
    assert '[any where message : "*A*"]' in out
    # Final step defaults to the rule's own base_kql.
    assert '[any where ' in out and 'message : "*B*"' in out


def test_native_eql_event_count_emits_threshold_comment(wazuh_fixtures_dir: Path) -> None:
    rule = next(
        r for r in WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
        if r.source_meta["rule_id"] == 99002
    )
    result = NativeEQLEmitter().emit(rule)
    assert result.fidelity == Fidelity.APPROXIMATE
    assert "threshold" in result.output
    assert "threshold.value: 5" in result.output
