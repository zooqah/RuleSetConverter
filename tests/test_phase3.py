"""Phase 3 tests: different_url → value_count, tumbling mode,
temporal_ordered cascade."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from rule_translator.emitters.splunk.native import SplunkNativeEmitter
from rule_translator.ir import (
    Correlation,
    CorrelationType,
    Detection,
    FieldMatch,
    Fidelity,
    Level,
    LogSource,
    Modifier,
    Rule,
    RuleRef,
    Selection,
    Status,
)
from rule_translator.parsers.wazuh.parser import WazuhParser


def test_different_url_becomes_value_count(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "web_different_url.xml").rules
    scan_rule = next(r for r in rules if r.source_meta["rule_id"] == 99301)
    assert scan_rule.correlation is not None
    assert scan_rule.correlation.type == CorrelationType.VALUE_COUNT
    assert scan_rule.correlation.condition_field == "url"
    assert scan_rule.correlation.condition_count == 10
    assert scan_rule.correlation.group_by == ["src_ip"]


def test_different_url_native_spl(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "web_different_url.xml").rules
    scan_rule = next(r for r in rules if r.source_meta["rule_id"] == 99301)
    result = SplunkNativeEmitter().emit(scan_rule)
    assert result.fidelity == Fidelity.EXACT
    assert "streamstats dc(url)" in result.output
    assert "time_window=60s" in result.output
    assert "by src_ip" in result.output
    assert ">= 10" in result.output


def test_tumbling_mode_marks_approximate(wazuh_fixtures_dir: Path) -> None:
    rules = WazuhParser().parse(wazuh_fixtures_dir / "sshd_bruteforce.xml").rules
    corr_rule = next(r for r in rules if r.source_meta["rule_id"] == 99002)
    result = SplunkNativeEmitter(window_mode="tumbling").emit(corr_rule)
    assert result.fidelity == Fidelity.APPROXIMATE
    assert "bin _time span=120s" in result.output
    assert "| stats count" in result.output
    assert any("tumbling" in n for n in result.notes)


def test_temporal_ordered_cascade() -> None:
    # Construct a 3-step temporal_ordered rule directly (no parser path).
    def _sel(name: str, field: str, val: str) -> Selection:
        return Selection(
            name=name,
            matches=[FieldMatch(field=field, modifiers=[Modifier.CONTAINS], values=[val])],
        )

    rule = Rule(
        id="r3" * 18,
        title="A then B then C",
        level=Level.HIGH,
        status=Status.EXPERIMENTAL,
        logsource=LogSource(product="linux"),
        detection=Detection(
            selections={"selection": _sel("selection", "message", "C")},
            condition="selection",
        ),
        correlation=Correlation(
            type=CorrelationType.TEMPORAL_ORDERED,
            rules=[RuleRef(name="A"), RuleRef(name="B"), RuleRef(name="C")],
            group_by=["user"],
            timeframe=timedelta(minutes=5),
        ),
        source_format="synthetic",
    )
    emitter = SplunkNativeEmitter(
        related_predicates={
            "A": 'message="*A*"',
            "B": 'message="*B*"',
            # C defaults to the rule's own base_search.
        }
    )
    result = emitter.emit(rule)
    assert result.fidelity == Fidelity.EXACT
    out = result.output
    assert '(message="*A*") OR (message="*B*")' in out
    assert "case(" in out
    assert "sort 0 _time" in out
    # Two preceding-step streamstats (for A and B).
    assert out.count("streamstats count(eval(_rt_step=") == 2
    assert "by user" in out
    assert "_rt_step=3" in out
    assert "_rt_seen_1 >= 1 AND _rt_seen_2 >= 1" in out


def test_temporal_ordered_missing_predicate_is_unsupported() -> None:
    rule = Rule(
        id="r3" * 18,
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
            group_by=[],
            timeframe=timedelta(minutes=5),
        ),
        source_format="synthetic",
    )
    result = SplunkNativeEmitter().emit(rule)  # no related_predicates
    assert result.fidelity == Fidelity.UNSUPPORTED
    assert any("predicate available" in n for n in result.notes)
