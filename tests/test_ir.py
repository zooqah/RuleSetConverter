"""Smoke tests for IR model construction."""
from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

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


def _make_rule(**overrides):
    base = dict(
        id="11111111-1111-1111-1111-111111111111",
        title="t",
        level=Level.MEDIUM,
        status=Status.EXPERIMENTAL,
        logsource=LogSource(product="linux", service="sshd"),
        detection=Detection(
            selections={
                "selection": Selection(
                    name="selection",
                    matches=[
                        FieldMatch(
                            field="full_log",
                            modifiers=[Modifier.CONTAINS],
                            values=["Failed password"],
                        )
                    ],
                )
            },
            condition="selection",
        ),
        source_format="wazuh",
    )
    base.update(overrides)
    return Rule(**base)


def test_rule_minimal() -> None:
    r = _make_rule()
    assert r.title == "t"
    assert r.detection.selections["selection"].matches[0].values == ["Failed password"]


def test_correlation_event_count() -> None:
    corr = Correlation(
        type=CorrelationType.EVENT_COUNT,
        rules=[RuleRef(source_id="99001")],
        group_by=["src_ip"],
        timeframe=timedelta(seconds=120),
        condition_op="gte",
        condition_count=5,
    )
    r = _make_rule(correlation=corr)
    assert r.correlation is not None
    assert r.correlation.condition_count == 5


def test_extra_fields_forbidden() -> None:
    with pytest.raises(ValidationError):
        LogSource(product="linux", unknown="x")  # type: ignore[call-arg]


def test_wazuh_ext_roundtrip() -> None:
    r = _make_rule(
        extensions={
            "wazuh": {
                "rule_id": 99001,
                "if_sid": [],
                "if_group": [],
                "if_matched_sid": None,
                "if_matched_group": None,
                "same_source_ip": True,
                "same_source_port": False,
                "same_user": False,
                "same_field": [],
                "different_url": False,
                "different_srcip": False,
                "rule_groups": ["sshd"],
                "decoded_as": "sshd",
                "unresolved_refs": [],
            }
        },
    )
    wz = r.wazuh()
    assert wz is not None
    assert wz.rule_id == 99001
    assert wz.same_source_ip is True
