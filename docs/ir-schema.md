# IR schema

All models live in `src/rule_translator/ir/`. They are pydantic v2
objects with `extra="forbid"` so unexpected fields error early.

## `Rule`

```python
Rule(
    id="uuid-like",
    title="...",
    description="...",
    author=None,
    references=[],
    level=Level.MEDIUM,
    status=Status.EXPERIMENTAL,
    logsource=LogSource(...),
    detection=Detection(...),
    correlation=Correlation(...) | None,
    fields=[],
    falsepositives=[],
    tags=["attack.t1110.001", ...],
    source_format="wazuh",
    source_meta={"rule_id": 99002, "source_path": "..."},
    extensions={"wazuh": {...}},
)
```

## `LogSource`

Matches Sigma 1:1 — `product`, `service`, `category`, optional
`definition`.

## `Detection` / `Selection` / `FieldMatch`

```python
Detection(
    selections={
        "selection": Selection(
            name="selection",
            matches=[
                FieldMatch(
                    field="full_log",
                    modifiers=[Modifier.CONTAINS],
                    values=["Failed password"],
                    negated=False,
                    all_of=False,
                ),
                ...
            ],
        )
    },
    condition="selection",
    timeframe=None,
)
```

The condition is the raw Sigma condition string (`selection`,
`selection and not filter`, `1 of selection_*`, …).

## `Correlation`

```python
Correlation(
    type=CorrelationType.EVENT_COUNT,
    rules=[RuleRef(source_id="99001")],
    group_by=["src_ip"],
    timeframe=timedelta(seconds=120),
    condition_op="gte",
    condition_count=5,
    condition_field=None,  # only for value_count
    notes=[],
)
```

Sigma-correlation-rule aligned. `TEMPORAL` fires when the inner rule
hits once in the window; `TEMPORAL_ORDERED` requires the referenced
rules to fire in order.

## `WazuhExt`

```python
WazuhExt(
    rule_id=99002,
    if_sid=[],
    if_group=[],
    if_matched_sid=99001,
    if_matched_group=None,
    same_source_ip=True,
    same_source_port=False,
    same_user=False,
    same_field=[],
    different_url=False,
    different_srcip=False,
    rule_groups=["syslog", "sshd", "authentication_failures"],
    decoded_as="sshd",
    unresolved_refs=[],
)
```

Attached as `rule.extensions["wazuh"]`. The `.wazuh()` helper on `Rule`
returns a parsed `WazuhExt` instance.

## Fidelity

```python
Fidelity.EXACT          # semantics preserved
Fidelity.APPROXIMATE    # drift explained in `notes`
Fidelity.UNSUPPORTED    # no query emitted; Sigma YAML side-car for audit
Fidelity.UNVERIFIED     # LLM-assist output that did not pass verify
```
