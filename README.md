# rule-translator (`ruletr`)

**Translate detection rules between SIEM formats — Wazuh ↔ Sigma ↔ Splunk ↔ Elastic — without rewriting them by hand.**

You feed it rule files in one format; it hands you back equivalent rules in another, with a report telling you what's exact, what's approximate, and what couldn't be translated.

---

## Why would I need this?

- **You're migrating SIEMs.** Your team has thousands of Wazuh XML rules and now runs Splunk / Elastic. Rewriting by hand is a months-long project.
- **You run multiple SIEMs.** Same detection logic, different engines. One source of truth beats drift.
- **You want to adopt Sigma.** You've got a pile of Wazuh rules and want them in the open Sigma format for reuse.
- **Your MSSP serves many customers.** Different customers run different SIEMs, but your analysts write rules once.
- **You're consolidating rulesets.** Two independent rule packs for the same SIEM would otherwise collide — `ruletr` isolates them with namespaces.

---

## The 30-second demo

```bash
# install
uv sync       # or: pip install -e .[dev]

# see what formats are supported
ruletr list formats

# convert all Wazuh rules in a folder to Splunk SPL, with field mapping
# and a JSON report of what happened
ruletr convert rules/ \
    --from wazuh --to splunk \
    --map mappings/wazuh_to_cim.yml \
    -o out/ --report out/report.json
```

That's it. `out/` now contains Splunk SPL files, plus a `report.json` listing each rule's **fidelity** (exact, approximate, unsupported) and why.

---

## What it can translate

| From ↓  To →        | Sigma YAML | Splunk SPL | Splunk `savedsearches.conf` | Elastic KQL / EQL |
|---------------------|:---:|:---:|:---:|:---:|
| **Wazuh XML**       | ✅ | ✅ | ✅ | ✅ |
| **Sigma YAML**      | ✅ (round-trip) | ✅ | ✅ | ✅ |

Includes correlation rules: Wazuh `frequency` + `timeframe` + `same_source_ip` / `different_url`, Sigma 2.x `event_count` / `value_count` / `temporal` / `temporal_ordered`.

---

## Common recipes

### 1. "I have one Wazuh rule file. Give me the Sigma equivalent."
```bash
ruletr convert sshd_rules.xml --from wazuh --to sigma -o out/
```

### 2. "Convert my whole Wazuh folder to Splunk, using Splunk CIM field names."
```bash
ruletr convert rules/ --from wazuh --to splunk \
    --map mappings/wazuh_to_cim.yml -o out/
```

### 3. "Give me one Splunk `savedsearches.conf` I can drop in."
```bash
ruletr convert rules/ --from wazuh --to splunk-savedsearches \
    --map mappings/wazuh_to_cim.yml -o out/
# → out/savedsearches.conf, all stanzas disabled by default
```

### 4. "Move Sigma community rules to Elastic KQL."
```bash
ruletr convert sigma_rules/ --from sigma --to elastic -o out/
```

### 5. "Deploy two customers' rulesets into the same Splunk safely."
```bash
ruletr convert customer_a/ --to splunk-savedsearches --namespace customer-a -o out_a/
ruletr convert customer_b/ --to splunk-savedsearches --namespace customer-b -o out_b/
# → UUIDs, stanza names, and file names are fully disjoint —
#   no collisions even if both packs have the same rule titles
```

### 6. "Migrate Wazuh rules without duplicate alerts."
```bash
ruletr convert rules/ --from wazuh --to splunk --exclusive \
    --map mappings/wazuh_json.yml -o out/
```
Wazuh gives every event to exactly one rule (the deepest matching child,
the first matching sibling). By default each translated query is
independent, so one event can match a parent and its child. With
`--exclusive` each query also excludes events a child rule or an earlier
sibling would take, reproducing Wazuh's attribution. Queries get longer;
siblings that cannot be expressed exactly (stateful correlation rules,
relaxed anchors) are listed in the report instead of excluded.

### 7. "Prove the generated rule still catches the right events."
```bash
ruletr convert sshd_rules.xml --from wazuh --to sigma -o out/
ruletr verify out/sshd_rules__99002.yml events.jsonl expected.json
# PASS/FAIL against a synthetic event stream
```

---

## Where it fits in your pipeline

```
   Analyst writes rule  ──►  Wazuh XML  ──►  ruletr convert  ──►  Splunk / Elastic / Sigma
                                                    │
                                                    └──►  report.json
                                                              │
                                                              └── fidelity + notes per rule
```

Common deployment patterns:
- **CI job** on a rules repo: every commit auto-generates target-format bundles.
- **Migration script** run once, then feed the output into Splunk's `savedsearches.conf` or Elastic's detection-rules import.
- **MSSP onboarding**: each customer gets a namespace; all deployable into the same SIEM instance.

---

## Understanding the report

Every converted rule gets a **fidelity** label so you know what's safe to deploy and what needs a human eye:

| Label         | What it means |
|---------------|---------------|
| `exact`       | The target engine expresses the same semantics. Deploy as-is. |
| `approximate` | Meaning drifted slightly (e.g. tumbling window instead of sliding, or Wazuh variable reference the parser couldn't resolve). Reason is in `notes`. Review before deploying. |
| `unsupported` | The target engine can't express this rule. No query is emitted, but the Sigma YAML side-car is still written so you can audit. |
| `unverified`  | Produced by an unaudited path (future LLM-assist mode). **Do not deploy.** |

The report (printed to the console + JSON file) also lists:
- **Unmapped fields** — fields that appeared in the rule but aren't in your field-mapping file.
- **Unresolved references** — `if_sid` / `if_matched_sid` chains pointing to rules we never saw.
- **Collisions** — rule-id / stanza-name / filename clashes that were auto-renamed so nothing silently overwrites.

---

## Real-world results

Against the official Wazuh v4.14.6 upstream ruleset (168 files, **4504 rules**):

| Target                | exact | approximate | unsupported | malformed files |
|-----------------------|------:|------------:|------------:|----------------:|
| → Sigma YAML          |  1814 |        2660 |          30 |               1 |
| → Splunk SPL          |  1811 |        2655 |          38 |               1 |
| → Splunk SPL `--exclusive` | 1402 |   3062 |          40 |               1 |

These labels are deliberately conservative: a rule is only `exact` when
nothing in the source rule (or in any of its `if_sid` ancestors) was
dropped or relaxed. Every non-exact rule carries the reason in the report.
The biggest remaining reasons:

- `<category>` (decoder type) in an ancestor rule — not translated yet.
- OS_Regex patterns passed through as PCRE (`\.`, `\w`, `\p` mean
  different things in OS_Regex).
- Level 0 rules: in Wazuh they *suppress* events; flagged so they are not
  deployed as detections by accident.
- `if_group` parents, `<list>` (CDB lists), `<hostname>` and a few other
  elements.

`if_sid` chains are flattened across files (e.g. sshd `5716` becomes
`decoder.name="sshd" AND full_log contains …`), and `<var>` references
are expanded.

Wazuh attributes each event to exactly one rule (the deepest matching
child, the first matching sibling), while SIEM queries are independent:
an event Wazuh attributes to `5760` also matches the translated `5716`.
See `docs/validation-lab.md` for the measurements.

### Field mappings

| Mapping file                  | Use when the events look like…                         |
|-------------------------------|--------------------------------------------------------|
| *(none)*                      | raw Wazuh rule field names                              |
| `mappings/wazuh_json.yml`     | Wazuh `alerts.json` / `archives.json` (e.g. indexed into Splunk as `_json`) |
| `mappings/wazuh_to_cim.yml`   | Splunk CIM data models                                  |
| `mappings/wazuh_to_ecs.yml`   | Elastic Common Schema                                   |

---

## Install

Requires Python ≥ 3.11.

```bash
# Option 1 — uv (recommended)
uv sync

# Option 2 — pip
python -m venv .venv
. .venv/Scripts/activate       # (Windows: .venv\Scripts\activate.ps1)
pip install -e .[dev]
```

Verify:
```bash
ruletr list formats
```

---

## Where to go next

- **Architecture & how to add a new format:** see `docs/architecture.md`.
- **How translations are validated against a live Wazuh + Splunk:** see `docs/validation-lab.md`.
- **IR schema reference:** see `docs/ir-schema.md`.
- **Field-mapping library:** see `mappings/` (Wazuh → ECS, ECS → CIM, Wazuh → CIM).
- **Run against real Wazuh rules:** `scripts/fetch_wazuh_rules.sh` (downloads into a gitignored folder — upstream is GPLv2 so not redistributed).

---

## License & attribution

`ruletr` itself is **Apache-2.0**. Translated rules inherit the license of whatever you fed in — in particular, Wazuh's upstream ruleset is GPLv2.

Built on top of [pySigma](https://github.com/SigmaHQ/pySigma) and its Splunk / Elasticsearch backends.
