# rule-translator

Translate detection rules between SIEM/EDR formats through a canonical
Intermediate Representation.

- Current source formats: **Wazuh XML**, **Sigma YAML** (incl.
  correlation rules)
- Current target formats: **Sigma YAML**, **Splunk SPL** (pySigma + native
  correlation), **Splunk savedsearches.conf**, **Elastic KQL / EQL**
  (pySigma Elasticsearch backend + native EQL ``sequence``/``sample``
  + threshold-rule hints)
- Planned: Sentinel KQL, QRadar AQL, Chronicle YARA-L, Elastic
  detection-rules TOML parser.

## Architecture

```
  Wazuh XML  ──► Parser  ──► Canonical IR  ──► (optional) FieldMap  ──► Emitter  ──► Sigma / SPL / ...
                              ▲
                              │
                     first-class correlation nodes
                     (event_count, value_count, temporal, temporal_ordered)
```

Rules that round-trip through Sigma use the Sigma emitter plus
pySigma-backend-splunk. Rules that Sigma cannot express (or that the
installed pySigma backend version does not support) fall back to a
hand-written native Splunk emitter. Every converted rule is tagged with
a **Fidelity** label — `exact`, `approximate`, `unsupported`, or
`unverified` — along with notes explaining any drift.

## Install

```
uv sync
# or: python -m venv .venv && . .venv/Scripts/activate && pip install -e .[dev]
```

## Usage

```
# List available formats
ruletr list formats

# Convert a single Wazuh rule file to Sigma YAML
ruletr convert path/to/rules.xml --from wazuh --to sigma -o out/

# Convert a directory to Splunk SPL via pySigma + fallback to native emitter
ruletr convert rules/ --from wazuh --to splunk -o out/ --report out/report.json

# Convert using a field mapping (e.g. Wazuh → Splunk CIM)
ruletr convert rules/ --from wazuh --to splunk --map mappings/wazuh_to_cim.yml -o out/

# Deploy two independent rulesets side-by-side via namespaces
ruletr convert vendor-a/ --from wazuh --to splunk-savedsearches \
    --namespace customer-a -o out_a/
ruletr convert vendor-b/ --from wazuh --to splunk-savedsearches \
    --namespace customer-b -o out_b/
# → stanza names, rule UUIDs, and file names are fully disjoint
#   (`[ruletr/customer-a - ...]` vs `[ruletr/customer-b - ...]`)

# Emit a single savedsearches.conf (stanzas, disabled by default)
ruletr convert rules/ --from wazuh --to splunk-savedsearches \
    --map mappings/wazuh_to_cim.yml -o out/

# Translate Sigma YAML rules into Elastic KQL / EQL
ruletr convert sigma_rules/ --from sigma --to elastic -o out/

# Convert Wazuh → Sigma then run that Sigma through the verify harness
ruletr convert rules/foo.xml --from wazuh --to sigma -o out/
ruletr verify out/foo__12345.yml events.jsonl expected.json

# Verify an emitted Sigma rule against a synthetic event stream
ruletr verify out/sshd_bruteforce__99002.sigma.yml events.jsonl expected.json
```

## Fidelity labels

| label | meaning |
|--|--|
| `exact` | Target engine expresses the same semantics. |
| `approximate` | Semantics drift (e.g. tumbling window instead of sliding); `notes` explains the drift. |
| `unsupported` | Target cannot express the rule; no query emitted. Sigma YAML side-car is still written for audit. |
| `unverified` | Produced by an unaudited path (e.g. LLM-assist) and did not pass `ruletr verify`. **Do not deploy.** |

## Fixtures and the Wazuh ruleset

`tests/fixtures/wazuh/` contains **synthetic** Wazuh-syntax rules
authored for this project (Apache-2.0). They exercise the Phase 1 code
paths: simple match, field regex, if_sid chain, if_matched_sid temporal
correlation, frequency+timeframe event-count correlation, unresolved
chain.

**The upstream Wazuh ruleset (`wazuh/wazuh` → `ruleset/rules/`) is
licensed under GPLv2 and is NOT redistributed with this repository.**
To exercise rule-translator against real Wazuh rules, run:

```
scripts/fetch_wazuh_rules.sh            # default: v4.9.0
WAZUH_BRANCH=v4.10.0 scripts/fetch_wazuh_rules.sh
```

The script downloads into `tests/fixtures/_upstream/wazuh/` which is
gitignored. Integration tests against upstream data are only run when
`pytest -m integration` is used — CI stays on synthetic fixtures by
default.

## Phase status

- **Phase 1 ✓** — IR, Wazuh parser, Sigma emitter, Splunk emitters,
  CLI, verify harness, synthetic fixtures.
- **Phase 2 ✓** — Real Wazuh→ECS→CIM mapping library with chained
  composition (`extends:`), `savedsearches.conf` output format with
  batch combination, `finalize_batch` emitter hook.
- **Phase 3 ✓** — Extended native correlation: `different_url` /
  `different_srcip` parse to `VALUE_COUNT` and emit `streamstats dc(X)`;
  opt-in tumbling-window mode (`SplunkNativeEmitter(window_mode="tumbling")`)
  with APPROXIMATE labelling; `temporal_ordered` cascading-streamstats
  SPL (callers supply `related_predicates`).
- **Phase 4 ✓** — Sigma parser (single rule + correlation rule with
  inner-selection inlining), Elastic target via pySigma +
  `pysigma-backend-elasticsearch`, native EQL emitter for correlation
  (`sequence` / `sample` / threshold-rule config comments).

## License

Apache-2.0 for this project. Note that generated rules carry no new
license from this tool — their licensing is inherited from the source
rules you give it. Wazuh's upstream ruleset is GPLv2.
