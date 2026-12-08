# Validation lab: differential testing against Wazuh + Splunk

Unit tests check that the converter does what we *think* Wazuh does.
This lab checks what Wazuh *actually* does, by running the same events
through a real Wazuh manager (ground truth) and through the converted
queries in Splunk, and comparing the results.

## Setup

| Component | Role |
|---|---|
| `wazuh/wazuh-manager:4.14.6` (Docker, manager only) | Oracle. `wazuh-logtest` for single lines, `alerts.json` for alerts |
| Splunk Enterprise | Runs the converted SPL |
| `logger --rfc3164 -n 127.0.0.1 -P 514 -d -t <program>` | Sends test events to Wazuh's syslog input |

Wazuh `ossec.conf`:

- `<logall_json>yes</logall_json>`: every decoded event is written to
  `archives.json`, not only those that raised an alert. Without it,
  false positives of a converted query are invisible.
- An extra `<remote>` block with `<connection>syslog</connection>`,
  port 514/udp.

`logger` must use `--rfc3164`. With the default RFC 5424 format, the
Wazuh pre-decoder does not extract `program_name` and no decoder matches.

## Loop

1. Send events (`logger …`).
2. Copy `archives.json` → Splunk index `wazuh_test` and `alerts.json` →
   index `wazuh_alerts` (sourcetype `_json`). Copy the files first;
   `splunkd` cannot read them inside the Docker volume (owner uid 999,
   mode 640).
3. Convert the rules taken from the running manager
   (`docker cp wazuh-manager:/var/ossec/ruleset/rules/…`):

   ```bash
   ruletr convert rules/ --from wazuh --to splunk --map mappings/wazuh_json.yml -o out/
   ```

4. For rule N compare
   `index=wazuh_alerts rule.id=N` (truth) with
   `index=wazuh_test <out/…__N.spl>` (converted). Use `--exclusive` for
   one-to-one attribution, see below.

## Oracle findings (Wazuh 4.14.6)

Every row is pinned by a regression test in `tests/test_wazuh_semantics.py`.

| Question | Observation | Consequence in ruletr |
|---|---|---|
| Is `\|` in `<match>` a literal? | Rule 5710 (`illegal user\|invalid user`) fired on "invalid user" | OS_Match `\|` is OR |
| Is `<match>` case-sensitive? | 5710 fired on "INVALID USER" | case-insensitive (`(?i)` on regex fallbacks) |
| Are trailing spaces in patterns kept? | `<match>zzqq </match>` fired on "zzqq yes", not on "zzqq" | spaces are significant, never trimmed |
| What does `<decoded_as>sshd</decoded_as>` look like in JSON? | `decoder.name = "sshd"` | `<decoded_as>` → `decoder.name` |
| Does a root rule need a decoder? | Rule without `if_sid` fired on an event with "No decoder matched" | root rules apply to every event |
| Which rule gets an event matched by a parent and its child? | "Failed password for root" matched 5716 and its child 5760; alert was **5760** | deepest matching child wins |
| Which rule gets an event matched by two siblings? | "invalid user … Failed password" matched 5710 and 5716 (both children of 5700); alert was **5710** (earlier in the file) | first matching sibling wins |

## Independent vs. exclusive queries

Wazuh attributes every event to exactly one rule (last two rows above).
SIEM queries are independent: the converted 5716 also returns the events
Wazuh attributed to 5710 and 5760. Both are useful:

- default (independent): each query finds everything its rule describes.
- `--exclusive`: each query additionally excludes events that a child of
  the rule, or an earlier sibling under the same parent, would take. The
  result matches Wazuh's attribution, so the differential test can
  compare rule by rule and a migration does not double-alert.
