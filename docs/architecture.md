# Architecture

## Hard rule: no direct N×M translation

A direct Wazuh→Splunk translator becomes a maintenance disaster the
moment you add a third format. Everything goes through:

```
  Source format ──► Parser ──► IR ──► Emitter ──► Target format
```

The IR is the single contract. Parsers only need to know how to read
their format; emitters only need to know how to write theirs. Field
mappings sit between the two as a separate layer so the same mapping
file can be reused across targets.

## IR

The IR is loosely a Sigma data model — logsource, detection selections,
condition, status, level, tags — with two additions:

1. **First-class correlation nodes**. A `Correlation` on a rule can be
   `event_count`, `value_count`, `temporal`, or `temporal_ordered`. The
   semantics are Sigma-compatible. Wazuh's `frequency` /
   `if_matched_sid` / `same_source_ip` construct maps directly onto
   `event_count` with `group_by=[src_ip]`.

2. **Per-format extension bags**. `rule.extensions["wazuh"]` carries a
   typed `WazuhExt` blob that preserves things like `if_sid` chains,
   `different_srcip`, and `unresolved_refs`. Anything an emitter might
   need beyond the Sigma model lives here.

## Emission strategy

For rules that round-trip cleanly through Sigma, we serialize the IR to
Sigma YAML and let pySigma plus its backend plugin emit the target
query. For rules Sigma cannot express — or cannot *yet* express in the
installed pySigma version — a native emitter takes over. The dispatcher
sits in `emitters/splunk/pysigma_backend.py`: it tries pySigma first,
and only on conversion failure does it hand the rule to the native
emitter. Both paths produce a `Fidelity` label that flows to the
report.

## Correlation translation

Wazuh correlation rules usually have no `<match>` of their own — the
parent rule's match is what gets counted. Our parser detects this and
*inlines* the parent's match terms as the current rule's inner
selection. The correlation document then counts hits of that inner
selection, which matches Wazuh's runtime behavior.

For sliding windows in Splunk we use `streamstats time_window=…`, which
is EXACT-ish. Tumbling windows (`bin _time span=… | stats`) silently
miss cross-boundary events and are only used as an opt-in fallback
(`SplunkNativeEmitter(window_mode="tumbling")`); the report flags them
APPROXIMATE with the reason.

Wazuh's `different_url` / `different_srcip` are preserved through to
IR as a `VALUE_COUNT` correlation with `condition_field` set to the
differing field, and the native emitter produces
`streamstats dc(<field>) time_window=…` — semantically equivalent to
Wazuh's runtime behaviour.

`temporal_ordered` (Sigma 2.x correlation) is emitted as a cascading
`streamstats count(eval(_rt_step=i))` chain where each intermediate
step must have been observed in the preceding window before the final
step can fire. Because the emitter only sees one rule at a time, the
caller supplies predicates for the referenced rules via the
`related_predicates` constructor argument. Without that mapping, the
rule is labelled UNSUPPORTED rather than silently producing a wrong
query.

## Verify harness

Emitting a query is not enough — a converter can produce syntactically
valid output that is semantically wrong. The `verify` command runs an
emitted Sigma rule against a handwritten event stream and compares the
matches to an expected set. For Phase 1 the evaluator supports plain
selections and `event_count` / `value_count` / `temporal` correlation
with sliding windows.

Native Splunk SPL outputs cannot be verified locally; we mark them so
in the report and rely on the Sigma side-car (which still represents
the rule's IR) for pre-deployment review.

## Plugin model

Parsers and emitters are classes registered in `registry.py`. The
registry also scans Python entry points so external packages can add
support for new formats without forking the repo:

```toml
[project.entry-points."rule_translator.parsers"]
myformat = "mypkg.parser:MyParser"
```

## Security

- All XML parsing goes through `defusedxml` with external entities,
  DTDs, and entity expansion disabled. Rule files are treated as
  untrusted input.
- No input is ever handed to `eval` / `exec` or to a shell. The tiny
  Sigma evaluator builds a Python expression from a strict token
  whitelist (`and`, `or`, `not`, `(`, `)`, `True`, `False`) and then
  evaluates it with `eval(expr, {"__builtins__": {}}, {})`. Even then
  no user data enters the expression — only selection names resolve to
  `True`/`False`.
