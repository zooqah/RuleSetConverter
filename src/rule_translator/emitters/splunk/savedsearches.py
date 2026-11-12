"""Splunk savedsearches.conf emitter.

Wraps per-rule SPL (produced by the pySigma-backed Splunk emitter, with
automatic fallback to the native emitter for correlation) into stanzas
of a ``savedsearches.conf`` file.

Reference: Splunk docs — "savedsearches.conf" + "Configure scheduled
alerts" (https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf).

Each stanza we emit looks like::

    [ruletr - sshd: possible brute force attack]
    search = (full_log="*Failed password*") | streamstats count ...
    description = sshd: possible brute force attack
    dispatch.earliest_time = -5m
    dispatch.latest_time = now
    enableSched = 1
    cron_schedule = */5 * * * *
    alert_type = number of events
    alert_comparator = greater than
    alert_threshold = 0
    disabled = 1

Fields and defaults:

- ``disabled = 1`` by default so no search auto-runs on import; the
  operator reviews and enables.
- ``enableSched = 1`` and a conservative 5-minute cron so, once enabled,
  the schedule is sane.
- ``dispatch.earliest_time``: for correlation rules we use the
  rule's timeframe (rounded up); for plain rules we default to -5m.
- Rule UUID from the IR is stored in a ``ruletr.rule_id`` custom key
  for traceability back to the source rule.
"""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from rule_translator.emitters.base import BaseEmitter
from rule_translator.emitters.splunk.pysigma_backend import SplunkEmitter
from rule_translator.ir import EmitResult, Fidelity, Rule
from rule_translator.namespace import namespaced_stanza_prefix


def _escape_conf_value(v: str) -> str:
    """Escape a value for a Splunk .conf line.

    Rules we honour:
      - Newlines are converted to a trailing backslash continuation
        (Splunk .conf supports line continuation) — we collapse them
        to spaces to keep each stanza on single logical lines, which
        is friendlier for human review.
      - Equal signs don't need escaping in values.
    """
    return v.replace("\r\n", " ").replace("\n", " ").strip()


def _stanza_name(rule: Rule, namespace: str | None) -> str:
    # Human title; prefix with ``ruletr`` (or ``ruletr/<ns>``) so
    # stanzas filter cleanly in the Splunk UI and never collide across
    # independent deployments.
    title = rule.title.strip() or f"rule-{rule.id[:8]}"
    safe = title.replace("\n", " ").replace("]", "")
    return f"{namespaced_stanza_prefix(namespace)} - {safe}"


def _earliest_for(rule: Rule) -> str:
    if rule.correlation is not None:
        td = rule.correlation.timeframe
        # Round up to the next whole minute, min 5 minutes.
        minutes = max(5, int((td + timedelta(seconds=59)).total_seconds() // 60))
        return f"-{minutes}m"
    return "-5m"


def _severity_to_alert_severity(rule: Rule) -> str:
    """Map IR level → Splunk alert.severity (1=low … 6=fatal)."""
    return {
        "informational": "2",
        "low": "3",
        "medium": "4",
        "high": "5",
        "critical": "6",
    }.get(rule.level.value, "4")


class SplunkSavedsearchesEmitter(BaseEmitter):
    name = "splunk-savedsearches"
    output_format = "conf"
    file_extension = ".conf"
    combined_output = True

    def __init__(self) -> None:
        self._inner = SplunkEmitter()
        # Pipeline sets this attribute before calling emit().
        self.namespace: str | None = None

    def emit(self, rule: Rule) -> EmitResult:
        inner = self._inner.emit(rule)
        # Compose stanza text from the inner SPL. Keep the inner's
        # fidelity / notes / sigma_yaml intact.
        if inner.fidelity == Fidelity.UNSUPPORTED or not inner.output:
            # Emit a disabled stanza with a WARNING key so the operator
            # sees it, but no `search` line that could run.
            stanza = (
                f"[{_stanza_name(rule, self.namespace)}]\n"
                f"description = UNSUPPORTED — no query emitted. See .sigma.yml side-car.\n"
                f"disabled = 1\n"
                f"ruletr.rule_id = {rule.id}\n"
                f"ruletr.fidelity = unsupported\n"
            )
            return EmitResult(
                rule_id=rule.id,
                source_format=rule.source_format,
                target_format=self.name,
                output=stanza,
                fidelity=inner.fidelity,
                notes=inner.notes,
                unmapped_fields=inner.unmapped_fields,
                sigma_yaml=inner.sigma_yaml,
            )

        description = _escape_conf_value(rule.description or rule.title)
        spl = _escape_conf_value(inner.output)

        stanza_lines = [
            f"[{_stanza_name(rule, self.namespace)}]",
            f"search = {spl}",
            f"description = {description}",
            f"dispatch.earliest_time = {_earliest_for(rule)}",
            "dispatch.latest_time = now",
            "enableSched = 1",
            "cron_schedule = */5 * * * *",
            "alert_type = number of events",
            "alert_comparator = greater than",
            "alert_threshold = 0",
            f"alert.severity = {_severity_to_alert_severity(rule)}",
            "disabled = 1",
            f"ruletr.rule_id = {rule.id}",
            f"ruletr.fidelity = {inner.fidelity.value}",
        ]
        if rule.tags:
            stanza_lines.append(f"ruletr.tags = {','.join(rule.tags)}")

        stanza = "\n".join(stanza_lines) + "\n"
        return EmitResult(
            rule_id=rule.id,
            source_format=rule.source_format,
            target_format=self.name,
            output=stanza,
            fidelity=inner.fidelity,
            notes=inner.notes,
            unmapped_fields=inner.unmapped_fields,
            sigma_yaml=inner.sigma_yaml,
        )

    def finalize_batch(
        self,
        results: list[tuple[Rule, EmitResult]],
        output_dir: Path,
    ) -> Path | None:
        if not results:
            return None
        header = (
            "# savedsearches.conf — generated by rule-translator (ruletr).\n"
            "# Each stanza is disabled by default. Review before enabling.\n"
            "# ruletr.rule_id and ruletr.fidelity are custom keys for traceability.\n"
            "\n"
        )
        # Resolve duplicate stanza headers by appending ` (2)`, ` (3)`,
        # etc. Splunk silently keeps only the *last* occurrence of a
        # duplicate stanza, which would quietly drop rules.
        seen_headers: dict[str, int] = {}
        resolved_bodies: list[str] = []
        for _, r in results:
            if not r.output:
                continue
            lines = r.output.splitlines()
            if not lines or not lines[0].startswith("["):
                resolved_bodies.append(r.output)
                continue
            header_line = lines[0]
            count = seen_headers.get(header_line, 0) + 1
            seen_headers[header_line] = count
            if count > 1:
                # `[ruletr - foo]` → `[ruletr - foo (2)]`
                new_header = header_line[:-1] + f" ({count})]"
                lines[0] = new_header
            resolved_bodies.append("\n".join(lines))

        body = "\n".join(resolved_bodies)
        out_path = output_dir / "savedsearches.conf"
        out_path.write_text(header + body, encoding="utf-8")

        # Also write per-rule .sigma.yml side-cars so reviewers can
        # audit the Sigma form of each stanza.
        for rule, result in results:
            if result.sigma_yaml:
                sidecar = output_dir / f"{rule.source_meta.get('rule_id', rule.id[:8])}.sigma.yml"
                sidecar.write_text(result.sigma_yaml, encoding="utf-8")

        return out_path
