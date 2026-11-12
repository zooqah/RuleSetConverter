"""End-to-end translation pipeline.

parse (source) → map (optional) → emit (target) → report
                                                 → finalize_batch (combined artifacts)
"""
from __future__ import annotations

import logging
from pathlib import Path

from rule_translator.ir import (
    ConversionReport,
    EmitResult,
    Fidelity,
    Rule,
    RuleReport,
)
from rule_translator.mapping import FieldMap, apply_mapping, load_mapping
from rule_translator.registry import get_emitter, get_parser

_logger = logging.getLogger(__name__)


def _iter_source_files(input_path: Path, patterns: tuple[str, ...]) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    files: list[Path] = []
    for pattern in patterns:
        files.extend(sorted(input_path.rglob(pattern)))
    return files


def convert_path(
    input_path: Path,
    output_dir: Path,
    source: str,
    target: str,
    mapping_path: Path | None = None,
) -> ConversionReport:
    parser = get_parser(source)
    emitter = get_emitter(target)

    fieldmap: FieldMap | None = None
    if mapping_path is not None:
        fieldmap = load_mapping(mapping_path)

    report = ConversionReport(
        source_format=source,
        target_format=target,
        mapping_applied=fieldmap is not None,
        mapping_file=str(mapping_path) if mapping_path else None,
    )

    if fieldmap is None:
        report.global_warnings.append(
            "no field mapping applied; emitted queries use raw source field names"
        )

    files = _iter_source_files(input_path, parser.file_patterns)
    if not files:
        report.global_warnings.append(f"no files matched under {input_path}")

    output_dir.mkdir(parents=True, exist_ok=True)

    # Accumulated (rule, result) pairs for finalize_batch.
    batch: list[tuple[Rule, EmitResult]] = []

    for src_file in files:
        try:
            parse_result = parser.parse(src_file)
        except Exception as exc:
            _logger.exception("parse failed for %s", src_file)
            report.rules.append(
                RuleReport(
                    rule_id="<parse-error>",
                    source_path=str(src_file),
                    source_format=source,
                    target_format=target,
                    fidelity=Fidelity.UNSUPPORTED,
                    error=f"parse error: {type(exc).__name__}: {exc}",
                )
            )
            continue

        for w in parse_result.warnings:
            report.global_warnings.append(f"{src_file}: {w}")

        for rule in parse_result.rules:
            rule_for_emit: Rule = rule
            unmapped: list[str] = []
            if fieldmap is not None:
                rule_for_emit, unmapped = apply_mapping(rule, fieldmap)

            try:
                emit_result: EmitResult = emitter.emit(rule_for_emit)
            except Exception as exc:
                _logger.exception("emit failed for rule %s", rule.id)
                report.rules.append(
                    RuleReport(
                        rule_id=rule.id,
                        source_path=str(src_file),
                        source_format=source,
                        target_format=target,
                        fidelity=Fidelity.UNSUPPORTED,
                        unmapped_fields=unmapped,
                        error=f"emit error: {type(exc).__name__}: {exc}",
                    )
                )
                continue

            emit_result.unmapped_fields = list(set(emit_result.unmapped_fields + unmapped))

            out_path: Path | None = None
            if not emitter.combined_output:
                out_path = _write_per_rule_output(
                    output_dir, src_file, rule, emitter.file_extension, emit_result
                )

            report.rules.append(
                RuleReport(
                    rule_id=rule.id,
                    source_path=str(src_file),
                    source_format=source,
                    target_format=target,
                    fidelity=emit_result.fidelity,
                    notes=emit_result.notes,
                    unmapped_fields=emit_result.unmapped_fields,
                    output_path=str(out_path) if out_path else None,
                )
            )
            batch.append((rule, emit_result))

    # Combined-output emitters (e.g. savedsearches) write here.
    combined_path = emitter.finalize_batch(batch, output_dir)
    if combined_path is not None:
        report.global_warnings.append(f"combined output written to {combined_path}")

    return report


def _write_per_rule_output(
    output_dir: Path,
    src_file: Path,
    rule: Rule,
    extension: str,
    result: EmitResult,
) -> Path:
    stem = f"{src_file.stem}__{rule.source_meta.get('rule_id', rule.id[:8])}"
    out_path = output_dir / f"{stem}{extension}"
    out_path.write_text(result.output, encoding="utf-8")
    if result.sigma_yaml and extension != ".yml":
        sidecar = output_dir / f"{stem}.sigma.yml"
        sidecar.write_text(result.sigma_yaml, encoding="utf-8")
    return out_path
