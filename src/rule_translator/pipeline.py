"""End-to-end translation pipeline.

parse (source) → namespace-stamp → map (optional) → emit (target)
                                                  → collision-detect
                                                  → finalize_batch (combined artifacts)
                                                  → report

The pipeline is the only place that knows about namespaces and
collisions — parsers stay namespace-unaware (they produce canonical IR
from raw files), emitters stay collision-unaware (they translate one
IR rule at a time). Batch-level concerns live here.
"""
from __future__ import annotations

import logging
from pathlib import Path

from rule_translator.ir import (
    CollisionReport,
    ConversionReport,
    EmitResult,
    Fidelity,
    Rule,
    RuleReport,
)
from rule_translator.mapping import FieldMap, apply_mapping, load_mapping
from rule_translator.namespace import (
    namespaced_file_stem,
    namespaced_uuid,
    validate_namespace,
)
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
    namespace: str | None = None,
    exclusive: bool = False,
) -> ConversionReport:
    if namespace is not None:
        namespace = validate_namespace(namespace)

    parser = get_parser(source)
    if exclusive:
        if not hasattr(parser, "exclusive"):
            raise ValueError(f"--exclusive is not supported for source format {source!r}")
        parser.exclusive = True
    emitter = get_emitter(target)
    if hasattr(emitter, "namespace"):
        emitter.namespace = namespace  # type: ignore[attr-defined]

    fieldmap: FieldMap | None = None
    if mapping_path is not None:
        fieldmap = load_mapping(mapping_path)

    report = ConversionReport(
        source_format=source,
        target_format=target,
        namespace=namespace,
        mapping_applied=fieldmap is not None,
        mapping_file=str(mapping_path) if mapping_path else None,
    )

    if fieldmap is None:
        report.global_warnings.append(
            "no field mapping applied; emitted queries use raw source field names"
        )
    if exclusive:
        report.global_warnings.append(
            "exclusive mode: children and earlier siblings under the same parent are "
            "excluded; precedence between root-level rules is not modelled"
        )

    files = _iter_source_files(input_path, parser.file_patterns)
    if not files:
        report.global_warnings.append(f"no files matched under {input_path}")

    # Optional batch pre-pass (e.g. Wazuh resolves if_sid across files).
    prepare = getattr(parser, "prepare", None)
    if callable(prepare):
        prepare(files)

    output_dir.mkdir(parents=True, exist_ok=True)

    # batch accumulator — the (rule, result, src_file) triple so we can
    # re-derive file names during collision resolution.
    batch: list[tuple[Rule, EmitResult, Path]] = []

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
            # Namespace-stamp: replace rule.id BEFORE mapping / emit so
            # every downstream artefact sees the namespaced id. We also
            # record the original id in source_meta so operators can
            # trace back.
            if namespace is not None:
                new_id = namespaced_uuid(namespace, rule.id)
                rule = rule.model_copy(
                    update={
                        "id": new_id,
                        "source_meta": {**rule.source_meta, "pre_namespace_id": rule.id},
                    }
                )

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
            _apply_parser_caps(rule_for_emit, emit_result)
            batch.append((rule, emit_result, src_file))

    # ------------------------------------------------------------------
    # Collision detection + auto-resolution.
    # ------------------------------------------------------------------
    _detect_and_resolve_collisions(batch, report)

    # Write per-rule files (unless combined-output emitter opts out).
    # ``written`` tracks names claimed in THIS run, so re-running into an
    # existing output directory overwrites instead of piling up "-2" copies.
    written: set[str] = set()
    for rule, emit_result, src_file in batch:
        out_path: Path | None = None
        if not emitter.combined_output:
            out_path = _write_per_rule_output(
                output_dir, src_file, rule, emitter.file_extension, emit_result, namespace,
                written,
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

    # Combined-output emitters (savedsearches, …) write the merged file.
    simple_batch = [(r, res) for r, res, _ in batch]
    combined_path = emitter.finalize_batch(simple_batch, output_dir)
    if combined_path is not None:
        report.global_warnings.append(f"combined output written to {combined_path}")

    return report


# ---------------------------------------------------------------------------
# Fidelity caps from the parser
# ---------------------------------------------------------------------------
_FIDELITY_RANK = {
    Fidelity.EXACT: 0,
    Fidelity.APPROXIMATE: 1,
    Fidelity.UNVERIFIED: 2,
    Fidelity.UNSUPPORTED: 3,
}


def _apply_parser_caps(rule: Rule, result: EmitResult) -> None:
    """Never report more fidelity than the parser preserved.

    Emitters judge only what they were given; if the parser already had
    to drop or relax source semantics, the emitted query cannot be EXACT.
    """
    if rule.unsupported_reasons:
        result.fidelity = Fidelity.UNSUPPORTED
        result.notes = [*rule.unsupported_reasons, *result.notes]
    if rule.approximations:
        if _FIDELITY_RANK[result.fidelity] < _FIDELITY_RANK[Fidelity.APPROXIMATE]:
            result.fidelity = Fidelity.APPROXIMATE
        result.notes = [*result.notes, *rule.approximations]


# ---------------------------------------------------------------------------
# Collision resolution
# ---------------------------------------------------------------------------
def _detect_and_resolve_collisions(
    batch: list[tuple[Rule, EmitResult, Path]],
    report: ConversionReport,
) -> None:
    """Scan the batch for duplicate rule ids. Auto-suffix with -2/-3
    and record in ConversionReport.collisions.

    Stanza-name / file-name collisions are detected and resolved at
    write-time by the respective emitters / _write_per_rule_output.
    This function focuses on IR-level identity (rule.id) which is the
    anchor every downstream artefact hangs off.
    """
    seen: dict[str, int] = {}
    for idx, (rule, result, src_file) in enumerate(batch):
        original = rule.id
        if original not in seen:
            seen[original] = 1
            continue
        seen[original] += 1
        suffix = seen[original]
        renamed = f"{original}-{suffix}"
        new_rule = rule.model_copy(update={"id": renamed})
        batch[idx] = (new_rule, result, src_file)
        report.collisions.append(
            CollisionReport(
                kind="rule_id",
                original=original,
                renamed_to=renamed,
                rule_ids=[original, renamed],
            )
        )


# ---------------------------------------------------------------------------
# Per-rule output writer with filename collision resolution.
# ---------------------------------------------------------------------------
def _write_per_rule_output(
    output_dir: Path,
    src_file: Path,
    rule: Rule,
    extension: str,
    result: EmitResult,
    namespace: str | None,
    written: set[str],
) -> Path:
    base_stem = f"{src_file.stem}__{rule.source_meta.get('rule_id', rule.id[:8])}"
    stem = namespaced_file_stem(namespace, base_stem)

    name = f"{stem}{extension}"
    if name in written:
        # Two rules in this batch share stem + rule_id (e.g. after
        # namespacing). Suffix until free *within this run*; files left
        # over from earlier runs are overwritten.
        counter = 2
        while f"{stem}-{counter}{extension}" in written:
            counter += 1
        name = f"{stem}-{counter}{extension}"
    written.add(name)
    out_path = output_dir / name

    out_path.write_text(result.output, encoding="utf-8")
    if result.sigma_yaml and extension != ".yml":
        sidecar = output_dir / f"{out_path.stem}.sigma.yml"
        sidecar.write_text(result.sigma_yaml, encoding="utf-8")
    return out_path
