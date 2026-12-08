"""YAML field-mapping loader with composition.

File shape::

    name: wazuh_to_cim
    version: 1
    source: wazuh
    target: splunk_cim
    extends:                # optional — paths resolved relative to this file
      - wazuh_to_ecs.yml
      - ecs_to_cim.yml
    fields:
      srcip: src
      ...
    group_by:               # optional — overrides for correlation keys
      src_ip: src
    prefixes:               # optional — longest-prefix rewrite for fields
      "win.": "data.win."   #   not listed in ``fields`` (dynamic names)

Resolution rules:

- Parents in ``extends:`` are loaded left-to-right. Each parent's
  ``fields`` / ``group_by`` are merged into the accumulator; later
  parents can override earlier ones.
- The child file's own ``fields`` / ``group_by`` take final precedence.
- Cycles are refused.
"""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


class FieldMap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: int = 1
    source: str
    target: str
    fields: dict[str, str] = Field(default_factory=dict)
    group_by: dict[str, str] = Field(default_factory=dict)
    prefixes: dict[str, str] = Field(default_factory=dict)

    def _prefix_for(self, field: str) -> str | None:
        matches = [p for p in self.prefixes if field.startswith(p)]
        return max(matches, key=len) if matches else None

    def knows(self, field: str) -> bool:
        return field in self.fields or self._prefix_for(field) is not None

    def resolve(self, field: str) -> str:
        if field in self.fields:
            return self.fields[field]
        prefix = self._prefix_for(field)
        if prefix is not None:
            return self.prefixes[prefix] + field[len(prefix):]
        return field

    def resolve_group_by(self, field: str) -> str:
        return self.group_by.get(field, self.resolve(field))


def load_mapping(path: str | Path) -> FieldMap:
    p = Path(path).resolve()
    return _load_with_stack(p, stack=())


def _load_with_stack(path: Path, stack: tuple[Path, ...]) -> FieldMap:
    if path in stack:
        chain = " -> ".join(str(p.name) for p in (*stack, path))
        raise ValueError(f"mapping extends cycle: {chain}")

    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"mapping file {path} did not parse to a mapping")

    extends = raw.pop("extends", []) or []
    if isinstance(extends, str):
        extends = [extends]

    merged_fields: dict[str, str] = {}
    merged_group_by: dict[str, str] = {}
    merged_prefixes: dict[str, str] = {}

    for parent_ref in extends:
        parent_path = (path.parent / parent_ref).resolve()
        parent = _load_with_stack(parent_path, stack=(*stack, path))
        merged_fields.update(parent.fields)
        merged_group_by.update(parent.group_by)
        merged_prefixes.update(parent.prefixes)

    # Child takes precedence.
    own_fields = raw.get("fields") or {}
    own_group_by = raw.get("group_by") or {}
    merged_fields.update(own_fields)
    merged_group_by.update(own_group_by)

    # Transitive closure: if parent maps A→B and another parent maps
    # B→C, resolve A all the way to C at load time. The child's own
    # fields already took precedence in the merge above — they are the
    # terminal values for their keys and will not be followed further.
    raw["fields"] = _collapse_chains(merged_fields, own_fields)
    raw["group_by"] = _collapse_chains(merged_group_by, own_group_by)
    merged_prefixes.update(raw.get("prefixes") or {})
    raw["prefixes"] = merged_prefixes

    return FieldMap.model_validate(raw)


def _collapse_chains(
    merged: dict[str, str],
    terminals: dict[str, str],
) -> dict[str, str]:
    """Follow value-is-also-a-key chains to a fixed point.

    ``terminals`` are the child's own mappings — their values are
    treated as final and never followed further. This lets a child
    override a chained lookup with a direct one.
    """
    resolved: dict[str, str] = {}
    for key in merged:
        seen = {key}
        value = merged[key]
        # Stop when (a) value is a terminal target, (b) value is not a
        # key in the merged dict, or (c) we loop.
        while (
            key not in terminals  # terminals are never followed
            and value in merged
            and value not in seen
        ):
            seen.add(value)
            value = merged[value]
        resolved[key] = value
    return resolved
