"""YAML field-mapping loader.

Expected file shape::

    name: wazuh_to_cim
    version: 1
    source: wazuh
    target: splunk_cim
    fields:
      srcip: src
      src_ip: src
      dstip: dest
      data.win.eventdata.Image: process_path
      data.win.eventdata.CommandLine: process
      full_log: _raw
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
    # Optional group-by field remap (for correlation nodes).
    group_by: dict[str, str] = Field(default_factory=dict)

    def resolve(self, field: str) -> str:
        return self.fields.get(field, field)

    def resolve_group_by(self, field: str) -> str:
        return self.group_by.get(field, self.resolve(field))


def load_mapping(path: str | Path) -> FieldMap:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return FieldMap.model_validate(data)
