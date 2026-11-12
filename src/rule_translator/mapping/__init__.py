"""Field-mapping layer (source→canonical→target).

Phase 1 is pass-through: if a mapping file is given, fields are renamed
on the IR before emitters run; if none, fields are left as-is and the
report records "no mapping applied".
"""
from __future__ import annotations

from rule_translator.mapping.applier import apply_mapping
from rule_translator.mapping.loader import FieldMap, load_mapping

__all__ = ["FieldMap", "apply_mapping", "load_mapping"]
