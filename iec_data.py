# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Application-side view of the IEC 61850 ``Data`` model.

The model and its BER codec live in :mod:`open61850.data`. This module keeps
the historical names used across po and the JSON mapping of the HTTP APIs,
including the legacy goose_cli forms.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from open61850 import ber
from open61850.data import (  # noqa: F401 - re-exported
    DATA_TYPES as _IEC_DATA_TYPES,
    ArrayData,
    BitStringData,
    BoolData,
    FloatData,
    IECData,
    IntData,
    MmsStringData,
    OctetStringData,
    RawData,
    StructureData,
    TimestampData,
    UIntData,
    VisibleStringData,
    decode_data as decode_iec_data,
    decode_data_at as decode_iec_data_at,
    encode_data as encode_iec_data,
)

_tlv = ber.encode_tlv


def decode_iec_data_sequence(data: bytes) -> list[IECData]:
    """Decode consecutive Data TLVs, stopping silently at the first malformed one."""
    items: list[IECData] = []
    offset = 0
    while offset < len(data):
        try:
            item, offset = decode_iec_data_at(data, offset)
        except ValueError:
            break
        items.append(item)
    return items


# --- JSON mapping ------------------------------------------------------------


def iec_data_to_json(d: IECData) -> Any:
    """Convert a Data value to a JSON-serializable value, which iec_data_from_json turns back into the same.

    A plain number is unsigned when it is positive (the historical reading), so a
    positive signed integer is written {"int": 5}.
    """
    if isinstance(d, IntData):
        return d.value if d.value < 0 else {"int": d.value}
    if isinstance(d, (BoolData, UIntData, FloatData)):
        return d.value
    if isinstance(d, (VisibleStringData, MmsStringData)):
        return d.value
    if isinstance(d, TimestampData):
        return {"utc-time": d.value.isoformat()}
    if isinstance(d, BitStringData):
        return {"bit-string": d.value.hex(), "unused": d.unused_bits}
    if isinstance(d, OctetStringData):
        return {"octet-string": d.value.hex()}
    if isinstance(d, StructureData):
        return {"structure": [iec_data_to_json(m) for m in d.members]}
    if isinstance(d, ArrayData):
        return {"array": [iec_data_to_json(e) for e in d.elements]}
    if isinstance(d, RawData):
        return {"raw": d.tag, "hex": d.value.hex()}
    return None


def _legacy_tag_to_ber(tag_num: int) -> int:
    """goose_cli "raw" values carry a context tag number (primitive)."""
    if 0 <= tag_num <= 0x1F:
        return 0x80 | tag_num
    return tag_num & 0xFF


def _hex(val: Any, form: str) -> bytes:
    if not isinstance(val, str):
        raise ValueError(f"{form}: a string of hexadecimal digits is expected, got {val!r}")
    try:
        return bytes.fromhex(val)
    except ValueError:
        raise ValueError(f"{form}: invalid hexadecimal {val!r}") from None


def _integer(val: Any, form: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{form}: an integer is expected, got {val!r}")
    return val


def _items(val: Any, form: str) -> list[IECData]:
    if not isinstance(val, list):
        raise ValueError(f"{form}: a list is expected, got {val!r}")
    return [iec_data_from_json(e) for e in val]


def _raw(tag: Any, hex_value: Any) -> RawData:
    try:
        number = int(tag)
    except (TypeError, ValueError):
        raise ValueError(f"raw: invalid tag {tag!r}") from None
    return RawData(_legacy_tag_to_ber(number), _hex(hex_value, "raw"))


def _iec_data_from_object(val: dict[str, Any]) -> IECData:
    if "bit-string" in val:
        unused = _integer(val.get("unused", 0), "bit-string unused")
        if not 0 <= unused <= 7:
            raise ValueError(f"bit-string: unused must be between 0 and 7, got {unused}")
        return BitStringData(_hex(val["bit-string"], "bit-string"), unused)
    if "octet-string" in val:
        return OctetStringData(_hex(val["octet-string"], "octet-string"))
    if "int" in val:
        return IntData(_integer(val["int"], "int"))
    if "uint" in val:
        number = _integer(val["uint"], "uint")
        if number < 0:
            raise ValueError(f"uint: must not be negative, got {number}")
        return UIntData(number)
    if "utc-time" in val:
        try:
            moment = datetime.fromisoformat(str(val["utc-time"]).replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"utc-time: invalid ISO 8601 time {val['utc-time']!r}") from None
        return TimestampData(moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc))
    if "structure" in val:
        return StructureData(_items(val["structure"], "structure"))
    if "array" in val:
        return ArrayData(_items(val["array"], "array"))
    if "raw" in val:
        return _raw(val["raw"], val.get("hex", ""))
    raise ValueError(f"unknown value {val!r}")


def iec_data_from_json(val: Any) -> IECData:
    """Convert a JSON value to a Data value; ValueError when it stands for none.

    true/false, numbers (an integer is unsigned unless it is negative), strings,
    lists (arrays) and objects: {"int": 5}, {"uint": 5}, {"bit-string": "0680", "unused": 0},
    {"octet-string": "ab"}, {"utc-time": "2026-01-01T00:00:00Z"}, {"structure": [...]},
    {"array": [...]}, {"raw": 0x91, "hex": "..."}. Also accepts the legacy raw
    tuple ``["raw", tag_num, hex_str]``.
    """
    if isinstance(val, bool):
        return BoolData(val)
    if isinstance(val, int):
        return UIntData(val) if val >= 0 else IntData(val)
    if isinstance(val, float):
        return FloatData(val)
    if isinstance(val, str):
        # goose_cli compatibility: before the Data model, strings such as
        # "s:\x00" were sent with the boolean context tag 0x83. Strict IEDs
        # rely on it, so strings with control characters keep that encoding.
        if any((ord(c) < 0x20 or ord(c) == 0x7F) for c in val):
            return RawData(0x83, val.encode("latin1", errors="replace"))
        return VisibleStringData(val)
    if isinstance(val, (list, tuple)):
        if len(val) == 3 and val[0] == "raw":
            return _raw(val[1], val[2])
        return ArrayData([iec_data_from_json(e) for e in val])
    if isinstance(val, dict):
        return _iec_data_from_object(val)
    raise ValueError(f"unknown value {val!r}")
