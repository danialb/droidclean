"""Resolve a string resource from an APK's `resources.arsc`, with the Python standard library (S-06, I-05).

The app label in the manifest is usually a reference (`@string/app_name` = 0x7f…); its text lives in the
resource table. Format: ResTable (0x0002) -> global string pool (0x0001) -> packages (0x0200) -> type chunks
(0x0201) with one entry table per configuration. Handles dense, sparse (FLAG_SPARSE 0x01) and 16-bit offset
(FLAG_OFFSET16 0x02, Android 14+) tables and compact entries (FLAG_COMPACT 0x08). Reads only; never executes or
writes anything. Written from the AOSP format description (frameworks/base/libs/androidfw/ResourceTypes.h).
"""
from __future__ import annotations

import struct

from .apk_contents import _strings

RES_STRING_POOL, RES_TABLE, RES_TABLE_PACKAGE, RES_TABLE_TYPE = 0x0001, 0x0002, 0x0200, 0x0201
TYPE_REFERENCE, TYPE_STRING = 0x01, 0x03
FLAG_COMPLEX, FLAG_COMPACT = 0x0001, 0x0008
NO_ENTRY32, NO_ENTRY16 = 0xFFFFFFFF, 0xFFFF


def _values(buf: bytes, resid: int) -> list[tuple[str, int, int]]:
    """[(language, dataType, data)] of `resid` in every configuration."""
    pkg_id, type_id, entry_id = resid >> 24, (resid >> 16) & 0xFF, resid & 0xFFFF
    t, hsize, size = struct.unpack_from("<HHI", buf, 0)
    if t != RES_TABLE:
        raise ValueError("no es una tabla de recursos")
    out, pos = [], hsize
    while pos + 8 <= min(size, len(buf)):
        ctype, chs, csize = struct.unpack_from("<HHI", buf, pos)
        if csize < 8:
            break
        if ctype == RES_TABLE_PACKAGE and struct.unpack_from("<I", buf, pos + 8)[0] == pkg_id:
            p, end = pos + chs, pos + csize
            while p + 8 <= end:
                ttype, ths, tsize = struct.unpack_from("<HHI", buf, p)
                if tsize < 8:
                    break
                if ttype == RES_TABLE_TYPE and buf[p + 8] == type_id:
                    flags = buf[p + 9]
                    count, entries_start = struct.unpack_from("<II", buf, p + 12)
                    lang = buf[p + 20 + 8:p + 20 + 10].rstrip(b"\0").decode("ascii", "replace")
                    off = None
                    idx = p + ths
                    if flags & 0x01:                                  # sparse: (u16 index, u16 offset/4)
                        for k in range(count):
                            i, o = struct.unpack_from("<HH", buf, idx + 4 * k)
                            if i == entry_id:
                                off = o * 4
                                break
                    elif entry_id < count:
                        if flags & 0x02:
                            o, = struct.unpack_from("<H", buf, idx + 2 * entry_id)
                            off = None if o == NO_ENTRY16 else o * 4
                        else:
                            o, = struct.unpack_from("<I", buf, idx + 4 * entry_id)
                            off = None if o == NO_ENTRY32 else o
                    if off is not None:
                        e = p + entries_start + off
                        esize, eflags = struct.unpack_from("<HH", buf, e)
                        if eflags & FLAG_COMPACT:
                            out.append((lang, eflags >> 8, struct.unpack_from("<I", buf, e + 4)[0]))
                        elif not eflags & FLAG_COMPLEX:
                            _vs, _r, dtype, data = struct.unpack_from("<HBBI", buf, e + esize)
                            out.append((lang, dtype, data))
                p += tsize
        pos += csize
    return out


def global_strings(buf: bytes) -> list[str]:
    _t, hsize, _s = struct.unpack_from("<HHI", buf, 0)
    if struct.unpack_from("<H", buf, hsize)[0] != RES_STRING_POOL:
        raise ValueError("falta el banco de textos")
    return _strings(buf, hsize)


def resolve_string(buf: bytes, resid: int, prefer: tuple[str, ...] = ("", "es", "en")) -> str | None:
    """Text of a string resource: the default configuration first, then Spanish, then English, then any."""
    strings = global_strings(buf)
    seen = set()
    for _depth in range(4):                                         # follow @string -> @string chains
        if resid in seen:
            return None
        seen.add(resid)
        vals = _values(buf, resid)
        if not vals:
            return None
        ordered = sorted(vals, key=lambda v: prefer.index(v[0]) if v[0] in prefer else len(prefer))
        lang, dtype, data = ordered[0]
        if dtype == TYPE_STRING and data < len(strings):
            return strings[data]
        if dtype == TYPE_REFERENCE:
            resid = data
            continue
        return None
    return None
