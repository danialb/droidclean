"""Signing certificate of an APK, with the Python standard library only (S-45, I-15, S-04).

`dumpsys package` only shows a short hash of the signature, useless to compare with known signers or
with the ECHAP indicators (SHA-1 of the certificate). This module reads the certificate itself:
- APK Signature Scheme v3 / v3.1 / v2: the "APK Sig Block 42" just before the zip central directory;
- v1 (JAR) fallback: META-INF/*.RSA|*.DSA|*.EC, a PKCS#7 SignedData whose [0] holds the certificates.
It does NOT verify the signature (Android already did at install time); it only extracts the signer
certificate so it can be compared. Fingerprints are SHA-1 and SHA-256 of the DER certificate.

On the phone only small ranges are read (`exec-out tail -c ...`, `tail -c +N | head -c L`), never the
whole APK, and nothing is written. APKs are world-readable to the shell user.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib

from .adb import Adb, AdbError, shq

MAGIC = b"APK Sig Block 42"
SCHEMES = {0x1B93AD61: "v3.1", 0xF05368C0: "v3", 0x7109871A: "v2"}
EOCD_SIG = b"PK\x05\x06"
TAIL = 65536 + 22
WINDOW = 65536
APK_PATH_RE = re.compile(r"^/[A-Za-z0-9._\-~=+/]+\.apk$")


class ApkError(ValueError):
    pass


def fingerprints(der: bytes) -> dict:
    return {"sha1": hashlib.sha1(der).hexdigest().upper(), "sha256": hashlib.sha256(der).hexdigest().upper(),
            "md5": hashlib.md5(der).hexdigest().upper()}            # md5 only to match indicators (H-24)


def eocd(tail: bytes) -> tuple[int, int]:
    """(central directory offset, size) from the last bytes of the zip."""
    i = tail.rfind(EOCD_SIG)
    if i < 0 or len(tail) - i < 22:
        raise ApkError("no end-of-central-directory record: not a zip/APK")
    cd_size, cd_off = struct.unpack_from("<II", tail, i + 12)
    return cd_off, cd_size


def _seq(buf: bytes) -> list[bytes]:
    """uint32-length-prefixed items of a v2/v3 sequence."""
    out, pos = [], 0
    while pos < len(buf):
        if pos + 4 > len(buf):
            raise ApkError("truncated sequence")
        (n,) = struct.unpack_from("<I", buf, pos)
        pos += 4
        if pos + n > len(buf):
            raise ApkError("truncated item")
        out.append(buf[pos:pos + n])
        pos += n
    return out


def _lp(buf: bytes, pos: int = 0) -> tuple[bytes, int]:
    (n,) = struct.unpack_from("<I", buf, pos)
    return buf[pos + 4:pos + 4 + n], pos + 4 + n


def parse_signing_block(block: bytes) -> list[dict]:
    """Certificates from an APK Signing Block (bytes from its leading size field to the magic)."""
    if len(block) < 32 or block[-16:] != MAGIC:
        raise ApkError("bad signing block")
    pairs, pos, found = block[8:-24], 0, {}
    while pos + 12 <= len(pairs):
        (n,) = struct.unpack_from("<Q", pairs, pos)
        (pid,) = struct.unpack_from("<I", pairs, pos + 8)
        value = pairs[pos + 12:pos + 8 + n]
        pos += 8 + n
        if pid in SCHEMES:
            found[pid] = value
    for pid in SCHEMES:                                   # newest scheme first
        if pid in found:
            certs = []
            signers, _ = _lp(found[pid])
            for signer in _seq(signers):
                signed_data, _ = _lp(signer)
                _digests, p = _lp(signed_data)
                cert_seq, _ = _lp(signed_data, p)
                for der in _seq(cert_seq)[:1]:            # first certificate = the signer
                    certs.append({"scheme": SCHEMES[pid], **fingerprints(der)})
            if certs:
                return certs
    return []


def _tlv(buf: bytes, pos: int) -> tuple[int, int, int, int]:
    """(tag, header length, content length, end) of the DER element at pos (single-byte tags)."""
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        return tag, 2, first, pos + 2 + first
    k = first & 0x7F
    if k == 0 or k > 4:
        raise ApkError("unsupported DER length")
    n = int.from_bytes(buf[pos + 2:pos + 2 + k], "big")
    return tag, 2 + k, n, pos + 2 + k + n


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, pos = [], start
    while pos < end:
        tag, hl, _n, nxt = _tlv(buf, pos)
        out.append((tag, pos, nxt))
        pos = nxt
    return out


def pkcs7_certificates(der: bytes) -> list[bytes]:
    """Certificates of a PKCS#7 SignedData (v1 META-INF/*.RSA)."""
    tag, hl, _n, end = _tlv(der, 0)                       # ContentInfo SEQUENCE
    kids = _children(der, hl, end)
    if len(kids) < 2 or kids[1][0] != 0xA0:
        raise ApkError("not a PKCS#7 ContentInfo")
    _t, p0, e0 = kids[1]
    _t, h0, _n, _e = _tlv(der, p0)
    _t, sp, _n2, se = _tlv(der, p0 + h0)                  # SignedData SEQUENCE
    for tag, p, e in _children(der, p0 + h0 + sp, se):
        if tag == 0xA0:                                   # [0] IMPLICIT certificates
            _t, h, _n, _e = _tlv(der, p)
            return [der[cp:ce] for _tt, cp, ce in _children(der, p + h, e)]
    return []


def v1_entries(cd: bytes) -> list[dict]:
    """META-INF signature-block entries from the central directory."""
    out, pos = [], 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        method, = struct.unpack_from("<H", cd, pos + 10)
        csize, = struct.unpack_from("<I", cd, pos + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        off, = struct.unpack_from("<I", cd, pos + 42)
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", name, re.I):
            out.append({"name": name, "method": method, "csize": csize, "offset": off})
        pos += 46 + nlen + elen + clen
    return out


def local_data(header_and_data: bytes, entry: dict) -> bytes:
    if header_and_data[:4] != b"PK\x03\x04":
        raise ApkError("bad local header")
    nlen, elen = struct.unpack_from("<HH", header_and_data, 26)
    raw = header_and_data[30 + nlen + elen:30 + nlen + elen + entry["csize"]]
    if entry["method"] == 8:
        return zlib.decompress(raw, -15)
    if entry["method"] == 0:
        return raw
    raise ApkError(f"unsupported compression {entry['method']}")


# ---- reading ranges on the phone -------------------------------------------------------------------

def _range(adb: Adb, path: str, start: int, length: int) -> bytes:
    """Bytes [start, start+length) of a file on the phone. `tail | head -c` first; if this toybox has no
    `head -c` (older Android, D-26), `dd` with 512-byte blocks and a slice on the PC."""
    data = adb.raw("exec-out", f"tail -c +{int(start) + 1} {shq(path)} | head -c {int(length)}", timeout=30)
    if len(data) == length:
        return data
    first, last = int(start) // 512, (int(start) + int(length) + 511) // 512
    block = adb.raw("exec-out", f"dd if={shq(path)} bs=512 skip={first} count={last - first} 2>/dev/null", timeout=60)
    data = block[int(start) - first * 512:int(start) - first * 512 + int(length)]
    if len(data) != length:
        raise ApkError(f"short read ({len(data)} of {length} bytes): neither head -c nor dd worked")
    return data


def phone_apk_certs(adb: Adb, path: str) -> dict:
    """Signer certificate(s) of an APK on the phone: {"certs": [...], "scheme": "v3|v2|v1"} or {"error"}."""
    if not APK_PATH_RE.match(path or ""):
        return {"error": f"ruta de APK no válida: {path!r}"}
    try:
        tail = adb.raw("exec-out", f"tail -c {TAIL} {shq(path)}", timeout=30)
        cd_off, cd_size = eocd(tail)
        start = max(0, cd_off - WINDOW)
        window = _range(adb, path, start, cd_off - start)
        if window[-16:] == MAGIC:
            (size,) = struct.unpack_from("<Q", window, len(window) - 24)
            total = size + 8
            block = window[-total:] if total <= len(window) else _range(adb, path, cd_off - total, total)
            certs = parse_signing_block(block)
            if certs:
                return {"certs": certs, "scheme": certs[0]["scheme"]}
        cd = _range(adb, path, cd_off, cd_size)
        for entry in v1_entries(cd):
            head = _range(adb, path, entry["offset"], 30)
            nlen, elen = struct.unpack_from("<HH", head, 26)
            blob = _range(adb, path, entry["offset"], 30 + nlen + elen + entry["csize"])
            certs = [{"scheme": "v1", **fingerprints(d)} for d in pkcs7_certificates(local_data(blob, entry))[:1]]
            if certs:
                return {"certs": certs, "scheme": "v1"}
        return {"error": "sin firma legible"}
    except (ApkError, AdbError, struct.error, zlib.error, IndexError) as exc:
        return {"error": str(exc)[:200]}


def phone_apk_sha256(adb: Adb, path: str) -> str | None:
    """SHA-256 of the whole APK computed ON the phone (S-05/S-49: only the hash, nothing uploaded)."""
    if not APK_PATH_RE.match(path or ""):
        return None
    for tool in ("sha256sum", "toybox sha256sum"):            # older toybox may lack the applet link
        out = adb.shell(f"{tool} {shq(path)} 2>/dev/null", timeout=120).split()
        if out and re.fullmatch(r"[0-9a-fA-F]{64}", out[0]):
            return out[0].upper()
    return None


def phone_file_size(adb: Adb, path: str) -> int | None:
    if not APK_PATH_RE.match(path or ""):
        return None
    out = adb.shell(f"stat -c %s {shq(path)} 2>/dev/null").strip()
    return int(out) if out.isdigit() else None
