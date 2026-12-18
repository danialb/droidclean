"""What an installed APK carries, without copying it (H-21, H-22; INFORME-HERRAMIENTAS-NUEVAS).

Same ranged reads as apksig.py (`exec-out tail -c`, `tail | head -c` or `dd`): the zip END record, the central
directory (file names only) and the compressed AndroidManifest.xml. All parsing is Python standard library:
- H-21 from the file names: native libraries `lib/<abi>/libX.so` (LibChecker rules), `META-INF/*.version` files
  (AndroidX / Google Play services artifacts such as play-services-ads), extra `classesN.dex`, and code hidden
  as `.dex/.jar/.apk/.zip` inside `assets/` or `res/raw/` (typical of droppers);
- H-22 from the binary manifest (AXML): every activity, service, receiver and provider class, matched exactly
  against LibChecker component rules and by prefix against Blocker's SDK keywords (data/third_party/sdk_rules.json,
  Apache-2.0). It also returns the manifest package and the visible `android:label`: literal, or resolved from
  `resources.arsc` when it is a reference (S-06, I-05; arsc.py).
Categories (anuncios / analítica / push / otro) are a heuristic from the SDK name. Read only.
"""
from __future__ import annotations

import json
import re
import struct
from functools import lru_cache

from .adb import Adb, AdbError, check_package, shq
from .apksig import APK_PATH_RE, TAIL, ApkError, _range, eocd, local_data
from .guards import DATA

ANDROID_NAME, ANDROID_LABEL = 0x01010003, 0x01010001
COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver", "provider"}
HIDDEN_CODE = re.compile(r"^(assets|res/raw)/.*\.(dex|jar|apk|zip|odex|so\.bin)$", re.I)
VERSION_FILE = re.compile(r"^META-INF/([\w.\-]+)_([\w.\-]+)\.version$")
# H-23: packers / protectors (names from LibChecker labels and common library names; APKiD idea, GPL, not copied)
PACKER = re.compile(r"jiagu|加固|bangcle|梆梆|secneo|ijiami|爱加密|legu|乐固|tencent ?protect|nagapt|apkprotect|dexprotector|"
                    r"appdome|promon|arxan|dexguard|virbox|nqshield|baidu ?protect|kiwisec|几维|libshell|libsecexe|libDexHelper|"
                    r"libprotectClass|libjiagu|libexec\.so|libtup|libmobisec|libedog", re.I)
ADS_ARTIFACT = re.compile(r"(^|[-_.])ads?([-_.]|$)|admob|audience-network|applovin|ironsource|unity-ads|mediation", re.I)


@lru_cache(maxsize=1)
def rules() -> dict:
    path = DATA / "third_party" / "sdk_rules.json"
    if not path.is_file():
        return {"native_libs": {}, "components": {}, "prefixes": []}
    return json.loads(path.read_text(encoding="utf-8"))


# ---- zip central directory -------------------------------------------------------------------------

def cd_entries(cd: bytes) -> list[dict]:
    out, pos = [], 0
    while pos + 46 <= len(cd) and cd[pos:pos + 4] == b"PK\x01\x02":
        method, = struct.unpack_from("<H", cd, pos + 10)
        csize, = struct.unpack_from("<I", cd, pos + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, pos + 28)
        off, = struct.unpack_from("<I", cd, pos + 42)
        out.append({"name": cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace"), "method": method,
                    "csize": csize, "offset": off})
        pos += 46 + nlen + elen + clen
    return out


# ---- binary XML (AXML) -----------------------------------------------------------------------------

def _strings(buf: bytes, start: int) -> list[str]:
    _t, hsize, _size = struct.unpack_from("<HHI", buf, start)
    count, _styles, flags, str_start, _ = struct.unpack_from("<IIIII", buf, start + 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", buf, start + hsize)
    base, out = start + str_start, []
    for o in offsets:
        p = base + o
        try:
            if utf8:
                n = buf[p]
                p += 2 if n & 0x80 else 1
                b = buf[p]
                blen = ((b & 0x7F) << 8 | buf[p + 1]) if b & 0x80 else b
                p += 2 if b & 0x80 else 1
                out.append(buf[p:p + blen].decode("utf-8", "replace"))
            else:
                n, = struct.unpack_from("<H", buf, p)
                p += 2
                if n & 0x8000:
                    n2, = struct.unpack_from("<H", buf, p)
                    n, p = ((n & 0x7FFF) << 16) | n2, p + 2
                out.append(buf[p:p + 2 * n].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            out.append("")
    return out


def parse_axml(buf: bytes) -> dict:
    """Package, label and component classes of a binary AndroidManifest.xml."""
    if len(buf) < 8 or struct.unpack_from("<H", buf, 0)[0] != 0x0003:
        raise ApkError("not a binary XML manifest")
    strings, resmap, pos = [], [], 8
    package, label, comps, meta = "", None, [], {}
    while pos + 8 <= len(buf):
        ctype, hsize, size = struct.unpack_from("<HHI", buf, pos)
        if size < 8:
            break
        if ctype == 0x0001:
            strings = _strings(buf, pos)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from(f"<{(size - hsize) // 4}I", buf, pos + hsize))
        elif ctype == 0x0102:
            _ns, name_i = struct.unpack_from("<iI", buf, pos + 16)
            a_start, a_size, a_count = struct.unpack_from("<HHH", buf, pos + 24)
            tag = strings[name_i] if name_i < len(strings) else ""
            attrs = {}
            for k in range(a_count):
                ap = pos + 16 + a_start + k * a_size
                _ans, an, raw, _vs, _r, vtype, data = struct.unpack_from("<iIIHBBI", buf, ap)
                rid = resmap[an] if an < len(resmap) else 0
                aname = strings[an] if an < len(strings) else ""
                value = strings[raw] if raw != 0xFFFFFFFF and raw < len(strings) else \
                    (strings[data] if vtype == 0x03 and data < len(strings) else
                     f"@0x{data:08x}" if vtype == 0x01 else None)          # reference: resolved via resources.arsc
                attrs[rid or aname] = value
            if tag == "manifest":
                package = attrs.get("package") or ""
            elif tag == "application":
                label = attrs.get(ANDROID_LABEL)
            elif tag == "meta-data":
                key, val = attrs.get(ANDROID_NAME) or attrs.get("name"), attrs.get(0x01010024) or attrs.get("value")
                if key and val:
                    meta[key] = val
            elif tag in COMPONENT_TAGS:
                cls = attrs.get(ANDROID_NAME) or attrs.get("name")
                if cls:
                    comps.append((tag, cls))
        pos += size
    full = []
    for tag, cls in comps:
        if cls.startswith("."):
            cls = package + cls
        elif "." not in cls and package:
            cls = f"{package}.{cls}"
        full.append({"type": tag, "class": cls})
    return {"package": package, "label": label, "components": full, "meta": meta}


# ---- matching --------------------------------------------------------------------------------------

def match_components(classes: list[str]) -> list[dict]:
    r, found = rules(), {}
    for cls in classes:
        hit = r["components"].get(cls)
        if hit:
            found.setdefault(hit["name"], {**hit, "via": "componente", "example": cls})
            continue
        for p in r["prefixes"]:
            if cls.startswith(p["prefix"]):
                found.setdefault(p["name"], {"name": p["name"], "company": p["company"], "category": p["category"],
                                             "via": "componente", "example": cls})
                break
    return list(found.values())


def analyse_names(names: list[str]) -> dict:
    r = rules()
    libs = sorted({n.rsplit("/", 1)[-1] for n in names if n.startswith("lib/") and n.endswith(".so")})
    sdks = {}
    for lib in libs:
        hit = r["native_libs"].get(lib)
        if hit:
            sdks.setdefault(hit["name"], {**hit, "via": "librería nativa", "example": lib})
    artifacts = []
    for n in names:
        m = VERSION_FILE.match(n)
        if m:
            art = f"{m.group(1)}:{m.group(2)}"
            artifacts.append(art)
            if ADS_ARTIFACT.search(m.group(2)):
                sdks.setdefault(art, {"name": art, "company": m.group(1), "category": "anuncios", "via": "versión"})
    def label(lib):
        return (r["native_libs"].get(lib) or {}).get("name", "")
    packers = {label(lib) or lib for lib in libs if PACKER.search(lib) or PACKER.search(label(lib))}
    packers |= {n.rsplit("/", 1)[-1] for n in names if n.startswith("assets/") and PACKER.search(n.rsplit("/", 1)[-1])}
    packers = sorted(packers)
    dex = sum(1 for n in names if re.fullmatch(r"classes\d*\.dex", n))
    hidden = [n for n in names if HIDDEN_CODE.match(n)]
    return {"native_libs": libs, "artifacts": sorted(artifacts), "dex_files": dex, "hidden_code": hidden[:20],
            "packers": packers,
            "sdks": list(sdks.values())}


def apk_contents(adb: Adb, path: str, manifest: bool = True) -> dict:
    if not APK_PATH_RE.match(path or ""):
        return {"error": f"ruta de APK no válida: {path!r}"}
    try:
        tail = adb.raw("exec-out", f"tail -c {TAIL} {shq(path)}", timeout=30)
        cd_off, cd_size = eocd(tail)
        entries = cd_entries(_range(adb, path, cd_off, cd_size))
        out = analyse_names([e["name"] for e in entries])
        out["files"] = len(entries)
        if manifest:
            m = next((e for e in entries if e["name"] == "AndroidManifest.xml"), None)
            if m and m["csize"] < 4_000_000:
                head = _range(adb, path, m["offset"], 30)
                nlen, elen = struct.unpack_from("<HH", head, 26)
                axml = parse_axml(local_data(_range(adb, path, m["offset"], 30 + nlen + elen + m["csize"]), m))
                comp_sdks = match_components([c["class"] for c in axml["components"]])
                known = {s["name"] for s in out["sdks"]}
                out["sdks"] += [s for s in comp_sdks if s["name"] not in known]
                out["manifest_package"], out["label"] = axml["package"], axml["label"]
                out["components"] = len(axml["components"])
                site = axml["meta"].get("org.chromium.webapk.shell_apk.startUrl") or axml["meta"].get("org.chromium.webapk.shell_apk.scope")
                if site:                                               # N-ACU-11 (lote 10): the website this «app» really is
                    out["website"] = site[:200]
                if (axml["label"] or "").startswith("@0x"):            # S-06 / I-05: visible name from resources
                    out["label"] = resolve_label(adb, path, entries, int(axml["label"][3:], 16))
        cats = {}
        for s in out["sdks"]:
            cats[s["category"]] = cats.get(s["category"], 0) + 1
        out["by_category"] = cats
        return out
    except (ApkError, AdbError, struct.error, IndexError, ValueError) as exc:
        return {"error": str(exc)[:200]}


def resolve_label(adb: Adb, path: str, entries: list[dict], resid: int) -> str | None:
    """Text of the label resource, reading only `resources.arsc` from the APK (ranged reads, ≤ 12 MB)."""
    from .arsc import resolve_string
    r = next((e for e in entries if e["name"] == "resources.arsc"), None)
    if not r or r["csize"] > 12_000_000:
        return None
    head = _range(adb, path, r["offset"], 30)
    nlen, elen = struct.unpack_from("<HH", head, 26)
    try:
        return resolve_string(local_data(_range(adb, path, r["offset"], 30 + nlen + elen + r["csize"]), r), resid)
    except (ValueError, struct.error, IndexError):
        return None


def visible_label(adb: Adb, package: str, user: int = 0) -> str | None:
    """The name the person sees under the icon (S-06), or None if it cannot be read."""
    out = package_contents(adb, package, user)
    lab = out.get("label")
    return lab if lab and not lab.startswith("@0x") else None


def package_contents(adb: Adb, package: str, user: int = 0) -> dict:
    check_package(package)
    paths = [l[8:].strip() for l in adb.shell(f"pm path --user {int(user)} {package}").splitlines() if l.startswith("package:")]
    base = ([p for p in paths if p.endswith("/base.apk")] or paths or [None])[0]
    if not base:
        return {"package": package, "error": "no está instalada para ese usuario"}
    out = {"package": package, "apk": base, **apk_contents(adb, base)}
    if out.get("manifest_package") and out["manifest_package"] != package:
        out["warning"] = f"el manifiesto dice ser {out['manifest_package']}: no coincide con el paquete instalado"
    return out
