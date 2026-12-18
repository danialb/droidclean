"""Factory / firmware malware on budget phones (lote 9; I-21; docs/informes/INFORME-MARCAS.md §12–13 and
docs/informes/INFORME-IOC-FIRMWARE.md; data/ioc/firmware.json). Read only.

Keenadu, Triada (counterfeit phones 2025), Midnight Mimosa, Cosiloon, BadBox, xHelper, Adups… live in the system
image (zygote library, system apps): `pm disable-user` does NOT remove them and neither does a factory reset.
What can be checked over ADB without root:
- MD5 of `libandroid_runtime.so` and of Triada's `binder.so` (that file does not exist in reference Android);
- Triada's `os.config.*` system properties;
- installed packages whose names are unambiguous (Cosiloon's `com.google.e*Service`, Midnight Mimosa's decoys);
- MD5 of the APK of packages whose NAME is legitimate (com.android.launcher3, com.android.browser…): only a hash
  match counts, the name alone never does;
- the brand (device.firmware_warning): a hint, never «infected».
Indicators are facts with their source URL (vendor blogs; no indicator list is copied from a non-open repo).
Formats and readability by `shell` («verificar», I-24): `md5sum` of /system files is usually allowed.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from ..adb import Adb, check_package

DATA = Path(__file__).resolve().parents[3] / "data" / "ioc" / "firmware.json"
MD5_RE = re.compile(r"^[0-9a-f]{32}$")
SYSTEM_FILES = ("/system/lib64/libandroid_runtime.so", "/system/lib/libandroid_runtime.so",
                "/system/framework/arm64/binder.so", "/system/framework/arm/binder.so")
AMBIGUOUS = re.compile(r"leg[ií]tim|confirmar por hash|ambig|patr[oó]n", re.I)


@lru_cache(maxsize=1)
def iocs() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def _md5s(node, family: str, out: dict[str, str]) -> None:
    """Every MD5 anywhere under keys that talk about md5 -> family."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str) and "md5" in k.lower() and MD5_RE.match(v.lower()):
                out[v.lower()] = family
            elif isinstance(v, list) and "md5" in k.lower():
                for x in v:
                    if isinstance(x, str) and MD5_RE.match(x.lower()):
                        out[x.lower()] = family
                    else:
                        _md5s(x, family, out)
            else:
                _md5s(v, family, out)
    elif isinstance(node, list):
        for x in node:
            _md5s(x, family, out)


def indicators() -> dict:
    md5: dict[str, str] = {}
    exact: dict[str, str] = {}
    hash_only: set[str] = set()
    props: dict[str, str] = {}
    for fam in iocs()["families"]:
        name = fam["name"]
        _md5s(fam, name, md5)
        for p in fam.get("packages", []):
            v = p.get("value", "")
            if v.rsplit(".", 1)[-1][:1].isupper():            # a component (…/.RemoteService), not a package
                continue
            if "*" in v or AMBIGUOUS.search(p.get("note", "")) or not re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", v):
                if "*" not in v and re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", v):
                    hash_only.add(v)
                continue
            if name.startswith(("Adups", "Vo1d")):          # a real updater / TV boxes: hint only, handled by brand
                continue
            exact[v] = name
        for p in fam.get("packages_hash_only", []):
            hash_only.add(p.get("value", ""))
        for p in fam.get("system_properties", []):
            props[p["prop"]] = name
    hash_only |= {"com.android.launcher3"}
    return {"md5": md5, "exact": exact, "hash_only": {x for x in hash_only if x}, "props": props}


def _md5_of(adb: Adb, path: str) -> str | None:
    m = re.match(r"([0-9a-f]{32})\s", adb.shell(f"md5sum {path} 2>/dev/null", timeout=60) + " ")
    return m.group(1) if m else None


def scan(adb: Adb) -> dict:
    from ..device import firmware_warning, probe
    ind = indicators()
    strong, weak, checked = [], [], []
    for path in SYSTEM_FILES:
        h = _md5_of(adb, path)
        if h is None:
            continue
        checked.append(path)
        if h in ind["md5"]:
            strong.append({"what": f"{path} coincide con una huella publicada de {ind['md5'][h]}", "family": ind["md5"][h]})
        elif "binder.so" in path:
            strong.append({"what": f"existe {path}, que no está en Android original (Triada en móviles falsificados)",
                           "family": "Triada (firmware)"})
    allprops = adb.shell("getprop", timeout=30)
    for prop, fam in ind["props"].items():
        if f"[{prop}]" in allprops:
            strong.append({"what": f"propiedad del sistema {prop}", "family": fam})
    installed = {l[8:].strip() for l in adb.pm("pm list packages").splitlines() if l.startswith("package:")}
    for pkg in sorted(installed & set(ind["exact"])):
        strong.append({"what": f"app {pkg} instalada", "family": ind["exact"][pkg]})
    for pkg in sorted(installed & ind["hash_only"]):
        check_package(pkg)
        for line in adb.shell(f"pm path {pkg}").splitlines():
            path = line.strip().removeprefix("package:")
            if not path.endswith(".apk"):
                continue
            h = _md5_of(adb, path)
            checked.append(path)
            if h and h in ind["md5"]:
                strong.append({"what": f"el APK de {pkg} coincide con una huella publicada de {ind['md5'][h]}",
                               "family": ind["md5"][h]})
    p = probe(adb)
    hint = firmware_warning(p.props)
    if hint:
        weak.append({"what": "marca con historial de malware de fábrica", "detail": hint})
    families = sorted({s["family"] for s in strong})
    if strong:
        verdict = ("MALWARE DE FÁBRICA muy probable (" + ", ".join(families) + "). No se quita desactivando apps ni con un "
                   "restablecimiento: instalar el sistema oficial limpio del fabricante (si lo publica) o cambiar de móvil. "
                   "Mientras tanto, no usar banca, criptomonedas ni mensajería sensible en él, y cambiar las contraseñas "
                   "desde OTRO dispositivo. Los dominios de data/ioc/firmware.json se pueden bloquear en el router.")
    elif weak:
        verdict = "Sin pruebas de malware de fábrica (indicio por la marca, no prueba)."
    else:
        verdict = "Sin indicios de malware de fábrica conocido."
    return {"strong": strong, "weak": weak, "families": families, "checked_files": checked, "verdict": verdict,
            "note": "Una huella que no coincide no prueba que esté limpio: las listas públicas no están completas."}
