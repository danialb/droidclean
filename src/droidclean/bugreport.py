"""Analyse an Android bugreport zip on the PC, without the phone (H-35; idea from MVT modules/bugreport).

A bugreport is what `adb bugreport x.zip` produces (or what a person sends from Developer options). It holds
`dumpsys` of every service, so the same text analysers droidclean uses live can run on it:
- packages (`DUMP OF SERVICE package`) -> apps not from the factory, their install origin (trust wall without
  signatures) and ECHAP / MVT indicators by package name;
- `adb` -> computers authorised for ADB (H-11); `settings` -> who changed sensitive settings (H-12);
- `batterystats` -> installs / uninstalls the phone remembers (H-20).
Only the zip's text is read (zipfile, standard library). The zip contains a LOT of personal data: it is never
copied into a report, and the person is told to delete it when done. Capturing one is optional and slow.
"""
from __future__ import annotations

import re
import zipfile
from datetime import datetime
from pathlib import Path

from .adb import Adb, AdbError
from .scan import system_audit as sa
from .scan import trust
from .scan.permissions import parse_dump

SERVICE_RE = re.compile(r"^DUMP OF SERVICE (?:CRITICAL |HIGH |NORMAL )?([\w.]+):\s*$", re.M)


def sections(text: str) -> dict[str, str]:
    out, marks = {}, list(SERVICE_RE.finditer(text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out.setdefault(m.group(1), text[m.end():end])
    return out


def _main_text(zpath: Path) -> str:
    with zipfile.ZipFile(zpath) as z:
        txts = [i for i in z.infolist() if re.search(r"bugreport.*\.txt$", i.filename) and i.file_size > 0]
        if not txts:
            raise ValueError("el zip no parece un bugreport de Android (no hay bugreport-*.txt)")
        if max(t.file_size for t in txts) > 600_000_000:
            raise ValueError("bugreport demasiado grande")
        return z.read(max(txts, key=lambda t: t.file_size)).decode("utf-8", "replace")


def analyse(zpath: str | Path) -> dict:
    zpath = Path(zpath)
    if not zpath.is_file() or zpath.suffix.lower() != ".zip":
        raise ValueError("indica la ruta de un .zip de bugreport")
    sec = sections(_main_text(zpath))
    recs = parse_dump(sec.get("package", ""))
    ioc = trust.ioc_index()
    third = {p for p, r in recs.items() if not r.get("system")}
    apps = []
    for pkg in sorted(third):
        t = trust.classify(recs[pkg], None, True)
        hit = ioc["pkg"].get(pkg)
        if hit or t["level"] == "desconocida" or t["flags"]:
            apps.append({"package": pkg, "level": t["level"], "reasons": t["reasons"],
                         "flags": [f["why"] for f in t["flags"]]})
    apps.sort(key=lambda a: (-sum(1 for f in a["flags"] if "stalkerware" in f or "spyware" in f), a["package"]))
    hist = sa.parse_install_history(sec.get("batterystats", ""), sec.get("batterystats", ""), [], set(ioc["pkg"]))
    return {"bugreport": str(zpath), "services_found": len(sec), "apps_not_from_factory": len(third),
            "apps_to_review": apps[:80], "adb_authorizations": sa.parse_adb_keys(sec.get("adb", "")),
            "settings_writers": sa.parse_settings_writers(sec.get("settings", ""), set(), third),
            "install_history": hist,
            "privacy": "El bugreport contiene muchos datos personales (mensajes de registro, redes, cuentas): no se copia a "
                       "ningún informe. Bórralo cuando termines.",
            "note": "Análisis sin el móvil: sin firmas de APK ni pantalla. Formatos **verificar** (I-18)."}


def capture(adb: Adb, out_dir: Path) -> Path:
    """`adb bugreport` to the PC (several minutes). Only when the person asks; the file is personal data."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"bugreport-{datetime.now():%Y%m%d-%H%M%S}.zip"
    adb.run("bugreport", str(path), timeout=900)
    if not path.is_file():
        raise AdbError("el móvil no generó el bugreport", hint="Desbloquea el móvil y repite; tarda varios minutos.")
    return path
