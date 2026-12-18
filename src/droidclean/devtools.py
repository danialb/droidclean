"""Read-only helpers that Android-Debug-Bridge-MCP had and droidclean lacked (lote 9, D-35; docs/informes/AUDITORIA-COBERTURA.md
§3 item 10; INFORME-adb-mcp §7: list_processes, read_logcat, get_setting, wait_for_device, list_artifacts — ideas
only, reimplemented). Nothing here changes the phone: closing apps, swipes and long presses are W-ui in touch.py.

- processes: which apps are running now (user apps first);
- logcat_app: the last error lines of ONE app (by its pid), with one-time codes and identifiers masked; never
  `logcat -c` (rule 13), never the whole log;
- read_setting: one setting by namespace/key, refusing identifiers (android_id, Bluetooth name/address);
- backups: the copies saved on the PC for this phone;
- wait_boot: waits until Android says it finished starting (sys.boot_completed=1 and the boot animation stopped).
"""
from __future__ import annotations

import re
import time

from .adb import Adb, InvalidArgument, check_package
from .state import device_dir, read_json

SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,80}$")
IDENTIFIERS = {"android_id", "bluetooth_address", "bluetooth_name", "device_name", "wifi_p2p_device_name"}


def processes(adb: Adb, user_apps_only: bool = True) -> dict:
    out = adb.shell("ps -A -o PID,USER,NAME", timeout=30)
    third = {l[8:].strip() for l in adb.pm("pm list packages -3").splitlines() if l.startswith("package:")}
    rows = []
    for line in out.splitlines()[1:]:
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        name = parts[2].strip()
        pkg = name.split(":")[0]
        if user_apps_only and pkg not in third:
            continue
        rows.append({"pid": int(parts[0]), "user": parts[1], "process": name, "package": pkg, "user_app": pkg in third})
    return {"count": len(rows), "processes": rows[:200],
            "note": "Que una app esté en marcha no es malo: Android cierra solo lo que no necesita."}


def logcat_app(adb: Adb, package: str, lines: int = 200, level: str = "E") -> dict:
    from .specs import redact
    from .ui import mask_codes
    check_package(package)
    if level not in ("V", "D", "I", "W", "E", "F"):
        raise InvalidArgument("level: V D I W E F")
    lines = min(max(int(lines), 10), 500)
    pids = [p for p in adb.shell(f"pidof {package}").split() if p.isdigit()]
    if not pids:
        return {"running": False, "lines": [], "note": "La app no está en marcha: ábrela y repite."}
    text = adb.shell(f"logcat -d -t 3000 --pid={pids[0]} *:{level}", timeout=60)       # read only: never -c
    kept = [mask_codes(redact(l))[:300] for l in text.splitlines() if l.strip() and not l.startswith("---")][-lines:]
    return {"running": True, "pid": int(pids[0]), "lines": kept,
            "note": "Registro de la app (puede contener datos personales: solo para diagnosticar, no se guarda)."}


def read_setting(adb: Adb, namespace: str, key: str) -> dict:
    if namespace not in ("global", "secure", "system") or not SETTING_KEY_RE.match(key or ""):
        raise InvalidArgument("namespace: global | secure | system; key: letras, números, _ . : -")
    if key in IDENTIFIERS:
        raise InvalidArgument(f"«{key}» es un identificador del móvil: no se lee")
    v = adb.shell(f"settings get {namespace} {key}").strip()
    return {"namespace": namespace, "key": key, "value": None if v == "null" else v}


def backups(device_key: str) -> dict:
    folder = device_dir(device_key) / "backups"
    rows = []
    for f in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        data = read_json(f, {}) or {}
        rows.append({"file": f.name, "created": data.get("created"), "fingerprint_id": data.get("fingerprint_id"),
                     "users": sorted((data.get("users") or {}).keys()) if isinstance(data.get("users"), dict) else None})
    return {"count": len(rows), "backups": rows, "folder": str(folder)}


def wait_boot(adb: Adb, timeout: float = 180.0) -> dict:
    t0 = time.monotonic()
    while time.monotonic() - t0 < min(max(timeout, 10), 300):
        try:
            done = adb.getprop("sys.boot_completed") == "1" and adb.getprop("init.svc.bootanim") in ("stopped", "")
        except Exception:                                   # adb still reconnecting while it boots
            done = False
        if done:
            return {"booted": True, "seconds": round(time.monotonic() - t0)}
        time.sleep(2)
    return {"booted": False, "seconds": round(time.monotonic() - t0),
            "hint": "Si no arranca: desbloquéalo, mira si pide algo en pantalla y vuelve a conectar el cable."}
