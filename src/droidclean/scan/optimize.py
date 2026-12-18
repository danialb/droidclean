"""Optimization audit, read only (lote 8: O-07, O-12, O-14; docs/informes/INFORME-OPTIMIZACION.md).

- harmful developer/energy settings already switched on (O-07, `tweaks.speed_tricks`) and Android's own battery
  helpers switched off (`tweaks.battery_defaults`), each with the tweak that undoes it;
- Doze on or off (`cmd deviceidle enabled deep|light`): if it is off, droidclean only says so (switching it
  back on by ADB is not journaled; the person does it in Opciones de desarrollador or restarts);
- user apps not used for N days (O-14, `dumpsys usagestats` lastTimeUsed; size from `dumpsys diskstats`) and
  user apps still in a high standby bucket although unused (O-12), with the reversible tweak that fits
  (hibernate on 12+, otherwise no_background / standby_restricted). Protected, role, keyboard, banking and alarm
  apps never appear; apps whose name looks like messaging are flagged (their notices could arrive late).
Nothing is changed here: the result says which `tweak_plan` to create, and the person approves it row by row.
"""
from __future__ import annotations

import re
from datetime import datetime

from ..adb import Adb
from ..device import probe
from ..guards import live_protection, protection_reason

USAGE_RE = re.compile(r'package=(\S+)\s[^\n]*?lastTimeUsed="([^"]+)"(?:[^\n]*?appLaunchCount=(\d+))?')
MESSAGING_RE = re.compile(r"whatsapp|telegram|signal|messag|messenger|sms|mail|outlook|line\b|viber|wechat|teams|slack|"
                          r"health|salud|transport|bank|banco", re.I)
ALARM_RE = re.compile(r"clock|alarm|deskclock|reloj", re.I)


def parse_usage(text: str) -> dict[str, dict]:
    """Latest `lastTimeUsed` per package over every usagestats section (daily…yearly); **verificar** 10–17."""
    out: dict[str, dict] = {}
    for pkg, when, launches in USAGE_RE.findall(text or ""):
        try:
            t = datetime.strptime(when.strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if t.year < 2000:                       # «1970-01-01»: never used in that period
            continue
        cur = out.setdefault(pkg, {"last_used": t, "launches": 0})
        cur["last_used"] = max(cur["last_used"], t)
        cur["launches"] = max(cur["launches"], int(launches or 0))
    return out


def doze(adb: Adb) -> dict:
    deep = adb.shell("cmd deviceidle enabled deep 2>/dev/null").strip()
    light = adb.shell("cmd deviceidle enabled light 2>/dev/null").strip()
    st = {"deep": deep == "1" if deep in ("0", "1") else None, "light": light == "1" if light in ("0", "1") else None}
    if st["deep"] is False or st["light"] is False:
        st["note"] = ("Doze (el reposo profundo de Android) está apagado: gasta batería en reposo. Se vuelve a encender "
                      "reiniciando el móvil o en Opciones de desarrollador (droidclean no lo cambia desde el ordenador).")
    return st


def unused_apps(adb: Adb, days: int = 60, user: int = 0, limit: int = 30) -> dict:
    from ..scan.storage import diskstats
    from ..tweaks import read_bucket
    p = probe(adb)
    live = live_protection(p)
    third = sorted(l[8:].strip() for l in adb.pm(f"pm list packages -3 --user {int(user)}").splitlines() if l.startswith("package:"))
    usage = parse_usage(adb.shell("dumpsys usagestats", timeout=120))
    sizes = {a["package"]: a for a in diskstats(adb.shell("dumpsys diskstats", timeout=60), limit=100000)["biggest_apps"]}
    now = datetime.now()
    rows, high_bucket = [], []
    for pkg in third:
        if protection_reason(pkg, live) or ALARM_RE.search(pkg):
            continue
        u = usage.get(pkg)
        idle_days = (now - u["last_used"]).days if u else None
        if u and idle_days < days:
            if idle_days >= 14:
                b = read_bucket(adb, pkg, user)
                if b in ("active", "working_set"):
                    high_bucket.append({"package": pkg, "bucket": b, "days_unused": idle_days,
                                        "suggest": "standby_restricted" if p.sdk >= 31 else "no_background"})
            continue
        rows.append({"package": pkg, "days_unused": idle_days, "never_seen": u is None,
                     "size_mb": sizes.get(pkg, {}).get("total_mb"), "cache_mb": sizes.get(pkg, {}).get("cache_mb"),
                     "notify_risk": bool(MESSAGING_RE.search(pkg)),
                     "suggest": "hibernate" if p.sdk >= 31 else "no_background"})
    rows.sort(key=lambda r: (-(r["size_mb"] or 0), r["package"]))
    return {"days": days, "unused": rows[:limit], "unused_count": len(rows), "high_bucket_unused": high_bucket[:limit],
            "note": ("«nunca vista» = sin uso registrado en las estadísticas (puede ser recién instalada o que el sistema "
                     "borró el historial): confirmar con la persona. Hibernar vacía su caché y le quita permisos hasta que "
                     "se abra (12+). Siempre ASK: nunca por defecto.")}


def optimize_audit(adb: Adb, days: int = 60, user: int = 0) -> dict:
    from ..tweaks import battery_defaults, speed_tricks
    harmful = speed_tricks(adb)
    defaults = battery_defaults(adb)
    apps = unused_apps(adb, days, user)
    suggestions = []
    if harmful:
        suggestions.append({"tweak_plan": {"tweaks": ["speed_undo"]}, "why": f"{len(harmful)} ajuste(s) que empeoran el móvil"})
    if defaults:
        suggestions.append({"tweak_plan": {"tweaks": ["battery_defaults"]}, "why": "el ahorro inteligente de Android está apagado"})
    by_tweak: dict[str, list[str]] = {}
    for r in apps["unused"] + apps["high_bucket_unused"]:
        by_tweak.setdefault(r["suggest"], []).append(r["package"])
    for tweak, pkgs in sorted(by_tweak.items()):
        suggestions.append({"tweak_plan": {"tweaks": [tweak], "packages": sorted(set(pkgs))},
                            "why": "apps sin uso: preguntar una a una a la persona (ASK)"})
    return {"harmful_settings": harmful, "battery_defaults_off": defaults, "doze": doze(adb), **apps,
            "suggestions": suggestions,
            "measure": "antes de aplicar nada: bench_snapshot (label «antes»); después, otra y bench_compare"}
