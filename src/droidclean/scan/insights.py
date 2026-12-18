"""More optimization readings (lote 8, rest: O-15, O-18, O-19, O-21, O-23, O-25, O-26; docs/informes/INFORME-OPTIMIZACION.md).
Read only, except the thermal test (O-25), which loads the CPU for 30 s and therefore needs `confirm`.

- autostart (O-15): user apps that start by themselves at boot or unlock (H-14 receivers seen for performance),
  and uptime; the fix is the existing `no_background` tweak (a single receiver cannot be switched off by ADB);
- widgets (O-18): installed widget providers and how often they ask to update (`dumpsys appwidget`), Home app;
- notification noise (O-19): notifications posted right now per app (`dumpsys notification` WITHOUT --noredact:
  only package names are counted, never a text);
- update age (O-21): days since the security patch, Google Play system update, WebView and Play services versions;
- virtual RAM (O-23): swap kind (zram in RAM vs a file on flash) and the maker's «RAM extension» properties; it is
  only recommended if bench_launch/bench_snapshot show it helps (switching it is by screen only);
- device_config (O-26): a CLOSED list of keys «speed tricks» force (cached processes, freezer, compaction); only
  extreme values are flagged; undo with the `device_config_undo` tweak;
- thermal test (O-25): CPU frequencies and thermal status before and after 30 s of load; refused while charging or
  above 40 °C. Never `thermalservice override-status` (forbidden, X-16).
Formats marked «verificar» until seen on a real phone (I-24).
"""
from __future__ import annotations

import re
import time
from datetime import date

from ..adb import Adb
from ..guards import Refused

DEVICE_CONFIG_KEYS = {      # (namespace, key) -> (extreme if, why) — O-26, closed list
    ("activity_manager", "max_cached_processes"): (lambda v: v.isdigit() and (int(v) > 64 or int(v) < 8),
                                                   "número de apps en caché forzado a un valor extremo"),
    ("activity_manager", "max_phantom_processes"): (lambda v: v.isdigit() and int(v) > 256,
                                                    "límite de procesos «fantasma» desactivado a mano"),
    ("activity_manager", "use_compaction"): (lambda v: v == "false", "compactación de memoria apagada"),
    ("activity_manager_native_boot", "use_freezer"): (lambda v: v == "false", "congelador de apps en caché apagado"),
}


def autostart(adb: Adb, user: int = 0) -> dict:
    from .system_audit import _pkgs
    third = {l[8:].strip() for l in adb.pm(f"pm list packages -3 --user {int(user)}").splitlines() if l.startswith("package:")}
    boot = set()
    for action in ("android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED"):
        boot |= set(_pkgs(adb.shell(f"cmd package query-receivers --brief --user {int(user)} -a {action}")))
    unlock = set(_pkgs(adb.shell(f"cmd package query-receivers --brief --user {int(user)} -a android.intent.action.USER_PRESENT")))
    up = adb.shell("cat /proc/uptime").split()
    apps = sorted(third & (boot | unlock))
    return {"user_apps_at_boot": sorted(third & boot), "user_apps_at_unlock": sorted(third & unlock),
            "count": len(apps), "uptime_h": round(float(up[0]) / 3600, 1) if up and up[0].replace(".", "").isdigit() else None,
            "verdict": ("pocas apps se arrancan solas: no es la causa de la lentitud" if len(apps) <= 5 else
                        f"{len(apps)} apps se arrancan solas: las que la persona no use pueden ir a `no_background`"),
            "fix": {"tweak_plan": {"tweaks": ["no_background"], "packages": apps}} if apps else None,
            "note": "Android no deja apagar un solo receptor por ADB; MIUI tiene su propio «Inicio automático» (en Seguridad, a mano)."}


def parse_appwidget(text: str) -> list[dict]:
    """Providers with bound widgets: `[Provider ... ProviderId{...ComponentInfo{pkg/cls}}` + `updatePeriodMillis=N`."""
    out = []
    for block in re.split(r"\n\s*\[\d+\]\s*provider", text or ""):
        m = re.search(r"ComponentInfo\{([\w.]+)/([\w.$]+)\}", block)
        if not m:
            continue
        per = re.search(r"updatePeriodMillis=(\d+)", block)
        widgets = len(re.findall(r"appWidgetId=\d+", block)) or None
        out.append({"package": m.group(1), "update_minutes": int(per.group(1)) // 60000 if per else None, "widgets": widgets})
    return out


def widgets(adb: Adb) -> dict:
    rows = parse_appwidget(adb.shell("dumpsys appwidget", timeout=60))
    home = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME")
    home = home.strip().splitlines()[-1].split("/")[0] if home.strip() else None
    frequent = [r for r in rows if r["update_minutes"] is not None and 0 < r["update_minutes"] < 30]
    return {"home_app": home, "providers": rows, "frequent_updates": frequent,
            "verdict": ("widgets que se actualizan cada pocos minutos: quitarlos a mano puede ahorrar algo de batería"
                        if frequent else "los widgets no parecen un problema"),
            "note": "El tirón del inicio casi siempre es del propio lanzador, iconos o fondo animado: ningún comando ADB lo arregla."}


def notification_noise(adb: Adb, limit: int = 15) -> dict:
    dump = adb.shell("dumpsys notification", timeout=60)          # never --noredact: only package names are counted
    counts: dict[str, int] = {}
    for pkg in re.findall(r"NotificationRecord\([^)]*?pkg=([\w.]+)", dump):
        counts[pkg] = counts.get(pkg, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:limit]
    return {"active_by_app": [{"package": p, "active": n} for p, n in top],
            "note": "Avisos que hay AHORA en la barra, por app (no textos). Para silenciar: tweak `silence` (13+), canales por "
                    "pantalla (`scan_channels` → `ui_plan`) o `hide_distractions`."}


def _version(adb: Adb, pkg: str) -> str | None:
    m = re.search(r"versionName=(\S+)", adb.shell(f"dumpsys package {pkg} | grep versionName"))
    return m.group(1) if m else None


def update_age(adb: Adb, today: date | None = None) -> dict:
    today = today or date.today()
    patch = adb.getprop("ro.build.version.security_patch")
    days = None
    try:
        y, mo, d = (int(x) for x in patch.split("-"))
        days = (today - date(y, mo, d)).days
    except (ValueError, AttributeError):
        pass
    wv = re.search(r"Current WebView package \(name, version\):\s*\(([\w.]+),\s*([\w.\-]+)\)",
                   adb.shell("dumpsys webviewupdate"))
    out = {"security_patch": patch or None, "patch_age_days": days,
           "play_system_update": _version(adb, "com.google.android.modulemetadata"),
           "webview": {"package": wv.group(1), "version": wv.group(2)} if wv else None,
           "play_services": _version(adb, "com.google.android.gms")}
    out["verdict"] = ("parche de seguridad de hace más de un año: el fabricante ya no lo actualiza o hay una actualización pendiente"
                      if days is not None and days > 365 else
                      "parche de seguridad algo antiguo (más de 6 meses): mirar Ajustes › Sistema › Actualizaciones"
                      if days is not None and days > 180 else "actualizaciones al día" if days is not None else "no se pudo leer el parche")
    out["note"] = "Una actualización pendiente no se detecta bien por ADB: se mira a mano (open_settings)."
    return out


def parse_swaps(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[2].isdigit():
            out.append({"device": parts[0], "kind": "zram (en RAM)" if "zram" in parts[0] else "fichero en la memoria flash",
                        "size_mb": int(parts[2]) // 1024, "used_mb": int(parts[3]) // 1024 if parts[3].isdigit() else None})
    return out


def virtual_ram(adb: Adb) -> dict:
    swaps = parse_swaps(adb.shell("cat /proc/swaps"))
    props = {k: v for k, v in re.findall(r"^\[([\w.]+)\]: \[([^\]]*)\]", adb.shell("getprop"), re.M)
             if re.search(r"extm|ram_expand|memory_extension|swapfile|hybridswap|ramplus", k, re.I)}
    on_flash = [s for s in swaps if s["kind"].startswith("fichero")]
    return {"swaps": swaps, "maker_props": props,
            "verdict": ("hay RAM virtual en la memoria flash: medir arranques con y sin ella antes de decidir "
                        "(en eMMC puede ir peor)" if on_flash or props else "sin RAM virtual en la flash"),
            "how_to_measure": "bench_snapshot + bench_launch con 5 apps, cambiar el interruptor A MANO en Ajustes, reiniciar, repetir y bench_compare"}


def device_config_overrides(adb: Adb) -> dict:
    found = []
    for (ns, key), (extreme, why) in DEVICE_CONFIG_KEYS.items():
        v = adb.shell(f"cmd device_config get {ns} {key} 2>/dev/null").strip()
        if v and v != "null" and extreme(v):
            found.append({"namespace": ns, "key": key, "value": v, "why": why})
    return {"forced": found, "fix": {"tweak_plan": {"tweaks": ["device_config_undo"]}} if found else None,
            "note": "Solo una lista cerrada de claves que tocan los «trucos»; un valor normal puede venir de Google y no se toca."}


def _freqs(adb: Adb) -> list[int]:
    out = adb.shell("cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq 2>/dev/null")
    return [int(x) // 1000 for x in out.split() if x.isdigit()]


def _thermal(adb: Adb) -> int | None:
    m = re.search(r"Thermal Status:\s*(\d)", adb.shell("dumpsys thermalservice"))
    return int(m.group(1)) if m else None


def thermal_test(adb: Adb, confirm: bool = False, seconds: int = 30) -> dict:
    """O-25: does it slow down when hot? 30 s of CPU load (gzip of zeros, ends by itself), frequencies before/after."""
    if not confirm:
        raise Refused("La prueba calienta el móvil unos 30 s: hace falta confirm=true (con permiso de la persona).")
    bat = adb.shell("dumpsys battery")
    temp = re.search(r"temperature:\s*(\d+)", bat)
    if re.search(r"(AC|USB|Wireless) powered:\s*true", bat):
        raise Refused("Está cargando: la prueba no se hace cargando (calienta más y no mide bien).")
    if temp and int(temp.group(1)) >= 400:
        raise Refused("La batería ya está a 40 °C o más: no se calienta más.")
    seconds = min(max(int(seconds), 10), 45)
    before, t0 = _freqs(adb), _thermal(adb)
    started = time.monotonic()
    adb.shell(f"toybox timeout {seconds} sh -c 'cat /dev/zero | gzip -c > /dev/null' 2>/dev/null; true", timeout=seconds + 30)
    after, t1 = _freqs(adb), _thermal(adb)
    top_b, top_a = (max(before) if before else None), (max(after) if after else None)
    drop = round(100 * (top_b - top_a) / top_b) if top_b and top_a is not None else None
    temp2 = re.search(r"temperature:\s*(\d+)", adb.shell("dumpsys battery"))
    return {"seconds": round(time.monotonic() - started), "max_mhz_before": top_b, "max_mhz_after": top_a, "drop_pct": drop,
            "thermal_status_before": t0, "thermal_status_after": t1,
            "battery_c_after": round(int(temp2.group(1)) / 10, 1) if temp2 else None,
            "verdict": ("se frena al calentarse (bajan las frecuencias o sube el estado térmico): quitar la funda y no usarlo "
                        "cargando; ningún ajuste de software lo arregla" if (drop or 0) >= 25 or (t1 or 0) > (t0 or 0) else
                        "no se frena en 30 s de carga")}


from .leftovers import foreign_operator, quick_apps, suspended_elsewhere   # noqa: E402  (lote 10)

SECTIONS = {"operator": foreign_operator, "suspended": suspended_elsewhere, "quick_apps": quick_apps, "autostart": autostart, "widgets": widgets, "notifications": notification_noise, "updates": update_age,
            "virtual_ram": virtual_ram, "device_config": device_config_overrides}


def insights(adb: Adb, sections: list[str] | None = None) -> dict:
    from ..adb import InvalidArgument
    wanted = sections or list(SECTIONS)
    bad = [s for s in wanted if s not in SECTIONS]
    if bad:
        raise InvalidArgument(f"secciones desconocidas {bad}; existen: {list(SECTIONS)}")
    return {s: SECTIONS[s](adb) for s in wanted}
