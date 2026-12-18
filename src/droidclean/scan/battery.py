"""Honest battery (F-2.10; lote 8: O-13 wake locks, O-24 aging): which apps used the battery since the last full charge, and which numbers lie.
Read-only. Rules from android-adb-debloat SKILL.md (no licence: rewritten) and cleanyourphone tools/extra.py (MIT):
«capacity 100 % of design» and «0 cycles» usually mean the gauge never learnt, not a new battery; health «Good» is
what most makers always report. Measure before promising (CLAUDE.md rule 11): if no app stands out, cleaning will
not make the battery last longer.
"""
from __future__ import annotations

import re

from ..adb import Adb

HEALTH = {"1": "desconocida", "2": "buena", "3": "sobrecalentada", "4": "agotada", "5": "sobretensión",
          "6": "fallo", "7": "fría"}
UID_RE = re.compile(r"^\s*UID (u(\d+)a(\d+)|\d+):\s*([\d.]+)", re.M)


def _uid_number(tag: str, user: str | None, app: str | None) -> int | None:
    if user is not None and app is not None:
        return int(user) * 100000 + 10000 + int(app)
    return int(tag) if tag.isdigit() else None


def drainers(stats: str, uid_to_pkg: dict[int, str], limit: int = 10) -> dict:
    """`dumpsys batterystats --charged` -> estimated mAh per app (Android 10+ text format; verificar en 10-17)."""
    cap = re.search(r"Capacity:\s*([\d.]+),\s*Computed drain:\s*([\d.]+)(?:,\s*actual drain:\s*([\d.\-]+))?", stats)
    rows = []
    for m in UID_RE.finditer(stats):
        uid = _uid_number(m.group(1), m.group(2), m.group(3))
        mah = float(m.group(4))
        if uid is None or mah <= 0:
            continue
        pkg = uid_to_pkg.get(uid % 100000)
        rows.append({"uid": uid, "package": pkg or ("sistema" if uid % 100000 < 10000 else f"uid {uid}"), "mah": round(mah, 1),
                     "user": uid // 100000})
    rows.sort(key=lambda r: -r["mah"])
    total = float(cap.group(2)) if cap else sum(r["mah"] for r in rows)
    for r in rows:
        r["share"] = round(100 * r["mah"] / total, 1) if total else None
    return {"capacity_mah": float(cap.group(1)) if cap else None, "computed_drain_mah": float(cap.group(2)) if cap else None,
            "actual_drain": cap.group(3) if cap and cap.group(3) else None, "apps": rows[:limit]}


DUR_RE = re.compile(r"(\d+)(h|ms|m|s)")


def parse_duration_ms(text: str) -> int:
    """«1h 2m 3s 45ms» -> milliseconds (batterystats text)."""
    mult = {"h": 3600000, "m": 60000, "s": 1000, "ms": 1}
    return sum(int(n) * mult[u] for n, u in DUR_RE.findall(text or ""))


def wakelocks(stats: str, uid_to_pkg: dict[int, str], limit: int = 10) -> dict:
    """O-13: who keeps the phone awake — partial wake locks per app and kernel wake locks, from
    `dumpsys batterystats --charged` (lines «Wake lock <name>: <time> partial (<n> times)»; **verificar** 10–17)."""
    per: dict[str, dict] = {}
    current = None
    for line in (stats or "").splitlines():
        head = re.match(r"^\s{2}(u(\d+)a(\d+)|\d+):\s*$", line)
        if head:
            uid = _uid_number(head.group(1), head.group(2), head.group(3))
            current = uid_to_pkg.get(uid % 100000) if uid is not None else None
            if current is None and uid is not None:
                current = "sistema" if uid % 100000 < 10000 else f"uid {uid}"
            continue
        m = re.match(r"^\s+Wake lock (.+?): (.+?) partial \((\d+) times\)", line)
        if m and current:
            row = per.setdefault(current, {"package": current, "partial_ms": 0, "times": 0, "top_lock": None, "_top": 0})
            ms = parse_duration_ms(m.group(2))
            row["partial_ms"] += ms
            row["times"] += int(m.group(3))
            if ms > row["_top"]:
                row["_top"], row["top_lock"] = ms, m.group(1)[:60]
    apps = sorted(per.values(), key=lambda r: -r["partial_ms"])[:limit]
    for r in apps:
        r.pop("_top", None)
        r["partial_min"] = round(r["partial_ms"] / 60000, 1)
    kernel = [{"name": n[:60], "minutes": round(parse_duration_ms(t) / 60000, 1), "times": int(c)}
              for n, t, c in re.findall(r"Kernel Wake lock (.+?): (.+?) realtime \((\d+) times\)", stats or "")]
    kernel.sort(key=lambda k: -k["minutes"])
    return {"apps": apps, "kernel": kernel[:5],
            "note": "Minutos con el móvil despierto por cada app desde la última carga completa. Las que la persona no use: "
                    "tweaks `no_wake`, `no_background`, `standby_restricted` o `hibernate`."}


def health_extra(adb: Adb, stats: str) -> dict:
    """O-24: what Android 14+ and the maker expose about the battery's age, with the usual «don't trust» rules."""
    bat = adb.shell("dumpsys battery")
    kv = dict(re.findall(r"^\s*([\w ]+):\s*(.+)$", bat, re.M))
    est = re.search(r"Estimated battery capacity:\s*([\d.]+)\s*mAh", stats or "")
    learned = re.search(r"Learned battery capacity:\s*([\d.]+)\s*mAh", stats or "")
    cycles = next((kv[k].strip() for k in kv if k.strip().lower() in ("cycle count", "battery cycle count")), None)
    out = {"cycles": int(cycles) if cycles and cycles.isdigit() else None,
           "estimated_capacity_mah": float(est.group(1)) if est else None,
           "learned_capacity_mah": float(learned.group(1)) if learned else None,
           "charge_limit_samsung": adb.shell("settings get global protect_battery").strip()}
    if out["charge_limit_samsung"] in ("null", ""):
        out["charge_limit_samsung"] = None
    cap = re.search(r"Capacity:\s*([\d.]+)", stats or "")
    design = float(cap.group(1)) if cap else None
    if design and out["learned_capacity_mah"]:
        out["capacity_pct_of_design"] = round(100 * out["learned_capacity_mah"] / design)
    notes = []
    if out["cycles"] == 0:
        notes.append("0 ciclos: el medidor no los cuenta (o se reinició), no es una batería nueva")
    if out.get("capacity_pct_of_design") and out["capacity_pct_of_design"] >= 100:
        notes.append("capacidad al 100 % del diseño: el medidor aún no ha aprendido")
    elif out.get("capacity_pct_of_design") and out["capacity_pct_of_design"] < 80:
        notes.append("menos del 80 % de la capacidad de diseño: cambiar la batería puede compensar más que optimizar")
    out["notes"] = notes or ["sin datos fiables de envejecimiento en este móvil (muchos fabricantes no los dan)"]
    return out


def battery(adb: Adb) -> dict:
    raw = adb.shell("dumpsys battery")
    kv = dict(re.findall(r"^\s*([\w ]+):\s*(.+)$", raw, re.M))
    uids = {}
    for line in adb.shell("pm list packages -U").splitlines():
        m = re.match(r"package:(\S+)\s+uid:(\d+)", line.strip())
        if m:
            uids[int(m.group(2)) % 100000] = m.group(1)
    stats = adb.shell("dumpsys batterystats --charged", timeout=90)
    d = drainers(stats, uids)
    level = kv.get("level", "").strip()
    out = {"level": int(level) if level.isdigit() else None, "health": HEALTH.get(kv.get("health", "").strip(), "desconocida"),
           "temperature_c": round(int(kv["temperature"]) / 10, 1) if kv.get("temperature", "").strip().lstrip("-").isdigit() else None,
           "since_full_charge": d, "distrust": [
               "«Salud: buena» lo dicen casi todos los fabricantes siempre: no es una medida.",
               "Capacidad al 100 % del diseño o 0 ciclos: el medidor no aprendió (o se reinició), no es una batería nueva.",
               "Los mAh por app son una estimación de Android (modelo de consumo del fabricante), no una medida."]}
    top = [a for a in d["apps"] if a["package"] not in ("sistema",) and (a["share"] or 0) >= 10]
    out["verdict"] = (("Apps que gastan mucho desde la última carga: " + ", ".join(f"{a['package']} ({a['share']} %)" for a in top)
                       + ". Mira si la persona las usa; si no, restringirlas (tweak_plan no_background / standby_restricted).")
                      if top else "Ninguna app destaca: limpiar no va a hacer que la batería dure más (medir antes de prometer).")
    out["wakelocks"] = wakelocks(stats, uids)                    # O-13 (lote 8)
    out["swelling_check"] = [                                     # N-AAD-11 (lote 10): no reading shows it, only looking
        "Con el móvil apagado, ponlo boca arriba en una mesa plana: si baila o gira como una peonza, la batería puede estar hinchada.",
        "Mira si la pantalla o la tapa se levantan, si hay un hueco nuevo en el borde o si se ve una mancha de luz en la pantalla.",
        "Si pasa: NO lo cargues, no lo aprietes ni lo pinches, apágalo y llévalo a un servicio técnico. Puede arder."]
    if out["level"] == 100 and re.search(r"(AC|USB|Wireless) powered: true", raw):
        out["always_charging"] = "Está al 100 % y enchufado: si vive así (de reloj, de mando…), la batería se hincha antes. Mejor desenchufarlo a ratos."
    out["aging"] = health_extra(adb, stats)                       # O-24 (lote 8)
    if out["temperature_c"] and out["temperature_c"] >= 40:
        out["verdict"] += " Ahora está caliente (≥ 40 °C): eso gasta y envejece la batería."
    return out
