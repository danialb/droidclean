"""Health snapshot: measure before promising (F-2.9; android-adb-debloat SKILL.md methodology).

Read-only. Says plainly when the phone is NOT slow: then the honest benefit of cleaning is battery,
heat, privacy and fewer things phoning home, not speed.
"""
from __future__ import annotations

import re

from ..adb import Adb


def _kv_kb(text: str, key: str) -> int | None:
    m = re.search(rf"^{key}:\s+(\d+) kB", text, re.M)
    return int(m.group(1)) if m else None


def top_pss(meminfo: str, n: int = 10) -> list[dict]:
    """Top processes from the `Total PSS by process:` block of `dumpsys meminfo` (parsed in Python)."""
    block = meminfo.split("Total PSS by process:", 1)
    rows = []
    if len(block) == 2:
        for line in block[1].splitlines()[1:]:
            m = re.match(r"\s*([\d,]+)K: (\S+) \(pid (\d+)", line)
            if not m:
                if rows and not line.strip():
                    break
                continue
            rows.append({"mb": round(int(m.group(1).replace(",", "")) / 1024, 1), "process": m.group(2)})
            if len(rows) >= n:
                break
    return rows


def health(adb: Adb) -> dict:
    mem = adb.shell("cat /proc/meminfo")
    total, avail = _kv_kb(mem, "MemTotal"), _kv_kb(mem, "MemAvailable")
    ratio = round(avail / total, 2) if total and avail else None
    freqs = adb.shell("for c in /sys/devices/system/cpu/cpu[0-9]*; do echo $(cat $c/cpufreq/scaling_cur_freq 2>/dev/null) "
                      "$(cat $c/cpufreq/cpuinfo_max_freq 2>/dev/null); done")
    cur_max = [tuple(map(int, l.split())) for l in freqs.splitlines() if re.fullmatch(r"\d+ \d+", l.strip())]
    thermal = re.search(r"Thermal Status:\s*(\d+)", adb.shell("dumpsys thermalservice"))
    meminfo = adb.shell("dumpsys meminfo", timeout=90)
    status = int(thermal.group(1)) if thermal else None
    verdict = []
    if ratio is not None:
        verdict.append("Memoria holgada: limpiar no lo hará más rápido." if ratio >= 0.25
                       else "Poca memoria libre: quitar procesos en segundo plano puede notarse.")
    if status is not None and status >= 2:
        verdict.append("El móvil está limitando su potencia por temperatura (térmico ≥ 2).")
    return {
        "memory": {"total_mb": round(total / 1024) if total else None, "available_mb": round(avail / 1024) if avail else None,
                   "available_ratio": ratio},
        "cpu": [{"cur_mhz": c // 1000, "max_mhz": m // 1000} for c, m in cur_max],
        "thermal_status": status,
        "top_memory": top_pss(meminfo),
        "verdict": verdict,
        "avoid": ["límite de procesos en segundo plano", "«no mantener actividades»", "apps limpiadoras/aceleradoras",
                  "bajar la resolución con wm size sin medir"],
    }
