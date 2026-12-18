"""Measure before promising (lote 8: O-01, O-02, O-03, O-04, O-05; CLAUDE.md rule 11; docs/informes/INFORME-OPTIMIZACION.md).

droidclean only says «faster» or «less battery» with numbers measured on THIS phone, before and after, and
says «no change» when the difference is inside the noise. A snapshot is saved on the PC under
`devices/<key>/bench/<label>.json`; `compare` reads two of them.

- memory (O-03): /proc/meminfo, the `dumpsys meminfo` summary lines, PSI (/proc/pressure/memory), low-RAM flag
  and how many processes the low-memory killer ended (events buffer, read only: never `logcat -c`);
- io (O-04): free space and the write latency line of `dumpsys diskstats` (no `dd`: nothing is written);
- idle drain (O-05): screen-off % per hour from the discharge steps Android already recorded
  (`dumpsys batterystats --checkin`, rows `dsd`), no waiting for hours;
- launch (O-01): `am start -W` (cold = `-S`) of apps the person chose, median of N runs (touch.measure_launch,
  W-ui: it opens apps; protected and banking apps refused);
- jank (O-02): `dumpsys gfxinfo <pkg> reset` -> the same scrolls -> janky frames % and p90.
All formats marked «verificar» in the report until seen on a real phone (I-24).
"""
from __future__ import annotations

import re
import statistics
from datetime import datetime

from ..adb import Adb, InvalidArgument, check_package
from ..state import device_dir, read_json, write_json

LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


# ---- parsers (pure, tested with fixtures) ------------------------------------------------------------------------

def _kb(text: str, key: str) -> int | None:
    m = re.search(rf"^{key}:\s+(\d+)\s*kB", text or "", re.M)
    return int(m.group(1)) if m else None


def parse_proc_meminfo(text: str) -> dict:
    total, avail = _kb(text, "MemTotal"), _kb(text, "MemAvailable")
    swap_t, swap_f = _kb(text, "SwapTotal"), _kb(text, "SwapFree")
    return {"total_mb": total // 1024 if total else None, "available_mb": avail // 1024 if avail else None,
            "available_pct": round(100 * avail / total, 1) if total and avail is not None else None,
            "swap_total_mb": swap_t // 1024 if swap_t else 0,
            "swap_used_mb": (swap_t - swap_f) // 1024 if swap_t and swap_f is not None else 0}


def parse_meminfo_summary(text: str) -> dict:
    """«Lost RAM» and ZRAM lines of the `dumpsys meminfo` summary (K with thousands separators)."""
    def k(label):
        m = re.search(rf"{label}:\s*([\d,.]+)K", text or "")
        return int(re.sub(r"[,.]", "", m.group(1))) // 1024 if m else None
    z = re.search(r"ZRAM:\s*([\d,.]+)K physical used for\s*([\d,.]+)K in swap", text or "")
    return {"lost_mb": k("Lost RAM"), "free_mb": k("Free RAM"),
            "zram_physical_mb": int(re.sub(r"[,.]", "", z.group(1))) // 1024 if z else None,
            "zram_swapped_mb": int(re.sub(r"[,.]", "", z.group(2))) // 1024 if z else None}


def parse_psi(text: str) -> dict | None:
    """/proc/pressure/memory: `some avg10=… avg60=…` and `full …` (% of time stalled waiting for memory)."""
    out = {}
    for kind in ("some", "full"):
        m = re.search(rf"^{kind} avg10=([\d.]+) avg60=([\d.]+) avg300=([\d.]+)", text or "", re.M)
        if m:
            out[kind] = {"avg10": float(m.group(1)), "avg60": float(m.group(2)), "avg300": float(m.group(3))}
    return out or None


def count_lmk_kills(events: str) -> dict:
    kills = [l for l in (events or "").splitlines() if "am_kill" in l]
    low = [l for l in kills if re.search(r"lmk|low ?mem|memory", l, re.I)]
    return {"kills_in_buffer": len(kills), "low_memory_kills": len(low)}


def parse_latency(diskstats: str) -> dict:
    m = re.search(r"Latency:\s*(\d+)ms\s*\[512B Data Write\]", diskstats or "")
    f = re.search(r"Data-Free:\s*(\d+)K\s*/\s*(\d+)K total\s*=\s*(\d+)% free", diskstats or "")
    return {"write_latency_ms": int(m.group(1)) if m else None, "data_free_pct": int(f.group(3)) if f else None}


SCREEN_OFF = {"s-", "sd", "sds"}


def parse_discharge_steps(checkin: str) -> dict:
    """`dumpsys batterystats --checkin` rows `…,i,dsd,<ms>,<level>,<screen>,<powersave>,<idle>` (one per 1 % lost).
    Screen-off steps without battery saver give the idle drain in %/h (O-05, AOSP BatteryStats dumpDurationSteps)."""
    off_ms, off_steps, on_ms, on_steps = 0, 0, 0, 0
    for line in (checkin or "").splitlines():
        parts = line.strip().split(",")
        if "dsd" not in parts:
            continue
        i = parts.index("dsd")
        rest = parts[i + 1:]
        if len(rest) < 3 or not rest[0].isdigit():
            continue
        ms, screen = int(rest[0]), rest[2]
        save = rest[3] if len(rest) > 3 else ""
        if screen in SCREEN_OFF and save != "p+":
            off_ms, off_steps = off_ms + ms, off_steps + 1
        elif screen == "s+":
            on_ms, on_steps = on_ms + ms, on_steps + 1
    rate = lambda steps, ms: round(steps / (ms / 3600000), 2) if ms > 0 else None    # noqa: E731
    hours = round(off_ms / 3600000, 1)
    return {"screen_off_pct_per_hour": rate(off_steps, off_ms), "screen_off_hours": hours,
            "screen_on_pct_per_hour": rate(on_steps, on_ms), "steps": off_steps + on_steps,
            "reliable": hours >= 12, "note": None if hours >= 12 else
            "menos de 12 h de reposo registradas desde la última carga: cifra orientativa"}


def parse_gfxinfo(text: str) -> dict:
    total = re.search(r"Total frames rendered:\s*(\d+)", text or "")
    janky = re.search(r"Janky frames:\s*(\d+)\s*\(([\d.]+)%\)", text or "")
    pct = {p: int(m.group(1)) for p in (50, 90, 95, 99)
           if (m := re.search(rf"{p}th percentile:\s*(\d+)ms", text or ""))}
    return {"frames": int(total.group(1)) if total else None, "janky": int(janky.group(1)) if janky else None,
            "janky_pct": float(janky.group(2)) if janky else None, "p50_ms": pct.get(50), "p90_ms": pct.get(90),
            "p95_ms": pct.get(95), "p99_ms": pct.get(99)}


# ---- readings (read only) ------------------------------------------------------------------------------------------

def memory(adb: Adb) -> dict:
    out = parse_proc_meminfo(adb.shell("cat /proc/meminfo"))
    out.update(parse_meminfo_summary(adb.shell("dumpsys meminfo | grep -E 'Free RAM|Lost RAM|ZRAM'", timeout=60)))
    out["psi"] = parse_psi(adb.shell("cat /proc/pressure/memory 2>/dev/null"))
    out.update(count_lmk_kills(adb.shell("logcat -b events -d -t 5000 2>/dev/null | grep am_kill", timeout=60)))
    out["low_ram_device"] = adb.getprop("ro.config.low_ram") == "true"
    psi10 = (out["psi"] or {}).get("some", {}).get("avg10")
    if out.get("available_pct") is not None and out["available_pct"] >= 25 and (psi10 is None or psi10 < 1):
        out["verdict"] = "sobra memoria: limpiar la RAM no lo hará más rápido"
    elif psi10 is not None and psi10 >= 10 or out["low_memory_kills"] >= 20:
        out["verdict"] = "le falta memoria de verdad: menos apps en segundo plano sí ayuda"
    else:
        out["verdict"] = "memoria justa: medir el arranque de apps antes de tocar nada"
    return out


DD_FILE = "/data/local/tmp/droidclean-io.txt"           # droidclean's own temp file (cmdclass.OWN_RM)


def parse_dd(text: str) -> float | None:
    """toybox/dd «67108864 bytes (64 M) copied, 0.512 s, 125 M/s» -> MB/s (verificar en 10-17)."""
    m = re.search(r"(\d+) bytes .*?copied,\s*([\d.]+)\s*s", text or "")
    if not m or float(m.group(2)) <= 0:
        return None
    return round(int(m.group(1)) / 1048576 / float(m.group(2)), 1)


def write_test(adb: Adb, mb: int = 64) -> dict:
    """O-04 (optional): write `mb` MB to droidclean's own temp file with fsync and remove it (only if > 1 GB free)."""
    from .storage import _df
    free = (_df(adb, "/data") or {}).get("free_gb") or 0
    if free < 1:
        return {"skipped": "menos de 1 GB libre: no se escribe nada"}
    mb = min(max(int(mb), 16), 128)
    # path written out (not {DD_FILE}) so the generated docs and the forbidden check see it is droidclean's own file
    out = adb.shell(f"dd if=/dev/zero of=/data/local/tmp/droidclean-io.txt bs=1048576 count={mb} conv=fsync 2>&1; "
                    "rm -f /data/local/tmp/droidclean-io.txt", timeout=180)
    speed = parse_dd(out)
    return {"write_mb_s": speed, "mb": mb, "note": "solo escritura (la lectura saldría de la caché y no sería real)"}


def io(adb: Adb, write: bool = False) -> dict:
    out = parse_latency(adb.shell("dumpsys diskstats", timeout=60))
    if write:
        out["write_test"] = write_test(adb)
    if out["data_free_pct"] is not None:
        out["verdict"] = ("poco espacio: por debajo del 10–15 % libre las escrituras se frenan"
                          if out["data_free_pct"] < 15 else "espacio suficiente: vaciar cachés no cambiará la velocidad")
    return out


def idle_drain(adb: Adb) -> dict:
    out = parse_discharge_steps(adb.shell("dumpsys batterystats --checkin | grep ',dsd,'", timeout=120))
    r = out["screen_off_pct_per_hour"]
    if r is not None:
        out["verdict"] = ("reposo normal (≈0,3–1 %/h, orden de magnitud, verificar)" if r <= 1.0 else
                          "reposo algo alto" if r <= 2.0 else "reposo alto: alguna app no deja dormir al móvil (ver «Batería»: quién lo mantiene despierto)")
    return out


def launch(adb: Adb, packages: list[str], runs: int = 3, cold: bool = True) -> dict:
    """Median launch time per app (O-01). Opens each app `runs` times, then goes Home."""
    from ..touch import key, measure_launch
    runs = min(max(int(runs), 1), 7)
    if not packages or len(packages) > 10:
        raise InvalidArgument("de 1 a 10 apps")
    result = {}
    try:
        for pkg in packages:
            check_package(pkg)
            times, last = [], {}
            for _ in range(runs):
                last = measure_launch(adb, pkg, cold=cold)
                if not last.get("ok"):
                    break
                times.append(last["total_ms"])
            result[pkg] = ({"median_ms": int(statistics.median(times)), "runs_ms": times,
                            "launch_state": last.get("launch_state")} if times else
                           {"error": last.get("reason") or f"am start: {last.get('status')}"})
    finally:
        key(adb, "home")
    return result


def jank(adb: Adb, package: str, swipes: int = 8) -> dict:
    """Frames with a hitch while scrolling the same app the same way (O-02)."""
    from ..touch import key, launch as open_app, scroll
    check_package(package)
    swipes = min(max(int(swipes), 3), 20)
    opened = open_app(adb, package)
    if not opened.get("opened"):
        return {"error": opened.get("reason")}
    import time
    time.sleep(2.0)
    adb.shell(f"dumpsys gfxinfo {package} reset")             # zero the counters (statistics only, not a setting)
    done = 0
    try:
        for i in range(swipes):
            scroll(adb, "down" if i % 4 != 3 else "up", 0.6)
            done += 1
    except Exception as exc:                                    # nothing scrollable / refused: report what we have
        if done == 0:
            key(adb, "home")
            return {"error": f"no se pudo desplazar en esa app ({exc})"}
    out = parse_gfxinfo(adb.shell(f"dumpsys gfxinfo {package}"))
    key(adb, "home")
    out["swipes"] = done
    if out["janky_pct"] is not None:
        out["verdict"] = ("fluida: no hay nada que arreglar" if out["janky_pct"] < 5 and (out["p90_ms"] or 0) <= 17 else
                          "algunos tirones" if out["janky_pct"] < 15 else "muchos tirones")
    return out


# ---- snapshots and comparison ---------------------------------------------------------------------------------------

def _path(device_key: str, label: str):
    if not LABEL_RE.match(label or ""):
        raise InvalidArgument("label: letras, números, - y _ (máximo 40)")
    return device_dir(device_key) / "bench" / f"{label}.json"


def snapshot(adb: Adb, label: str, launch_packages: list[str] | None = None, jank_package: str | None = None,
             runs: int = 3, write_test: bool = False) -> dict:
    """Save memory + io + idle drain (+ launch times and jank if asked: those open apps) as `<label>`."""
    from ..device import probe
    p = probe(adb)
    path = _path(p.device_key, label)
    snap = {"label": label, "taken": datetime.now().isoformat(timespec="seconds"), "sdk": p.sdk, "model": p.model,
            "fingerprint": p.props.get("fingerprint", ""), "memory": memory(adb), "io": io(adb, write_test), "idle": idle_drain(adb)}
    if launch_packages:
        snap["launch"] = launch(adb, launch_packages, runs)
    if jank_package:
        snap["jank"] = {jank_package: jank(adb, jank_package)}
    write_json(path, snap)
    snap["saved"] = str(path)
    return snap


def snapshots(device_key: str) -> list[str]:
    folder = device_dir(device_key) / "bench"
    return sorted(p.stem for p in folder.glob("*.json")) if folder.is_dir() else []


def _delta(name: str, a, b, noise: float, unit: str, lower_is_better: bool = True) -> dict | None:
    if a is None or b is None:
        return None
    d = round(b - a, 2)
    if abs(d) <= noise:
        verdict = "igual (dentro del ruido)"
    else:
        verdict = "mejor" if (d < 0) == lower_is_better else "peor"
    return {"what": name, "before": a, "after": b, "change": d, "unit": unit, "verdict": verdict}


def compare(device_key: str, before: str, after: str) -> dict:
    """Before/after with a noise margin per metric: only differences above it count (rule 11)."""
    a, b = read_json(_path(device_key, before), None), read_json(_path(device_key, after), None)
    if a is None or b is None:
        raise InvalidArgument(f"no existe la medida {before if a is None else after!r}; hay: {snapshots(device_key)}")
    rows = [
        _delta("RAM disponible", a["memory"].get("available_pct"), b["memory"].get("available_pct"), 3, "%", False),
        _delta("procesos cerrados por falta de memoria (búfer)", a["memory"].get("low_memory_kills"),
               b["memory"].get("low_memory_kills"), 3, "procesos"),
        _delta("latencia de escritura", a["io"].get("write_latency_ms"), b["io"].get("write_latency_ms"), 2, "ms"),
        _delta("velocidad de escritura", (a["io"].get("write_test") or {}).get("write_mb_s"),
               (b["io"].get("write_test") or {}).get("write_mb_s"), 10, "MB/s", False),
        _delta("espacio libre", a["io"].get("data_free_pct"), b["io"].get("data_free_pct"), 1, "%", False),
        _delta("gasto en reposo", a["idle"].get("screen_off_pct_per_hour"), b["idle"].get("screen_off_pct_per_hour"),
               0.2, "%/h"),
    ]
    for pkg in sorted(set(a.get("launch", {})) & set(b.get("launch", {}))):
        x, y = a["launch"][pkg].get("median_ms"), b["launch"][pkg].get("median_ms")
        if x and y:
            rows.append(_delta(f"arranque de {pkg}", x, y, max(50, 0.1 * x), "ms"))
    for pkg in sorted(set(a.get("jank", {})) & set(b.get("jank", {}))):
        rows.append(_delta(f"tirones en {pkg}", a["jank"][pkg].get("janky_pct"), b["jank"][pkg].get("janky_pct"), 3, "%"))
    rows = [r for r in rows if r]
    notes = []
    if a.get("fingerprint") != b.get("fingerprint"):
        notes.append("el sistema cambió entre las dos medidas (¿actualización?): la comparación vale menos")
    if not (b["idle"].get("reliable") and a["idle"].get("reliable")):
        notes.append("el gasto en reposo necesita 12 h de reposo en cada medida para ser fiable")
    better = sum(1 for r in rows if r["verdict"] == "mejor")
    worse = sum(1 for r in rows if r["verdict"] == "peor")
    summary = ("no hay diferencias por encima del ruido: no se puede decir que haya mejorado" if not better and not worse
               else f"{better} medida(s) mejor y {worse} peor, por encima del ruido (medido en este móvil, aproximado)")
    return {"before": before, "after": after, "rows": rows, "summary": summary, "notes": notes}


def add_to_snapshot(adb: Adb, label: str, section: str, data: dict) -> dict:
    """Add launch times or jank (measured with the W-ui tools) to the snapshot `label` (created if missing)."""
    from ..device import probe
    if section not in ("launch", "jank"):
        raise InvalidArgument("section: launch | jank")
    p = probe(adb)
    path = _path(p.device_key, label)
    snap = read_json(path, None) or {"label": label, "taken": datetime.now().isoformat(timespec="seconds"), "sdk": p.sdk,
                                     "model": p.model, "fingerprint": p.props.get("fingerprint", ""),
                                     "memory": {}, "io": {}, "idle": {}}
    snap.setdefault(section, {}).update(data)
    write_json(path, snap)
    return {"label": label, "section": section, "measured": data, "saved": str(path)}
