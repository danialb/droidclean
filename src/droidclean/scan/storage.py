"""Storage (F-2.13, F-4.19): free space, apps and caches that take most, big files, possible duplicates and
what could be cleaned BY HAND. Read-only (freeing app caches is `tweaks.trim_caches`, a maintenance write).

Steps from cleanyourandroid AGENTS.md step 5 (no licence: rewritten). droidclean never deletes the person's files
(same rule as the photos project: «se borran a mano»): it lists them with their size and folder; the person
decides. File names are personal data: they stay in the reply to the person, never in a report by default.
Duplicates = same size AND same MD5 (toybox md5sum on the phone; nothing is copied to the PC).
"""
from __future__ import annotations

import re

from ..adb import Adb, shq

SDCARD = "/sdcard"


def _df(adb: Adb, path: str) -> dict | None:
    out = adb.shell(f"df -k {shq(path)}")
    rows = [l.split() for l in out.splitlines()[1:] if len(l.split()) >= 4]
    if not rows:
        return None
    total, used, avail = (int(x) for x in rows[-1][1:4])
    return {"total_gb": round(total / 1048576, 1), "used_gb": round(used / 1048576, 1), "free_gb": round(avail / 1048576, 1),
            "free_pct": round(100 * avail / total, 1) if total else None}


def _list(text: str, key: str) -> list[str]:
    m = re.search(rf"^{key}:\s*\[(.*)\]\s*$", text, re.M)
    return [x.strip().strip('"') for x in m.group(1).split(",")] if m and m.group(1).strip() else []


def diskstats(text: str, limit: int = 10) -> dict:
    """`dumpsys diskstats`: per-app sizes (bytes) — the lists `Package Names`, `App Sizes`, `App Data Sizes`,
    `Cache Sizes` share the same order (Android 8+; verificar en 10-17)."""
    names = _list(text, "Package Names")
    sizes = [int(x) for x in _list(text, "App Sizes") if x.lstrip("-").isdigit()]
    data = [int(x) for x in _list(text, "App Data Sizes") if x.lstrip("-").isdigit()]
    cache = [int(x) for x in _list(text, "Cache Sizes") if x.lstrip("-").isdigit()]
    apps = []
    for i, n in enumerate(names):
        a = sizes[i] if i < len(sizes) else 0
        dd = data[i] if i < len(data) else 0
        c = cache[i] if i < len(cache) else 0
        apps.append({"package": n, "total_mb": round((a + dd) / 1048576), "cache_mb": round(c / 1048576)})
    cats = {k: int(v) // 1048576 for k, v in re.findall(r"^(App Size|App Data Size|App Cache Size|Photos Size|Videos Size|"
                                                        r"Audio Size|Downloads Size|System Size|Other Size): (\d+)", text, re.M)}
    return {"by_kind_mb": cats, "biggest_apps": sorted(apps, key=lambda a: -a["total_mb"])[:limit],
            "biggest_caches": [a for a in sorted(apps, key=lambda a: -a["cache_mb"]) if a["cache_mb"] > 0][:limit],
            "cache_total_mb": round(sum(cache) / 1048576)}


def _sized(text: str) -> list[tuple[int, str]]:
    out = []
    for line in text.splitlines():
        size, sep, path = line.partition("|")
        if sep and size.strip().isdigit() and path.startswith(SDCARD):
            out.append((int(size), path))
    return out


def big_files(adb: Adb, min_mb: int = 100, limit: int = 30) -> list[dict]:
    out = adb.shell(f"find {SDCARD}/ -type f -size +{int(min_mb) * 1024}k 2>/dev/null | "
                    "while IFS= read -r f; do echo \"$(stat -c %s \"$f\")|$f\"; done", timeout=120)
    rows = sorted(_sized(out), key=lambda r: -r[0])[:limit]
    return [{"mb": round(s / 1048576), "path": p, "folder": p.rsplit("/", 1)[0]} for s, p in rows]


def duplicates(adb: Adb, min_mb: int = 5, max_hash: int = 60) -> list[dict]:
    """Same size + same MD5. Only files of at least `min_mb`, at most `max_hash` hashed (bounded time)."""
    out = adb.shell(f"find {SDCARD}/ -type f -size +{int(min_mb) * 1024}k 2>/dev/null | "
                    "while IFS= read -r f; do echo \"$(stat -c %s \"$f\")|$f\"; done", timeout=120)
    by_size: dict[int, list[str]] = {}
    for s, p in _sized(out):
        by_size.setdefault(s, []).append(p)
    groups, hashed = [], 0
    for size, paths in sorted(by_size.items(), key=lambda kv: -kv[0]):
        if len(paths) < 2 or hashed + len(paths) > max_hash:
            continue
        hashed += len(paths)
        sums: dict[str, list[str]] = {}
        for p in paths:
            h = adb.shell(f"md5sum {shq(p)} 2>/dev/null").split()
            if h and re.fullmatch(r"[0-9a-f]{32}", h[0]):
                sums.setdefault(h[0], []).append(p)
        groups += [{"mb": round(size / 1048576), "copies": v, "can_free_mb": round(size * (len(v) - 1) / 1048576)}
                   for v in sums.values() if len(v) > 1]
    return groups


def _du(adb: Adb, path: str) -> int | None:
    m = re.match(r"(\d+)", adb.shell(f"du -sk {shq(path)} 2>/dev/null"))
    return int(m.group(1)) // 1024 if m else None


def manual_candidates(adb: Adb) -> dict:
    """What the PERSON could delete by hand (F-4.19): thumbnail cache, APKs in Downloads."""
    apks = _sized(adb.shell(f"ls {SDCARD}/Download/ 2>/dev/null | while IFS= read -r f; do case \"$f\" in *.apk) "
                            f"echo \"$(stat -c %s \"{SDCARD}/Download/$f\")|{SDCARD}/Download/$f\";; esac; done"))
    return {"thumbnails_mb": _du(adb, f"{SDCARD}/DCIM/.thumbnails"),
            "apks_in_downloads": [{"mb": round(s / 1048576), "path": p} for s, p in apks],
            "note": ("droidclean no borra ficheros: los de esta lista los borra la persona con su gestor de archivos. Las "
                     "miniaturas se regeneran solas; los APK descargados ya instalados sobran.")}


def orphans(adb: Adb, user: int = 0) -> dict:
    """O-22: leftovers the PERSON may remove by hand (droidclean never deletes files, D-32): `Android/obb` and
    `Android/data` folders of apps that are no longer installed, and apps uninstalled but keeping their data."""
    installed = {l[8:].strip() for l in adb.pm(f"pm list packages --user {int(user)}").splitlines() if l.startswith("package:")}
    with_u = {l[8:].strip() for l in adb.pm(f"pm list packages -u --user {int(user)}").splitlines() if l.startswith("package:")}
    folders = []
    for base in ("/sdcard/Android/obb", "/sdcard/Android/data"):
        for name in adb.shell(f"ls {base} 2>/dev/null").split():
            if re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", name) and name not in installed:
                folders.append({"folder": f"{base}/{name}", "package": name, "size_mb": _du(adb, f"{base}/{name}")})
    folders.sort(key=lambda f: -(f["size_mb"] or 0))
    return {"folders_of_missing_apps": folders[:30], "total_mb": sum(f["size_mb"] or 0 for f in folders),
            "uninstalled_keeping_data": sorted(with_u - installed),
            "note": "Solo se enseñan: pueden tener datos que la persona quiere. Se borran a mano (Archivos) o, si fue una "
                    "desinstalación con -k, la app vuelve con sus datos al reinstalarla. En 11+ `Android/data` puede no verse."}


def storage(adb: Adb, files: bool = True) -> dict:
    out = {"data": _df(adb, "/data"), "diskstats": diskstats(adb.shell("dumpsys diskstats", timeout=90))}
    if files:
        out["big_files"] = big_files(adb)
        out["duplicates"] = duplicates(adb)
        out["manual"] = manual_candidates(adb)
        out["orphans"] = orphans(adb)                              # O-22 (lote 8)
    free = (out["data"] or {}).get("free_pct")
    out["verdict"] = ("Queda poco espacio (menos del 10 %): el móvil va más lento y las actualizaciones fallan."
                      if free is not None and free < 10 else "Hay espacio suficiente: liberar más no hará que vaya más rápido.")
    out["note"] = "Rutas de ficheros: datos personales de la persona, solo para enseñárselos; nunca en un informe."
    return out
