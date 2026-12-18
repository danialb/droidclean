"""What droidclean did on each phone, WITHOUT the phone (S-24, N-NOBS-05, lote 10). Reads only this PC's state folder.

`device.json` (brand, model, Android; no serial, no identifiers) is written with the first backup or change, so a folder
can be recognised later. Phones from before that file show up as «modelo no guardado» until they are connected again.
"""
from __future__ import annotations

from datetime import datetime

from .adb import InvalidArgument
from .state import device_dir, read_json, root, write_json

LIVE = ("applied", "revert_failed", "pending")


def remember_device(probe) -> None:
    write_json(device_dir(probe.device_key) / "device.json",
               {"brand": probe.brand, "model": probe.model, "market_name": probe.props.get("oplus_market", ""),
                "android": probe.android, "sdk": probe.sdk, "rom": probe.rom,
                "last_seen": datetime.now().isoformat(timespec="seconds")})


def _keys() -> list[str]:
    base = root() / "devices"
    return sorted(d.name for d in base.iterdir() if d.is_dir() and d.name.startswith("sn-")) if base.is_dir() else []


def _card(key: str) -> dict:
    folder = root() / "devices" / key
    info = read_json(folder / "device.json", {}) or {}
    entries = (read_json(folder / "journal.json", {"entries": []}) or {}).get("entries", [])
    backups = sorted((folder / "backups").glob("*.json")) if (folder / "backups").is_dir() else []
    return {"phone": key, "name": " ".join(x for x in (info.get("brand"), info.get("market_name") or info.get("model")) if x)
            or "modelo no guardado", "model": info.get("model"), "android": info.get("android"),
            "last_seen": info.get("last_seen"), "backups": len(backups),
            "last_backup": backups[-1].stem[:15] if backups else None, "changes": len(entries),
            "still_applied": sum(1 for e in entries if e["state"] in LIVE and e["action"] not in ("maintenance", "lockdown")),
            "last_change": max((e["ts"] for e in entries), default=None), "folder": str(folder)}


def resolve(phone: str) -> str:
    """Exact key, or a unique piece of the key, brand or model."""
    keys = _keys()
    if phone in keys:
        return phone
    want = phone.strip().lower()
    hits = [c["phone"] for c in map(_card, keys) if want and want in f"{c['phone']} {c['name']} {c['model'] or ''}".lower()]
    if len(hits) != 1:
        raise InvalidArgument(f"{'ningún móvil' if not hits else 'varios móviles'} guardados coinciden con {phone!r}; "
                              "usa la clave `phone` que da history_list sin argumentos")
    return hits[0]


def history(phone: str = "") -> dict:
    """No argument: every phone known on this PC. With `phone`: its sessions, newest first, one per plan."""
    if not phone:
        rows = sorted((_card(k) for k in _keys()), key=lambda c: c["last_change"] or c["last_seen"] or "", reverse=True)
        return {"phones": rows, "count": len(rows),
                "note": "Todo sale de este PC; no hace falta tener el móvil conectado." if rows else
                        "Todavía no hay ningún móvil guardado en este PC."}
    key = resolve(phone)
    entries = (read_json(root() / "devices" / key / "journal.json", {"entries": []}) or {}).get("entries", [])
    sessions: dict[str, dict] = {}
    for e in entries:
        s = sessions.setdefault(e["plan_id"], {"plan_id": e["plan_id"], "when": e["ts"], "changes": [], "counts": {}})
        s["counts"][e["state"]] = s["counts"].get(e["state"], 0) + 1
        s["changes"].append({k: e[k] for k in ("action", "package", "target", "state") if e.get(k) is not None})
    rows = sorted(sessions.values(), key=lambda s: s["when"], reverse=True)
    for s in rows:
        if len(s["changes"]) > 40:
            s["more"], s["changes"] = len(s["changes"]) - 40, s["changes"][:40]
    from .emergency import kit_paths
    return {**_card(key), "sessions": rows[:50], "sessions_count": len(rows), "emergency_kit": kit_paths(key),
            "note": "Para deshacer hay que conectar el móvil (`restore`, con plan_id si es solo una sesión)."}
