"""What changed since the last visit (S-53): this phone now against a backup kept on the PC. Read only.

Backups always had the app lists, roles and key settings; since S-53 they also keep, per user-installed app, its origin
and sensitive permissions (`apps`). With an older backup the permissions are simply reported as «not comparable»."""
from __future__ import annotations

from datetime import datetime, timedelta

from ..adb import Adb, InvalidArgument
from ..backup import SETTINGS_KEYS, app_facts, fingerprint_id, user_state
from ..device import probe
from ..state import device_dir, read_json
from .adware import STORES

SETTING_TEXT = {"private_dns_mode": "DNS privado", "private_dns_specifier": "servidor de DNS privado", "http_proxy": "proxy de Internet",
                "default_input_method": "teclado", "enabled_accessibility_services": "servicios de accesibilidad encendidos",
                "enabled_notification_listeners": "apps que leen las notificaciones", "adb_enabled": "depuración USB",
                "development_settings_enabled": "opciones de desarrollador"}
WORRY = {"http_proxy", "enabled_accessibility_services", "enabled_notification_listeners", "private_dns_specifier", "default_input_method"}


def pick(device_key: str, backup: str = "") -> tuple[str, dict]:
    """The named backup, or the newest one older than 12 h (not the copy made a moment ago), or else the newest."""
    files = sorted((device_dir(device_key) / "backups").glob("*.json"), reverse=True)
    if not files:
        raise InvalidArgument("no hay ninguna copia de este móvil: haz backup_create hoy y la próxima vez se podrá comparar")
    if backup:
        hit = [f for f in files if f.name == backup or f.stem.startswith(backup)]
        if len(hit) != 1:
            raise InvalidArgument("esa copia no existe (o hay varias que empiezan así): mira backup_list")
        return hit[0].name, read_json(hit[0])
    limit = datetime.now() - timedelta(hours=12)
    for f in files:
        data = read_json(f)
        if datetime.fromisoformat(data["created"]) < limit:
            return f.name, data
    return files[0].name, read_json(files[0])


def changes(adb: Adb, backup: str = "") -> dict:
    p = probe(adb)
    name, old = pick(p.device_key, backup)
    was, now = old["users"]["0"], user_state(adb, 0)
    facts, before = app_facts(adb), old.get("apps")
    off = lambda s: set(s["disabled"]) | set(s["suspended"])                        # noqa: E731
    new = sorted(set(now["installed"]) - set(was["installed"]))

    def row(pkg: str) -> dict:
        f = facts.get(pkg)
        src = f["installer"] if f else None
        return {"package": pkg, "origin": "del sistema" if f is None else STORES.get(src, f"NO viene de una tienda ({src or 'a mano'})"),
                "outside_store": f is not None and src not in STORES, "permissions": f["permissions"] if f else []}
    gained = []
    for pkg, f in sorted(facts.items()) if before is not None else ():
        more = sorted(set(f["permissions"]) - set(before[pkg]["permissions"])) if pkg in before else []
        if more:
            gained.append({"package": pkg, "new_permissions": more})
    settings = []
    for ns, keys in SETTINGS_KEYS.items():
        for k in keys:
            a, b = (old.get("settings", {}).get(ns) or {}).get(k), adb.shell(f"settings get {ns} {k}").strip()
            if a is not None and (a or "null") != (b or "null"):
                settings.append({"setting": SETTING_TEXT.get(k, k), "before": a, "now": b, "look_at": k in WORRY})
    roles = [{"role": r, "before": v, "now": p.roles.get(r, [])} for r, v in (old.get("roles") or {}).items()
             if v and p.roles.get(r) and sorted(v) != sorted(p.roles[r])]
    out = {"compared_with": name, "date": old["created"], "days": (datetime.now() - datetime.fromisoformat(old["created"])).days,
           "new_apps": sorted(map(row, new), key=lambda r: (not r["outside_store"], r["package"])),
           "gone_apps": sorted(set(was["installed"]) - set(now["installed"])),
           "back_on": sorted((off(was) - off(now)) & set(now["installed"])), "switched_off": sorted(off(now) - off(was)),
           "new_permissions": gained if before is not None else None, "settings": settings, "default_apps": roles,
           "system_updated": old["fingerprint_id"] != fingerprint_id(p.props.get("fingerprint", ""))}
    look = [f"{r['package']}: nueva y de fuera de la tienda" for r in out["new_apps"] if r["outside_store"]]
    look += [f"{g['package']}: ahora también tiene {', '.join(g['new_permissions'])}" for g in gained]
    look += [f"ha cambiado: {s['setting']}" for s in settings if s["look_at"]] + [f"otra app por defecto ({r['role']})" for r in roles]
    out["look_first"] = look
    out["note"] = ("Cambios desde esa copia; los que hicimos nosotros también salen (history_list). Preguntar, no acusar." +
                   (" Tras una actualización del sistema: upkeep_check." if out["system_updated"] else "") +
                   ("" if before is not None else " La copia es antigua y no guardaba permisos: se compararán a partir de la próxima."))
    return out
