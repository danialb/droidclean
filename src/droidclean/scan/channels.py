"""Notification channels: which ones are marketing, which cannot or must not be touched (F-2.6, N-ADC-14, N-ADC-15),
and the browser web-notification guide (S-18). Read-only.

- Reads `dumpsys notification` WITHOUT --noredact (rule 13): only the channel definitions are parsed, in memory;
  notification texts are never kept. Android 10+ format (`PackagePreferences:` / `AppSettings:` /
  `NotificationChannel{mId=…, mName=…, mImportance=N …}`); 8/9 (`per-package config:`) best effort.
- Every user is listed (uid ≥ 100000 too: private space, clones); only user 0 can be changed by screen.
- Excluded from proposals, and counted: deleted, blocked by the system or the maker (fixedImportance without
  mBlockableSystem, mImportanceLockedByOEM), foreground-service channels (mFgServiceShown / mUserVisibleTaskShown),
  ids cut with «…», channels of apps whose notifications are already off, protected apps (banks, roles…).
- Classification vocabulary: data/channel_words.json (from android-ad-cleaner channel_policy.py, rewritten).
"""
from __future__ import annotations

import json
import re
from functools import lru_cache

from ..adb import Adb, check_package, clean_text
from ..guards import DATA, protection_reason

APP_RE = re.compile(r"AppSettings: ([\w.]+) \((\d+)\)(.*)")
CHAN_RE = re.compile(r"NotificationChannel\{(.*)\}")


@lru_cache(maxsize=1)
def words() -> dict:
    d = json.loads((DATA / "channel_words.json").read_text(encoding="utf-8"))
    return {k: re.compile(v, re.I) for k, v in d.items() if k not in ("version", "generated", "note")}


def _field(body: str, name: str) -> str | None:
    m = re.search(rf"\b{name}=('(?:[^']*)'|[^,]*)", body)
    return m.group(1).strip("'") if m else None


def _name(body: str) -> str:
    m = re.search(r"mName=(.*?), m(?:Description|Importance)=", body)
    return (m.group(1) if m else (_field(body, "mName") or "")).strip()


def parse(dump: str) -> list[dict]:
    """Apps with their channels, in the order of the dump."""
    apps: list[dict] = []
    cur: dict | None = None
    for line in dump.splitlines():
        m = APP_RE.search(line)
        if m:
            imp = re.search(r"importance=(\w+)", m.group(3))
            uid = int(m.group(2))
            cur = {"package": m.group(1), "uid": uid, "user": uid // 100000,
                   "app_importance": imp.group(1) if imp else None, "channels": []}
            apps.append(cur)
            continue
        c = CHAN_RE.search(line)
        if c and cur is not None:
            body = c.group(1)
            cid = _field(body, "mId") or ""
            try:
                importance = int(_field(body, "mImportance") or "")
            except ValueError:
                importance = None
            truthy = lambda k: (_field(body, k) or "").lower() == "true"      # noqa: E731
            cur["channels"].append({
                "id": cid, "name": clean_text(_name(body), 120), "importance": importance,
                "deleted": truthy("mDeleted"), "blockable_system": truthy("mBlockableSystem"),
                "fixed": truthy("fixedImportance") or truthy("mImportanceLockedDefaultApp"),
                "locked_oem": truthy("mImportanceLockedByOEM"),
                "fg_service": truthy("mFgServiceShown") or truthy("mUserVisibleTaskShown"),
                "truncated": cid.endswith(("…", "...")),
                "group": (_field(body, "mGroup") or "").replace("null", ""),
            })
    return apps


def cut_name(name: str) -> str | None:
    """Recent Android (seen on 10, 13 and 16, I-30) shows only the first letters of a channel name («Ofe...») in `dumpsys notification`,
    for privacy; the whole name needs --noredact, which droidclean never uses (rule 13). Returns the letters, or None if whole."""
    return re.sub(r"(\.\.\.|…)$", "", name) if re.fullmatch(r".{1,3}(\.\.\.|…)", name) else None


def classify(pkg: str, ch: dict) -> tuple[str, str]:
    """(kind, reason). kind: candidate | unchecked | web | other."""
    kind, why = _classify(pkg, ch)
    if kind == "candidate" and cut_name(ch["name"]) and not words()["ad_network_ids"].search(ch["id"]):
        return "unchecked", f"su identificador es «{ch['id']}», pero Android solo enseña las primeras letras del nombre: que decida la persona"
    return kind, why


def _classify(pkg: str, ch: dict) -> tuple[str, str]:
    w = words()
    cid, name = ch["id"], ch["name"]
    if cid.startswith("web:"):
        return "web", "notificaciones de una web (se aceptaron en el navegador)"
    if w["protected_names"].search(name):
        return "other", "canal útil que no se toca"
    if w["ad_network_ids"].search(cid):
        return "candidate", "el ID del canal es de una red de anuncios"
    if w["vendor_marketing_ids"].search(cid) and w["marketing"].search(name + " " + cid):
        return "candidate", "canal de marketing fijo del fabricante"
    if w["marketing"].search(name) or (w["marketing"].search(cid) and not w["service"].search(name)):
        if w["service"].search(name):
            return "other", "nombre de servicio (pedidos, pagos, mensajes…): no se propone"
        if w["service_unchecked"].search(" ".join((pkg, cid, name))):
            return "unchecked", "puede ser promoción o un aviso útil: que decida la persona"
        return "candidate", "nombre de promociones, novedades o recomendaciones"
    return "other", ""


def exclusion(app: dict, ch: dict, live: dict | None = None) -> str | None:
    if ch["deleted"]:
        return "borrado por la app"
    if (ch["fixed"] and not ch["blockable_system"]) or ch["locked_oem"]:
        return "el sistema o el fabricante no deja apagarlo"
    if ch["fg_service"]:
        return "es el aviso de un servicio en marcha (obligatorio)"
    if ch["truncated"]:
        return "ID recortado con «…»: hay que ir por la página de la app"
    if app["app_importance"] == "NONE":
        return "las notificaciones de la app ya están apagadas"
    if ch["importance"] == 0:
        return "ya está apagado"
    why = protection_reason(app["package"], live)
    if why and not ch["id"].startswith("web:"):
        return f"app protegida: {why}"
    return None


def notif_state(adb: Adb, pkg: str, user: int = 0) -> str:
    """Notifications of an app: "on" / "off" / "default" / "unknown" (N-ADC-14). Unknown is never written."""
    check_package(pkg)
    dump = adb.shell(f"dumpsys package {pkg}")
    m = re.search(r"android\.permission\.POST_NOTIFICATIONS: granted=(true|false)", dump)
    if m:
        return "on" if m.group(1) == "true" else "off"
    return {"ignore": "off", "deny": "off", "allow": "on", "default": "default"}.get(appop_mode(adb, pkg, user), "unknown")


def appop_mode(adb: Adb, pkg: str, user: int = 0) -> str:
    out = adb.shell(f"cmd appops get --user {int(user)} {check_package(pkg)} POST_NOTIFICATION")
    if "No operations" in out:
        return "default"
    m = re.search(r"POST_NOTIFICATION: (\w+)", out)
    return m.group(1) if m else "unknown"


def scan(adb: Adb, user: int | None = None, include_all: bool = False, live: dict | None = None) -> dict:
    dump = adb.shell("dumpsys notification", timeout=60)
    apps = parse(dump)
    rows, excluded, counts = [], {}, {"candidate": 0, "unchecked": 0, "web": 0, "other": 0}
    for app in apps:
        if user is not None and app["user"] != user:
            continue
        for ch in app["channels"]:
            kind, why = classify(app["package"], ch)
            ex = exclusion(app, ch, live)
            if ex:
                excluded[ex] = excluded.get(ex, 0) + 1         # every exclusion is counted (N-ADC-15)
                continue
            counts[kind] += 1
            if kind == "other" and not include_all:
                continue
            rows.append({"row": f"{app['package']}:{ch['id']}", "package": app["package"], "user": app["user"],
                         "channel": ch["id"], "name": ch["name"], "importance": ch["importance"], "kind": kind,
                         "preselect": kind in ("candidate", "web"), "reason": why,
                         "changeable_by_screen": app["user"] == 0})
    rows.sort(key=lambda r: (r["kind"] != "candidate", r["kind"] != "web", r["package"], r["name"]))
    return {"channels": rows, "counts": counts, "excluded": excluded, "apps": len(apps),
            "format": ("android10+" if "PackagePreferences" in dump else "android8-9" if "per-package config" in dump
                       else "desconocido"),
            "note": ("Propuestas, no veredictos: la persona elige qué canales apagar (ui_plan con channels). Solo se cambian "
                     "por pantalla (no hay comando ADB para un canal de otra app, I-06), y en el usuario principal.")}


# from android-cleanup skills/adware-cleanup/SKILL.md (MIT), translated (N-ACU-10)
CHROMIUM_STEPS = ["En «Permitidos», tocar cada web desconocida y quitarla.",
                  "Arriba del todo, elegir que las webs NO puedan enviar ni pedir notificaciones: así no vuelve a pasar.",
                  "Volver a Configuración de sitios › Todos los sitios y, en las webs dudosas, «Eliminar y restablecer»."]
FIREFOX_STEPS = ["Poner Notificaciones en «Bloqueado».",
                 "Ajustes › Eliminar datos de navegación: marcar solo «Permisos de sitios» y eliminar."]


def web_guide(adb: Adb) -> dict:
    """S-18: active web-notification channels per browser, with the menu path to review them in the browser and the
    rows to switch them off through ui_plan."""
    from ..entries import browser_menu
    from .adware import BROWSERS
    apps = parse(adb.shell("dumpsys notification", timeout=60))
    installed = {l[8:].strip() for l in adb.shell("pm list packages").splitlines() if l.startswith("package:")}
    out = []
    for pkg in sorted(set(BROWSERS) & installed | {a["package"] for a in apps if any(c["id"].startswith("web:") for c in a["channels"])}):
        app = next((a for a in apps if a["package"] == pkg and a["user"] == 0), None)
        sites = []
        for ch in (app or {}).get("channels", []):
            if not ch["id"].startswith("web:"):
                continue
            site = re.sub(r"^web:(?:https?://)?", "", ch["id"]).split(";", 1)[0]
            state = "bloqueado" if ch["importance"] == 0 else "activo" if ch["importance"] is not None else "desconocido"
            sites.append({"site": clean_text(site, 120), "state": state,
                          "row": f"{pkg}:{ch['id']}" if state == "activo" and not ch["truncated"] else None})
        menu = browser_menu(pkg) or {}
        out.append({"browser": pkg, "name": menu.get("name") or BROWSERS.get(pkg, pkg), "menu": menu.get("menu", ""),
                    "then": FIREFOX_STEPS if pkg.startswith("org.mozilla") else CHROMIUM_STEPS,
                    "sites": sites, "active": sum(1 for s in sites if s["state"] == "activo")})
    return {"browsers": out, "active_total": sum(b["active"] for b in out),
            "note": ("Firefox y Samsung Internet guardan las webs con otro formato: si no salen aquí, revisar en el propio "
                     "navegador con la ruta indicada. Para apagar una web: ui_plan con su `row`.")}
