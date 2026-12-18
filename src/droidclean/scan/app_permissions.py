"""Permissions review app by app, and plans that take away the ones the person does not want (S-17, lote 10).

Read: one `dumpsys package packages` (scan/permissions.py), `cmd appops query-op MANAGE_EXTERNAL_STORAGE allow` and the
usage statistics. Only installed (third-party) apps; protected, role, keyboard and banking apps are never offered.
A reason is one of: it does not fit what the app's NAME says it does (a torch does not need the contacts), SMS or call log
in an app that is not the messages/phone app, location «all the time», or an app nobody opens. Reasons are questions for
the person, never a verdict; the name is only a hint.

Write (through tweak plans, all or nothing per row): `pm revoke` per permission, undone with `pm grant`, and the
all-files access by AppOps. The system closes the app when one of its permissions goes; the app may ask again and the
person decides. Apps for Android 5 or older (targetSdk < 23) cannot lose them this way: reported, not tried.
"""
from __future__ import annotations

import re
from datetime import datetime

from ..adb import Adb, InvalidArgument, check_package
from ..device import probe
from ..guards import live_protection, protection_reason
from .permissions import SENSITIVE, parse_dump

P = "android.permission."
ALL_FILES = "MANAGE_EXTERNAL_STORAGE"
# slug -> (text for the person, permissions). Background location first: undo runs backwards, so the base one returns first.
GROUPS: dict[str, tuple[str, list[str]]] = {
    "sms": ("SMS", sorted(SENSITIVE["SMS"])),
    "llamadas": ("registro de llamadas", sorted(SENSITIVE["registro de llamadas"])),
    "contactos": ("contactos", [P + "READ_CONTACTS", P + "WRITE_CONTACTS", P + "GET_ACCOUNTS"]),
    "ubicacion": ("ubicación", [P + "ACCESS_BACKGROUND_LOCATION", P + "ACCESS_FINE_LOCATION", P + "ACCESS_COARSE_LOCATION"]),
    "ubicacion_siempre": ("ubicación con la app cerrada", [P + "ACCESS_BACKGROUND_LOCATION"]),
    "microfono": ("micrófono", [P + "RECORD_AUDIO"]),
    "camara": ("cámara", [P + "CAMERA"]),
    "telefono": ("llamadas y teléfono", sorted(SENSITIVE["llamadas y teléfono"])),
    "fotos": ("fotos y archivos", [P + "READ_EXTERNAL_STORAGE", P + "WRITE_EXTERNAL_STORAGE", P + "READ_MEDIA_IMAGES",
                                  P + "READ_MEDIA_VIDEO", P + "READ_MEDIA_AUDIO", P + "READ_MEDIA_VISUAL_USER_SELECTED"]),
    "todos_los_archivos": ("acceso a TODOS los archivos", []),
    "calendario": ("calendario", [P + "READ_CALENDAR", P + "WRITE_CALENDAR"]),
    "salud": ("sensores corporales y actividad física", [P + "BODY_SENSORS_BACKGROUND", P + "BODY_SENSORS", P + "ACTIVITY_RECOGNITION"]),
}
# What the name says the app is -> groups that fit it. Anything else it holds is worth a question.
KINDS: list[tuple[str, re.Pattern, set[str]]] = [(n, re.compile(rx, re.I), ok) for n, rx, ok in (
    ("una linterna", r"flashlight|torch|linterna", {"camara"}),
    ("un limpiador o acelerador", r"clean|boost|junk|cooler|speedup|antivirus", {"fotos", "todos_los_archivos"}),
    ("una calculadora", r"calculator|calculadora", set()),
    ("una brújula o un nivel", r"compass|brujula|bubblelevel", {"ubicacion"}),
    ("una lupa", r"magnif|\blupa\b", {"camara"}),
    ("un lector de códigos", r"qrcode|qrscan|barcode|\bqr\b", {"camara", "fotos"}),
    ("una app de fondos de pantalla", r"wallpaper|\bfondos", {"fotos"}),
    ("una app del tiempo", r"weather|eltiempo|forecast", {"ubicacion", "ubicacion_siempre"}),
    ("un teclado o emojis", r"keyboard|teclado|emoji", {"microfono", "contactos"}),
    ("un juego", r"\bgames?\b|puzzle|solitaire|sudoku|casino|\bslots?\b", set()),
)]
UNUSED_DAYS = 60


def kind_of(pkg: str) -> tuple[str, set[str]] | None:
    return next(((name, ok) for name, rx, ok in KINDS if rx.search(pkg)), None)


def held(rec: dict, user: int, all_files: bool) -> dict[str, list[str]]:
    """slug -> permissions of that group granted to this user. `ubicacion_siempre` is shown apart."""
    granted = rec["users"].get(user, {}).get("runtime", set())
    out = {slug: [x for x in perms if x in granted] for slug, (_t, perms) in GROUPS.items()}
    if all_files:
        out["todos_los_archivos"] = [ALL_FILES]
    return {k: v for k, v in out.items() if v}


def all_files_apps(adb: Adb, user: int) -> set[str]:
    """Apps allowed to read every file (11+). An Android without that op answers an error: nothing listed."""
    out = adb.shell(f"cmd appops query-op --user {int(user)} {ALL_FILES} allow")
    return {l.strip() for l in out.splitlines() if re.fullmatch(r"[A-Za-z]\w*(\.\w+)+", l.strip())}


def review(adb: Adb, user: int = 0, limit: int = 40) -> dict:
    from .optimize import parse_usage
    from .spyware import recent_use
    p = probe(adb)
    live = live_protection(p)
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    third = {l[8:].strip() for l in adb.pm(f"pm list packages -3 --user {int(user)}").splitlines() if l.startswith("package:")}
    files = all_files_apps(adb, user) if p.sdk >= 30 else set()
    usage = parse_usage(adb.shell("dumpsys usagestats", timeout=120))
    now = datetime.now()
    ask, rest, skipped, unread = [], [], 0, []
    for pkg in sorted(third):
        if protection_reason(pkg, live):
            skipped += 1
            continue
        rec = recs.get(pkg)
        if not rec or user not in rec["users"]:
            unread.append(pkg)
            continue
        has = held(rec, user, pkg in files)
        if not has:
            continue
        reasons, suggest = [], []

        def why(slugs, text):
            slugs = [s for s in slugs if s in has]
            if slugs:
                reasons.append(text.format(", ".join(GROUPS[s][0] for s in slugs)))
                suggest.extend(s for s in slugs if s not in suggest)
        k = kind_of(pkg)
        if k:
            why([s for s in has if s not in k[1]], f"por el nombre parece {k[0]} y tiene permiso de: {{}}")
        why(["sms", "llamadas"], "tiene {} sin ser la app de mensajes ni la de llamadas: muy pocas lo necesitan")
        why(["ubicacion_siempre"], "puede saber dónde estás también con la app cerrada")
        why(["todos_los_archivos"], "puede leer y borrar todos los archivos del móvil")
        used = usage.get(pkg)
        days = (now - used["last_used"]).days if used else None
        if days is not None and days >= UNUSED_DAYS:
            why(list(has), f"no se abre desde hace {days} días y conserva: {{}}")
        if "ubicacion" in suggest and "ubicacion_siempre" in suggest:
            suggest.remove("ubicacion_siempre")                     # taking location away already includes it
        old = str(rec.get("targetSdk", "")).isdigit() and int(rec["targetSdk"]) < 23
        row = {"package": pkg, "permissions": [GROUPS[s][0] for s in has], "days_unused": days}
        if not reasons:
            rest.append(row)
            continue
        row |= {"why": reasons, "suggest": [f"{pkg}:{s}" for s in suggest], "can_change": not old}
        if old:
            row["note"] = ("app hecha para Android 5 o anterior: no se le pueden quitar permisos por separado; o se queda, o se "
                           "desinstala (si nadie la puso, mirar scan_spyware)")
        ask.append(row)
    ask.sort(key=lambda r: (-len(r["why"]), r["package"]))
    for r in ask[:15]:                                              # one adb call each: only what the person will read
        use = recent_use(adb, r["package"], user)
        if use:
            r["recent_use"] = use
    return {"ask": ask[:limit], "ask_count": len(ask), "no_questions": rest[:limit * 2], "no_questions_count": len(rest),
            "protected_not_shown": skipped, "unreadable": unread,
            "note": "Son preguntas, no acusaciones: el nombre solo da una pista. Enseña cada app con sus motivos, pregunta, y pasa a "
                    "permissions_plan solo los «paquete:permiso» que la persona quiera quitar. Es reversible y la app puede volver a pedirlos."}


def create_permissions_plan(adb: Adb, remove: list[str], user: int = 0) -> dict:
    """Plan (kind tweak) from `package:group` items; one row per item, undone with `restore`."""
    from ..journal import Journal
    from ..tweaks import fill_changes, save_tweak_plan
    if not remove:
        raise InvalidArgument("falta qué quitar: lista de «paquete:permiso» (permissions_review los propone)")
    p = probe(adb)
    live = live_protection(p)
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    files = all_files_apps(adb, user) if p.sdk >= 30 else set()
    installed = {l[8:].strip() for l in adb.pm(f"pm list packages --user {int(user)}").splitlines() if l.startswith("package:")}
    journal, rows = Journal(p.device_key), []
    for item in dict.fromkeys(remove):
        pkg, _, slug = item.partition(":")
        check_package(pkg)
        if slug not in GROUPS:
            raise InvalidArgument(f"permiso desconocido {slug!r}; existen: {sorted(GROUPS)}")
        row = {"row": f"perm:{pkg}:{slug}", "tweak": "permission", "package": pkg, "title": f"Quitar a {pkg}: {GROUPS[slug][0]}",
               "risk": "lo que use ese permiso deja de ir en esa app; puede volver a pedirlo", "changes": []}
        rows.append(row)
        rec = recs.get(pkg, {})
        if pkg not in installed:
            row["status"], row["reason"] = "MISSING", "no está instalada para este usuario"
            continue
        why = protection_reason(pkg, live)
        if why:
            row["status"], row["reason"] = "BLOCKED", why
            continue
        if str(rec.get("targetSdk", "")).isdigit() and int(rec["targetSdk"]) < 23:
            row["status"], row["reason"] = "UNSUPPORTED", "app hecha para Android 5 o anterior: Android no deja quitarle permisos por separado"
            continue
        perms = held(rec, user, pkg in files).get(slug, []) if rec else []
        flags = rec.get("users", {}).get(user, {}).get("flags", {})
        fixed = [x for x in perms if flags.get(x, set()) & {"SYSTEM_FIXED", "POLICY_FIXED"}]
        if fixed:
            row["status"], row["reason"] = "UNSUPPORTED", "lo fija el propio sistema: no se puede quitar"
            continue
        changes = [{"action": "appop", "package": pkg, "target": ALL_FILES, "new": "deny", "user": user} if x == ALL_FILES
                   else {"action": "revoke", "package": pkg, "target": x, "new": "revoked", "user": user} for x in perms]
        fill_changes(adb, journal, row, changes, user)
    return save_tweak_plan(adb, p, rows, user)
