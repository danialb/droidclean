"""«Desarmar sin desinstalar» a suspicious USER app (H-01…H-04, INFORME-HERRAMIENTAS-NUEVAS; S-12, D-20).

The app stays installed (evidence, and the person may still be deciding) but loses its teeth:
  warning      H-04  Android shows our warning every time the app is opened
                     (`pm set-harmful-app-warning --user N <pkg> '<text>'`; undo: the previous text or none)
  listener     H-01  no more reading notifications (OTP codes, messages): `cmd notification disallow_listener
                     <component> N`; undo `allow_listener`
  accessibility H-02 its accessibility service(s) removed from `enabled_accessibility_services`, the other
                     services (TalkBack, the person's own) are left exactly as they were; if the list ends
                     empty, `accessibility_enabled` is set to 0 as well; undo = the original values (N-ADC-21)
  autofill     H-16  it stops being the autofill service / credential manager (its component removed from
                     autofill_service, credential_service, credential_service_primary; undo = original values)
  battery      H-09  removed from the user battery-optimisation whitelist (`cmd deviceidle whitelist -<pkg>`)
  hibernate    H-07  (only when asked) stopped and kept asleep: `cmd app_hibernation set-state … true`
  roles        H-03  SMS / phone / browser / home given back to a FACTORY app that can hold them
                     (`cmd role add-role-holder`, which replaces the holder of an exclusive role; never
                     `remove-role-holder` / `clear-role-holders` without a substitute, D-23); undo = the
                     original holder. The assistant role is only reported (to change by hand).
It produces a plan of kind "tweak" (row `disarm:<pkg>`), applied by plan_apply with the usual machinery:
journal before each write, re-read after (N-ADC-20), all or nothing per app (N-ADC-30), health checks.
Only apps that are NOT from the factory; exact entries of protected.json always block. A known stalkerware
row needs protocol_ok=true (removing its access can alert whoever installed it).
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta

from .adb import Adb, InvalidArgument, check_package, clean_text
from .backup import fingerprint_id
from .device import probe
from .guards import care_apps, protected_data
from .journal import Journal
from .scan import trust
from .scan.permissions import parse_dump
from .state import device_dir, write_json
from .tweaks import _expected, _prior, battery_whitelist, current, keeps_awake, read_setting, role_holders

ACTIONS = ("warning", "listener", "accessibility", "autofill", "battery", "roles", "hibernate")
DEFAULT_ACTIONS = ("warning", "listener", "accessibility", "autofill", "battery", "roles")   # hibernate: on request
ROLE_INTENTS = {"SMS": "-a android.intent.action.SENDTO -d smsto:",
                "DIALER": "-a android.intent.action.DIAL",
                "BROWSER": "-a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d http://example.com",
                "HOME": "-a android.intent.action.MAIN -c android.intent.category.HOME"}
ROLE_NAMES = {"SMS": "app de SMS", "DIALER": "app de teléfono", "BROWSER": "navegador", "HOME": "pantalla de inicio",
              "ASSISTANT": "asistente"}
PREFERRED = ["com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms",
             "com.google.android.dialer", "com.samsung.android.dialer", "com.android.dialer", "com.android.contacts",
             "com.android.chrome", "com.sec.android.app.sbrowser", "com.mi.globalbrowser",
             "com.google.android.apps.nexuslauncher", "com.sec.android.app.launcher", "com.miui.home"]
TEXTS = {"stalkerware": "Cuidado: esta app parece una app de vigilancia (stalkerware). Si no la instalaste tú, "
                        "pide ayuda antes de usarla. Aviso puesto por droidclean.",
         "vigilancia": "Esta app puede vigilar este móvil. Si no la instalaste tú o no sabes para qué está, "
                       "pide ayuda. Aviso puesto por droidclean.",
         "default": "Esta app parece sospechosa (anuncios, espionaje o una copia de otra app). "
                    "Revísala antes de usarla. Aviso puesto por droidclean."}


def _system_set(adb: Adb, user: int) -> set[str]:
    return {l[8:].strip() for l in adb.pm(f"pm list packages -s --user {int(user)}").splitlines() if l.startswith("package:")}


def _components(value: str | None, pkg: str) -> list[str]:
    return [c for c in (value or "").split(":") if c.split("/", 1)[0] == pkg]


def _candidates(adb: Adb, role: str, pkg: str, system: set[str]) -> list[str]:
    out = adb.shell(f"cmd package query-activities --brief {ROLE_INTENTS[role]}")
    found = {m.group(1) for m in re.finditer(r"([A-Za-z][\w]*(?:\.[\w]+)+)/", out)}
    cands = sorted(found & system - {pkg})
    return sorted(cands, key=lambda x: (PREFERRED.index(x) if x in PREFERRED else 99, x))


def create_disarm_plan(adb: Adb, packages: list[str], user: int = 0, actions: list[str] | None = None,
                       warning_text: str = "", replacements: dict[str, str] | None = None) -> dict:
    if not packages:
        raise InvalidArgument("indica qué apps desarmar (packages); salen de scan_spyware o scan_adware")
    actions = list(actions or DEFAULT_ACTIONS)
    bad = [a for a in actions if a not in ACTIONS]
    if bad:
        raise InvalidArgument(f"acciones desconocidas {bad}; existen {list(ACTIONS)}")
    replacements = {k.upper(): check_package(v) for k, v in (replacements or {}).items()}
    p = probe(adb)
    journal = Journal(p.device_key)
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    installed = {l[8:].strip() for l in adb.pm(f"pm list packages --user {int(user)}").splitlines() if l.startswith("package:")}
    system = _system_set(adb, user)
    ioc = trust.ioc_index()["pkg"]
    exact = protected_data()["exact"]
    text_custom = clean_text(warning_text, 200).replace("\n", " ").strip() if warning_text else ""
    rows = []
    for pkg in packages:
        check_package(pkg)
        row = {"row": f"disarm:{pkg}", "tweak": "disarm", "package": pkg, "title": "Desarmar sin desinstalar",
               "risk": "la app sigue instalada pero pierde accesos; quien la instaló puede notar que deja de recibir datos",
               "changes": [], "notes": [], "ioc": ioc.get(pkg)}
        if pkg not in installed:
            row["status"], row["reason"] = "MISSING", "no está instalada para este usuario"
            rows.append(row)
            continue
        if recs.get(pkg, {}).get("system") or pkg in system:
            row["status"], row["reason"] = "BLOCKED", "es de fábrica: se desactiva con plan_create, no se desarma"
            rows.append(row)
            continue
        helper = care_apps().get(pkg, {})
        if pkg in exact or helper.get("kind") == "accessibility":            # N-UAD-11
            row["status"], row["reason"] = "BLOCKED", (exact[pkg]["reason"] if pkg in exact else
                                                       helper["loses"] + " Se apaga a mano en Ajustes › Accesibilidad.")
            rows.append(row)
            continue
        changes = []
        if "warning" in actions:
            hit = ioc.get(pkg)
            text = text_custom or TEXTS["stalkerware" if hit and hit["type"] != "watchware" else "vigilancia" if hit else "default"]
            changes.append({"action": "warning", "package": pkg, "new": text, "user": user, "what": "aviso al abrirla (H-04)"})
        if "listener" in actions:
            for comp in _components(read_setting(adb, "secure", "enabled_notification_listeners", user), pkg):
                changes.append({"action": "listener", "package": pkg, "target": comp, "new": "disallowed", "user": user,
                                "what": "ya no lee las notificaciones (H-01)"})
        if "accessibility" in actions:
            value = read_setting(adb, "secure", "enabled_accessibility_services", user)
            mine = _components(value, pkg)
            if mine:
                rest = ":".join(c for c in (value or "").split(":") if c and c not in mine)
                changes.append({"action": "setting", "package": pkg, "target": "secure/enabled_accessibility_services",
                                "new": rest, "user": user, "what": "sin servicio de accesibilidad (H-02): " + ", ".join(mine)})
                if not rest:
                    changes.append({"action": "setting", "package": pkg, "target": "secure/accessibility_enabled",
                                    "new": "0", "user": user, "what": "accesibilidad apagada (no queda ningún servicio)"})
        if "autofill" in actions:                                    # H-16
            for key in ("autofill_service", "credential_service", "credential_service_primary"):
                value = read_setting(adb, "secure", key, user)
                mine = _components(value, pkg)
                if mine:
                    rest = ":".join(c for c in (value or "").split(":") if c and c not in mine)
                    changes.append({"action": "setting", "package": pkg, "target": f"secure/{key}", "new": rest,
                                    "user": user, "what": f"deja de ser el autorrelleno / gestor de contraseñas ({key}, H-16)"})
        if "battery" in actions and battery_whitelist(adb).get(pkg) == "user":      # H-09
            changes.append({"action": "battery_exempt", "package": pkg, "new": "normal", "user": user,
                            "what": "pierde la exención de ahorro de batería: ya no se queda despierta siempre (H-09)"})
        held = keeps_awake(adb, pkg, user) if "hibernate" in actions else []
        if held and not {"listener", "accessibility"} <= set(actions):              # it would wake up at once (I-30)
            row["notes"].append(f"no se hiberna: {' y '.join(held)} y Android la despertaría; pide también listener y accessibility")
        elif "hibernate" in actions and p.sdk >= 31:                               # H-07
            changes.append({"action": "hibernate", "package": pkg, "new": "hibernating", "user": user,
                            "what": "hibernada: se para y no se despierta sola hasta que se abra (H-07)"})
        if "roles" in actions:
            for role in ROLE_INTENTS:
                if pkg not in role_holders(adb, role, user):
                    continue
                cands = _candidates(adb, role, pkg, system)
                repl = replacements.get(role) or (cands[0] if cands else None)
                if not repl or (role in replacements and repl not in cands):
                    row["notes"].append(f"es la {ROLE_NAMES[role]} y no hay una app de fábrica que la sustituya: "
                                        "cámbiala a mano en Ajustes > Apps predeterminadas")
                    continue
                changes.append({"action": "role", "package": pkg, "target": role, "new": repl, "user": user,
                                "candidates": cands, "what": f"la {ROLE_NAMES[role]} vuelve a ser {repl} (H-03)"})
            if pkg in role_holders(adb, "ASSISTANT", user):
                row["notes"].append("es el asistente: cámbialo a mano en Ajustes > Apps predeterminadas")
        for ch in changes:
            now = current(adb, ch)
            orig = journal.original(ch["action"], ch.get("target"), ch.get("package"), user)
            ch["current"] = now
            ch["prior"] = orig if orig is not None else _prior(ch, now)
            ch["already"] = now == _expected(ch)
        row["changes"] = changes
        row["needs_protocol"] = bool(row["ioc"])
        if not changes or all(c["already"] for c in changes):
            row["status"], row["reason"] = "SKIP", "; ".join(row["notes"]) or "no tiene nada que quitar (o ya está hecho)"
        elif any(len(c.get("candidates", [])) > 1 and not replacements.get(c["target"]) for c in changes if c["action"] == "role"):
            row["status"], row["reason"] = "ASK", "hay varias apps de fábrica para el rol: confirmar cuál (replacements)"
        else:
            row["status"], row["reason"] = "APPLY", "listo para aplicar si la persona lo aprueba"
        rows.append(row)
    plan_id = "p-" + secrets.token_hex(4)
    now_ = datetime.now()
    plan = {"plan_id": plan_id, "kind": "tweak", "subkind": "disarm", "created": now_.isoformat(timespec="seconds"),
            "expires": (now_ + timedelta(minutes=30)).isoformat(timespec="seconds"), "device_key": p.device_key,
            "serial": adb.serial, "fingerprint_id": fingerprint_id(p.props.get("fingerprint", "")), "user": user,
            "rows": rows, "counts": {s: sum(1 for r in rows if r["status"] == s)
                                     for s in ("APPLY", "ASK", "SKIP", "BLOCKED", "MISSING")}}
    if any(r["needs_protocol"] for r in rows):
        plan["protocol"] = ("Hay stalkerware o vigilancia: quitarle accesos puede avisar a quien lo instaló. "
                            "Sigue el protocolo de scan_spyware y aplica solo con protocol_ok=true.")
    write_json(device_dir(p.device_key) / "plans" / f"{plan_id}.json", plan)
    return plan
