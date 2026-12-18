"""Apply an approved plan and undo it (F-4.1, F-4.2, F-4.5, F-4.6, F-4.7, F-4.8; D-04, D-10).

Rules enforced here, not in the prompt:
- only rows of a valid, unexpired plan for THIS phone and build, and only rows the person approved;
- a backup for this build fingerprint must exist (F-4.15);
- guards re-read before every batch (managed, locked, roles, keyboard, protected list);
- batches of at most 5; commands per package in order, one at a time; never `pm clear`;
- state is RE-READ after each command: "Success" text is not trusted (N-UAD-03/04, N-CYP-05);
- ladder: disable-user -> suspend if the maker refuses disable (NoBS); appops/uninstall come later (lote 4);
- after each batch, health checks (home, System UI, keyboard); if any fails, the whole batch is undone;
- restore never re-enables a package that was already disabled before droidclean (N-CYD-04);
- restore by diff against the backup when the journal is lost (F-4.5, N-CYP-19, N-UAD-12): per-row
  tolerant, a failure never stops the rest, report written BEFORE acting and completed after;
- round-trip self-test with a harmless system package before trusting restore (F-4.6, N-AAD-02).
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from .adb import Adb, AdbError, DeviceLost, check_package, shq
from .backup import fingerprint_id, latest_backup, user_state
from .device import probe
from .guards import Refused, check_essentials, check_writable, live_protection, protection_reason
from .journal import Journal, describe_undo, undo_args
from .plan import load_plan
from .state import device_dir, write_json

BATCH = 5
OPEN_STATES = {"applied", "revert_failed", "pending"}        # a change that may still be on the phone


def _is(adb: Adb, flag: str, package: str, user: int) -> bool:
    """Exact-line membership (`pm list packages X` matches substrings, N-CYA-08)."""
    out = adb.pm(f"pm list packages {flag} --user {int(user)}")
    return f"package:{package}" in {l.strip() for l in out.splitlines()}


def is_disabled(adb: Adb, package: str, user: int) -> bool:
    return _is(adb, "-d", package, user)


def is_suspended(adb: Adb, package: str, user: int = 0) -> bool:
    """Suspended for THIS user (each `User N:` line has its own flag; without such a line, anywhere)."""
    dump = adb.shell(f"dumpsys package {check_package(package)}")
    mine = re.search(rf"User {int(user)}:[^\n]*?\bsuspended=(true|false)", dump)
    return mine.group(1) == "true" if mine else bool(re.search(r"suspended=true", dump))


ESSENTIAL = {"las llamadas": "-a android.intent.action.DIAL", "los SMS": "-a android.intent.action.SENDTO -d smsto:600000000",
             "las páginas web": "-a android.intent.action.VIEW -d http://example.com",
             "la cámara": "-a android.media.action.IMAGE_CAPTURE"}
SPLIT = "##DCQ"


def essentials(adb: Adb) -> dict[str, bool]:
    """What opens calls, SMS, web links and the camera, and whether there is a network, in ONE adb call (N-CYA-05)."""
    parts = [f"cmd package resolve-activity --brief {intent}" for intent in ESSENTIAL.values()]
    out = adb.shell(f"; echo '{SPLIT}'; ".join([*parts, "dumpsys connectivity | grep 'Active default network'"])).split(SPLIT)
    if len(out) != len(ESSENTIAL) + 1:
        return {}
    got = {what: bool(re.search(r"[\w.]+/[\w.$]+", text)) for what, text in zip(ESSENTIAL, out)}
    return got | {"la conexión a Internet": bool(re.search(r"network: \d+", out[-1]))}


def health_checks(adb: Adb, ime_pkg: str, before: dict[str, bool] | None = None) -> list[str]:
    """Things that must still work after a batch (F-4.8 light, N-CYD-06). With `before` (essentials), whatever worked
    before the batch and does not now is a problem too, so the batch is undone (N-CYA-05, lote 10)."""
    problems = []
    home = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME")
    if "/" not in home:
        problems.append("ya no hay pantalla de inicio (HOME)")
    elif "ResolverActivity" in home:                  # N-CYP-06: «choose an app» is not a Home screen
        problems.append("no hay una pantalla de inicio fijada: Android pregunta cuál usar")
    if before:
        for wait in (0, 2, 3):                         # a network change takes a moment
            time.sleep(wait)
            now = essentials(adb)
            lost = [what for what, ok in before.items() if ok and not now.get(what, True)]
            if not lost:
                break
        problems += [f"han dejado de funcionar {what}" if what.startswith("las") or what.startswith("los") else
                     f"ha dejado de funcionar {what}" for what in lost]
    time.sleep(0.5)
    if not adb.shell("pidof com.android.systemui").strip():
        problems.append("System UI no está en marcha")
    if ime_pkg and is_disabled(adb, ime_pkg, 0):
        problems.append("el teclado activo quedó desactivado")
    return problems


REQUIRED_MARK = "Cannot disable required package"     # Android 17, protectSystemRequiredPackages (H-37)


PM_ERRORS = (
    (re.compile(r"DELETE_FAILED_DEVICE_POLICY_MANAGER|device admin", re.I), "es administrador del dispositivo: antes, disarm_plan o quitarlo en "
                                                                               "Ajustes › Seguridad › Administradores"),
    (re.compile(r"Cannot disable (a )?(protected|system) package|protected package", re.I), "Android la protege: no se puede desactivar"),
    (re.compile(r"SecurityException|not allowed|Permission Denial|Shell cannot", re.I), "el fabricante no deja cambiarla desde el ordenador"),
    (re.compile(r"Unknown package|not installed for|NameNotFound", re.I), "no está instalada para ese usuario"),
    (re.compile(r"Unknown command|unknown option", re.I), "este Android no tiene esa orden"),
    (re.compile(r"user .*(locked|not running|does not exist)", re.I), "ese usuario está cerrado: hay que abrirlo en el móvil"),
)


def explain(text: str) -> str:
    """What `pm` answered, in plain words, with the original short text (phone data, cleaned)."""
    from .adb import clean_text
    raw = clean_text(text, 160).replace("\n", " ").strip()
    plain = next((t for rx, t in PM_ERRORS if rx.search(text)), "")
    return f"{plain} («{raw}»)" if plain and raw else plain or raw


def _disable(adb: Adb, journal: Journal, plan_id: str, pkg: str, user: int) -> dict:
    entry = journal.add(plan_id, "disable", pkg, user, {"disabled": False, "suspended": False})
    res = adb.run("shell", "pm", "disable-user", "--user", str(user), pkg)
    if REQUIRED_MARK in res.stdout + res.stderr:
        # The system itself forbids it: not a failure, and never retried with suspend (H-37, N-UAD-04).
        journal.set(entry, "skipped", "bloqueado por el sistema: paquete requerido (Android 17)")
        from .guards import remember_required
        remember_required(journal.path.parent.name, pkg, "El propio Android lo marca como paquete requerido (H-37)")
        return {"package": pkg, "result": "blocked_by_system", "entry": entry["id"]}
    if is_disabled(adb, pkg, user):
        journal.set(entry, "applied", "disable-user verificado")
        return {"package": pkg, "result": "disabled", "entry": entry["id"]}
    journal.set(entry, "failed", "disable-user no surtió efecto")
    entry2 = journal.add(plan_id, "suspend", pkg, user, {"disabled": False, "suspended": False})
    said = explain((res.stdout + res.stderr).strip())           # why the maker refused (N-ACU-15, lote 10)
    adb.run("shell", "pm", "suspend", "--user", str(user), pkg)
    if is_suspended(adb, pkg, user):
        journal.set(entry2, "applied", "suspend verificado (el fabricante bloquea disable-user)")
        return {"package": pkg, "result": "suspended", "entry": entry2["id"], "why": said,
                "note": "El fabricante no deja desactivarla; queda suspendida (no se abre ni avisa). Se deshace igual."}
    journal.set(entry2, "failed", "suspend tampoco surtió efecto")
    return {"package": pkg, "result": "failed", "entry": entry2["id"], "why": said}


def _undo(adb: Adb, journal: Journal, entry: dict) -> bool:
    adb.run("shell", *undo_args(entry["action"], entry["package"], entry["user"]))
    ok = (not is_disabled(adb, entry["package"], entry["user"])) if entry["action"] == "disable" \
        else not is_suspended(adb, entry["package"], entry["user"])
    journal.set(entry, "reverted" if ok else "revert_failed", "verificado" if ok else "no volvió al estado anterior")
    return ok


def _after_changes(p, result: dict, results: list[dict]) -> dict:
    """Emergency kit on the PC (N-CYA-11) and, if the phone refused something, what this brand needs (F-0.14)."""
    from .brand_hints import after_refusal
    from .emergency import save_kit
    from .history import remember_device
    if any(r.get("result") in ("failed", "rolled_back") for r in results):
        hint = after_refusal(p)
        if hint:
            result["hint"] = hint
    try:
        remember_device(p)
        result["emergency_kit"] = save_kit(p)
    except OSError as exc:                             # the changes are already journaled: never fail because of this
        result["emergency_kit_error"] = str(exc)[:200]
    return result


def apply_plan(adb: Adb, plan_id: str, approved: list[str], confirm: bool, protocol_ok: bool = False) -> dict:
    if not confirm:
        raise Refused("Falta la confirmación: la persona tiene que aprobar estas filas en el chat (confirm=true).")
    p = probe(adb)
    result = _apply_plan(adb, p, plan_id, approved, protocol_ok)
    return _after_changes(p, result, result.get("results", []))


def _apply_plan(adb: Adb, p, plan_id: str, approved: list[str], protocol_ok: bool) -> dict:
    check_writable(p)
    check_essentials(p)
    plan = load_plan(p.device_key, plan_id)
    if plan["serial"] != adb.serial and plan["device_key"] != p.device_key:
        raise Refused("Ese plan es de otro móvil.")
    if datetime.fromisoformat(plan["expires"]) < datetime.now():
        raise Refused("El plan ha caducado: crea uno nuevo (el móvil puede haber cambiado).")
    fp_id = fingerprint_id(p.props.get("fingerprint", ""))
    if plan["fingerprint_id"] != fp_id:
        raise Refused("El sistema del móvil cambió (¿actualización?) desde que se hizo el plan: crea uno nuevo.")
    if not latest_backup(p.device_key, fp_id):
        raise Refused("Antes del primer cambio hace falta una copia de seguridad de este sistema (backup_create).")
    if plan.get("kind") == "tweak":
        from .tweaks import apply_tweak_plan
        return apply_tweak_plan(adb, p, plan, approved, protocol_ok)
    if plan.get("kind") == "quarantine":
        from .quarantine import apply_quarantine
        return apply_quarantine(adb, p, plan, approved, protocol_ok)
    if plan.get("kind") == "ui":
        from .uiplan import apply_ui_plan
        return apply_ui_plan(adb, p, plan, approved)
    rows = {r["package"]: r for r in plan["rows"]}
    todo = []
    for pkg in approved:
        check_package(pkg)
        r = rows.get(pkg)
        if not r:
            raise Refused(f"{pkg} no está en el plan {plan_id}.")
        if r["status"] not in ("DISABLE", "ASK"):
            raise Refused(f"{pkg} está como {r['status']} en el plan: no se puede aplicar ({r['reason']}).")
        todo.append(pkg)
    users_of = {pkg: [int(u) for u in rows[pkg].get("users") or [plan["user"]]] for pkg in todo}     # N-UAD-02
    journal = Journal(p.device_key)
    results, rolled_back = [], []
    for i in range(0, len(todo), BATCH):
        batch = todo[i:i + BATCH]
        p = probe(adb)                               # re-read guards before every batch
        check_writable(p)
        check_essentials(p)                          # a batch must never start on a phone already missing Home/IME/dialer/SMS
        live = live_protection(p)
        worked = essentials(adb)
        batch_res = []
        for pkg in batch:
            why = protection_reason(pkg, live)
            if why:
                batch_res.append({"package": pkg, "result": "refused", "reason": why})
                continue
            for user in users_of[pkg]:
                mark = {"user": user} if len(users_of[pkg]) > 1 else {}
                if is_disabled(adb, pkg, user):
                    batch_res.append({"package": pkg, "result": "already_disabled", **mark})
                else:
                    batch_res.append({**_disable(adb, journal, plan_id, pkg, user), **mark})
        problems = health_checks(adb, p.ime.split("/")[0] if "/" in p.ime else "", worked)
        if problems:
            for e in journal.entries(plan_id, {"applied"}):
                if e["package"] in batch:
                    _undo(adb, journal, e)
            rolled_back.append({"batch": batch, "problems": problems})
            for r in batch_res:
                if r["result"] in ("disabled", "suspended"):
                    r["result"] = "rolled_back"
            results += batch_res
            break                                    # stop: something broke, ask the person
        results += batch_res
    return {"plan_id": plan_id, "results": results, "rolled_back": rolled_back,
            "done": sum(1 for r in results if r["result"] in ("disabled", "suspended")),
            "note": "Pide a la persona que pruebe llamadas, SMS, cámara, Wi-Fi, datos y teclado."}


def undo_any(adb: Adb, journal: Journal, entry: dict) -> bool:
    """Undo one journal entry of any type (lote 2 disable/suspend, lote 4 tweaks, quarantine, lote 5 screen switches)."""
    if entry["action"] in ("disable", "suspend"):
        return _undo(adb, journal, entry)
    if entry["action"] == "uninstall":
        from .quarantine import undo_quarantine
        return undo_quarantine(adb, journal, entry)
    if entry["action"] == "ui_toggle":
        from .uiplan import undo_ui_entry
        return undo_ui_entry(adb, journal, entry)
    from .tweaks import undo_entry
    return undo_entry(adb, journal, entry)


def restore(adb: Adb, plan_id: str | None = None, package: str | None = None, dry_run: bool = True,
            confirm: bool = False) -> dict:
    """Undo applied changes, newest first. Only entries droidclean applied: never re-enables what was
    already off before (those were SKIP and never journaled). Switching ADB off (lockdown) is undone by hand;
    a quarantined app is reinstalled from the PC copy only if asked for that package."""
    p = probe(adb)
    journal = Journal(p.device_key)
    if package:
        check_package(package)
    # N-CYP-19 (lote 10): also what a previous undo could not finish, and what was cut half-way (cable, power): undoing twice
    # is harmless because every undo writes the value from before droidclean.
    entries = [e for e in reversed(journal.entries(plan_id, OPEN_STATES))
               if (package is None or e.get("package") == package) and e["action"] not in ("lockdown", "maintenance")
               and (e["action"] != "uninstall" or package)]
    preview = [{"entry": e["id"], "action": e["action"], "package": e.get("package"), "target": e.get("target"),
                "user": e["user"], "undo": describe_undo(e),
                **({"state": e["state"]} if e["state"] != "applied" else {})} for e in entries]
    held = [e.get("package") for e in reversed(journal.entries(plan_id, {"applied"})) if e["action"] == "uninstall" and not package]
    if dry_run:
        return {"dry_run": True, "would_restore": preview, "count": len(preview),
                "quarantined_not_reinstalled": held,
                "note": "Las apps en cuarentena solo se reinstalan si se pide esa app en concreto (package)."}
    if not confirm:
        raise Refused("Falta la confirmación para deshacer (confirm=true).")
    # No check_writable here: putting back what droidclean changed is never refused (locked screen, work profile…).
    done, lost = [], None
    for e in entries:
        row = {"entry": e["id"], "package": e.get("package"), "target": e.get("target")}
        if lost:
            done.append({**row, "ok": False, "why": "sin intentar: se perdió la conexión con el móvil"})
            continue
        try:
            row["ok"] = undo_any(adb, journal, e)
        except DeviceLost as exc:
            lost = str(exc)
            row |= {"ok": False, "why": lost[:200]}
        except (AdbError, ValueError, KeyError, OSError, Refused) as exc:         # one row never stops the rest
            journal.set(e, "revert_failed", str(exc)[:200])
            row |= {"ok": False, "why": str(exc)[:200]}
        done.append(row)
    return _after_changes(p, {"dry_run": False, "restored": done, "count": len(done),
                              **({"next": "Vuelve a conectar (o desbloquea) el móvil y repite restore: solo se harán los que faltan."}
                                 if any(not d["ok"] for d in done) else {}),
                              "failed": [d.get("package") or d.get("target") for d in done if not d["ok"]],
                              "quarantined_not_reinstalled": held},
                          [{"result": "failed"} for d in done if not d["ok"]])


SETTINGS_FROM_BACKUP = ("private_dns_specifier", "private_dns_mode", "window_animation_scale", "transition_animation_scale",
                        "animator_duration_scale")


def _put_setting(adb: Adb, key: str, value: str) -> None:
    if key not in SETTINGS_FROM_BACKUP:
        raise ValueError(key)
    if value in ("null", ""):
        adb.run("shell", "settings", "delete", "global", key)
    else:
        adb.run("shell", "settings", "put", "global", key, shq(value))


def restore_from_backup(adb: Adb, user: int = 0, packages: list[str] | None = None, dry_run: bool = True,
                        confirm: bool = False) -> dict:
    """Restore by DIFF against the backup, for when the journal is lost or the person changed things by
    hand (F-4.5, N-CYP-19, N-UAD-12). Only undoes what is off NOW and was on in the backup; what was
    already off in the backup stays off (N-CYD-04). `packages` limits it to the rows the person approved."""
    p = probe(adb)
    fp_id = fingerprint_id(p.props.get("fingerprint", ""))
    found = latest_backup(p.device_key, fp_id) or latest_backup(p.device_key)
    if not found:
        raise Refused("No hay ninguna copia de seguridad de este móvil: no se puede comparar.")
    path, data = found
    same_fp = data["fingerprint_id"] == fp_id
    before, before_settings = data["users"].get(str(int(user))), data.get("settings") or {}
    if before is None:
        raise Refused(f"La copia {path} no tiene el usuario {user}.")
    now = user_state(adb, user)
    was_off = set(before["disabled"])
    to_enable = sorted(set(now["disabled"]) - was_off)
    to_unsuspend = sorted(set(now["suspended"]) - set(before["suspended"]))
    gone = sorted(set(before["installed"]) - set(now["installed"]))
    rows = [{"package": x, "action": "enable"} for x in to_enable] + \
           [{"package": x, "action": "unsuspend"} for x in to_unsuspend]
    if packages:
        wanted = {check_package(x) for x in packages}
        unknown = wanted - {r["package"] for r in rows}
        if unknown:
            raise Refused("Estos no están en la diferencia con la copia: " + ", ".join(sorted(unknown)))
        rows = [r for r in rows if r["package"] in wanted]
    # P38 (lote 10): private DNS and animations are in the backup too, and without a journal nobody else puts them back.
    for key in SETTINGS_FROM_BACKUP if not packages and int(user) == 0 else ():
        old = (before_settings.get("global") or {}).get(key)
        cur = adb.shell(f"settings get global {key}").strip()
        if old is not None and cur != old and {cur, old} - {"null", ""}:
            rows.append({"setting": key, "action": "setting", "now": cur, "to": old})
    info = {"backup": path, "backup_created": data.get("created"), "same_system": same_fp, "user": int(user),
            "kept_off_as_before": sorted(was_off & set(now["disabled"])),
            "uninstalled_since_backup": gone,
            "note_uninstalled": "Lo desinstalado no se reinstala desde aquí: si fue una cuarentena, su APK está en el PC (quarantine.py); aquí solo se avisa."}
    warn = [] if same_fp else ["La copia es de otra versión del sistema (¿actualización?): solo se muestra, no se aplica."]
    if dry_run:
        return {"dry_run": True, "would_restore": rows, "count": len(rows), "warnings": warn, **info}
    if not confirm:
        raise Refused("Falta la confirmación para restaurar desde la copia (confirm=true).")
    if not same_fp:
        raise Refused(warn[0])
    if p.managed.get("device_owner") or p.managed.get("profile_owner"):      # what is off may be the company's doing, not ours
        raise Refused("Móvil gestionado por una empresa: desde la copia no se reactiva nada; usa restore (solo lo de droidclean).")
    report_path = device_dir(p.device_key) / "restores" / f"{datetime.now():%Y%m%d-%H%M%S}.json"
    report = {"started": datetime.now().isoformat(timespec="seconds"), "backup": path, "user": int(user),
              "rows": [{**r, "state": "pending"} for r in rows]}
    write_json(report_path, report)                    # written before acting
    journal = Journal(p.device_key)
    for r in report["rows"]:
        pkg = r.get("package")
        try:
            if r["action"] == "setting":
                _put_setting(adb, r["setting"], r["to"])
                now_is = adb.shell(f"settings get global {r['setting']}").strip()
                ok = now_is == r["to"] or {now_is, r["to"]} <= {"null", ""}
            elif r["action"] == "enable":
                if not is_disabled(adb, pkg, user):
                    r["state"] = "already"
                    continue
                adb.run("shell", "pm", "enable", "--user", str(int(user)), pkg)
                ok = not is_disabled(adb, pkg, user)
            else:
                if not is_suspended(adb, pkg, user):
                    r["state"] = "already"
                    continue
                adb.run("shell", "pm", "unsuspend", "--user", str(int(user)), pkg)
                ok = not is_suspended(adb, pkg, user)
            r["state"] = "restored" if ok else "failed"
        except AdbError as exc:                        # one row failing never stops the rest
            r["state"], r["detail"] = "failed", str(exc)[:200]
        if r["state"] == "restored":
            kind = {"enable": "disable", "unsuspend": "suspend"}.get(r["action"], "setting")
            target = f"global/{r['setting']}" if kind == "setting" else None
            for e in journal.entries(None, {"applied"}):
                if e["package"] == pkg and e.get("target") == target and e["action"] == kind and e["user"] == int(user):
                    journal.set(e, "reverted", "restaurado por diferencia con la copia")
        write_json(report_path, report)
    report["finished"] = datetime.now().isoformat(timespec="seconds")
    write_json(report_path, report)
    counts = {s: sum(1 for r in report["rows"] if r["state"] == s) for s in ("restored", "already", "failed")}
    return {"dry_run": False, "report": str(report_path), "rows": report["rows"], "counts": counts, **info}


def _selftest_candidates() -> list[dict]:
    from .guards import DATA
    return json.loads((DATA / "selftest.json").read_text(encoding="utf-8"))["candidates"]


def self_test(adb: Adb, confirm: bool = False, user: int = 0) -> dict:
    """Round-trip test of undo on THIS phone (F-4.6, N-AAD-02, I-17): disable a harmless system package,
    verify, re-enable, verify. Tells whether restore can be trusted here before the real plan."""
    p = probe(adb)
    st = user_state(adb, user)
    installed, off = set(st["installed"]), set(st["disabled"]) | set(st["suspended"])
    system = {r.rsplit("=", 1)[1] for r in adb.pm(f"pm list packages -s -f --user {int(user)}").split()
              if r.startswith("package:") and "=" in r}
    live = live_protection(p)
    chosen, skipped = None, []
    for c in _selftest_candidates():
        pkg = c["package"]
        why = ("no instalado" if pkg not in installed else "no es de sistema" if pkg not in system
               else "ya estaba desactivado" if pkg in off else protection_reason(pkg, live))
        if why:
            skipped.append({"package": pkg, "why": why})
        elif chosen is None:
            chosen = c
    if not chosen:
        return {"ok": None, "skipped": skipped,
                "note": "Ningún candidato inocuo en este móvil: probar el deshacer con la primera fila del plan aprobado."}
    pkg = chosen["package"]
    if not confirm:
        return {"dry_run": True, "package": pkg, "what": chosen["what"]["es"], "skipped": skipped,
                "note": "Se desactivará y reactivará al momento. Pide permiso a la persona (confirm=true)."}
    check_writable(p)
    if not latest_backup(p.device_key, fingerprint_id(p.props.get("fingerprint", ""))):
        raise Refused("Antes del primer cambio hace falta una copia de seguridad de este sistema (backup_create).")
    journal = Journal(p.device_key)
    res = _disable(adb, journal, "selftest", pkg, user)
    if res["result"] == "failed":
        return {"ok": False, "package": pkg, "step": "desactivar", "result": res}
    entry = next(e for e in journal.entries("selftest", {"applied"}) if e["id"] == res["entry"])
    undone = _undo(adb, journal, entry)
    back = not is_disabled(adb, pkg, user) and not is_suspended(adb, pkg, user)
    return {"ok": undone and back, "package": pkg, "way": res["result"], "restored": back,
            "note": "El deshacer funciona en este móvil." if undone and back else
                    "¡El deshacer NO funcionó! No aplicar planes; revisar con journal_show."}
