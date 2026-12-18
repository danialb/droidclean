"""Quarantine and uninstall of malware that is a USER app (F-4.17; CLAUDE.md rules 5 and 10; D-20).

Plan -> approval -> confirm, like every change. Before uninstalling:
- the app must be installed for that user and NOT from the factory (system partition, SYSTEM flag or an
  update of a factory app): factory apps are disabled, never uninstalled, by this module;
- protection: exact entries of protected.json, live roles and the keyboard always block; a NAME-based
  protection (prefix, pattern, keyword) gives way only when the package is a known stalkerware/watchware
  in ECHAP and is a user app (D-20);
- stalkerware/watchware rows need `protocol_ok=true`: the person heard the S-12 protocol (removing it can
  alert whoever installed it) and chose to go ahead;
- every APK of the app (base + splits) is copied to the PC (`adb pull`), its SHA-256 on the PC must match
  the one computed on the phone, and a manifest is written (evidence, S-12).
Then `pm uninstall -k --user N <pkg>`: only that user, and -k keeps the app's data on the phone (a
reinstall from the quarantine gets it back; evidence is not destroyed). Verified with the exact line of
`pm list packages`. Undo = `adb install-multiple --user N <quarantined APKs>` from the PC, only when the
person asks for that package (restore with `package`).
"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path

from .adb import Adb, AdbError, InvalidArgument, check_package
from .apksig import APK_PATH_RE, phone_apk_sha256, phone_file_size
from .backup import fingerprint_id
from .device import probe
from .guards import Refused, live_protection, protected_data, protection_reason
from .journal import Journal
from .scan import trust
from .scan.permissions import parse_dump
from .state import device_dir, write_json


def _installed(adb: Adb, pkg: str, user: int) -> bool:
    out = adb.pm(f"pm list packages --user {int(user)}")
    return f"package:{pkg}" in {l.strip() for l in out.splitlines()}


def _paths(adb: Adb, pkg: str, user: int) -> list[str]:
    return [l[8:].strip() for l in adb.shell(f"pm path --user {int(user)} {check_package(pkg)}").splitlines()
            if l.startswith("package:") and APK_PATH_RE.match(l[8:].strip())]


def create_quarantine_plan(adb: Adb, packages: list[str], user: int = 0) -> dict:
    if not packages:
        raise InvalidArgument("indica qué apps (packages); salen de scan_spyware o scan_adware")
    p = probe(adb)
    live = live_protection(p)
    exact = protected_data()["exact"]
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    ioc = trust.ioc_index()["pkg"]
    rows = []
    for pkg in packages:
        check_package(pkg)
        rec = recs.get(pkg, {})
        row = {"row": pkg, "package": pkg, "user": user, "ioc": ioc.get(pkg)}
        why = protection_reason(pkg, live)
        if not _installed(adb, pkg, user):
            row["status"], row["reason"] = "MISSING", "no está instalada para este usuario"
        elif rec.get("system"):
            row["status"], row["reason"] = "BLOCKED", "es de fábrica: se desactiva (plan_create), no se desinstala"
        elif why and (pkg in exact or pkg in live or not ioc.get(pkg)):
            row["status"], row["reason"] = "BLOCKED", why
        else:
            row["status"] = "QUARANTINE"
            row["reason"] = ("indicador de ECHAP: gana a la protección por nombre (D-20)" if why else
                             "app de usuario: se guarda en el PC y se desinstala solo de este usuario, conservando sus datos")
            row["needs_protocol"] = bool(row["ioc"])
            row["apks"] = _paths(adb, pkg, user)
        rows.append(row)
    plan_id = "p-" + secrets.token_hex(4)
    now = datetime.now()
    plan = {"plan_id": plan_id, "kind": "quarantine", "created": now.isoformat(timespec="seconds"),
            "expires": (now + timedelta(minutes=30)).isoformat(timespec="seconds"), "device_key": p.device_key,
            "serial": adb.serial, "fingerprint_id": fingerprint_id(p.props.get("fingerprint", "")), "user": user,
            "rows": rows, "counts": {s: sum(1 for r in rows if r["status"] == s) for s in ("QUARANTINE", "BLOCKED", "MISSING")}}
    if any(r.get("needs_protocol") for r in rows):
        plan["protocol"] = ("Hay stalkerware o vigilancia en la lista: quitarlo puede avisar a quien lo instaló. "
                            "Antes, sigue el protocolo de scan_spyware y aplica solo con protocol_ok=true.")
    write_json(device_dir(p.device_key) / "plans" / f"{plan_id}.json", plan)
    return plan


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def apply_quarantine(adb: Adb, p, plan: dict, approved: list[str], protocol_ok: bool = False) -> dict:
    rows = {r["row"]: r for r in plan["rows"]}
    todo = []
    for pkg in approved:
        r = rows.get(pkg)
        if not r:
            raise Refused(f"{pkg} no está en el plan {plan['plan_id']}.")
        if r["status"] != "QUARANTINE":
            raise Refused(f"{pkg} está como {r['status']}: {r['reason']}")
        if r.get("needs_protocol") and not protocol_ok:
            raise Refused(f"{pkg} es stalkerware/vigilancia: aplica el protocolo y repite con protocol_ok=true.")
        todo.append(r)
    journal = Journal(p.device_key)
    live = live_protection(p)
    results = []
    for r in todo:
        pkg, user = r["package"], int(r["user"])
        if pkg in live:
            results.append({"package": pkg, "result": "refused", "reason": live[pkg]})
            continue
        folder = device_dir(p.device_key) / "quarantine" / f"{pkg}_{datetime.now():%Y%m%d-%H%M%S}"
        folder.mkdir(parents=True, exist_ok=True)
        manifest = {"package": pkg, "user": user, "created": datetime.now().isoformat(timespec="seconds"),
                    "ioc": r.get("ioc"), "apks": []}
        try:
            for i, remote in enumerate(_paths(adb, pkg, user)):
                local = folder / f"{i:02d}_{re.sub(r'[^A-Za-z0-9._-]', '_', Path(remote).name)}"
                adb.run("pull", remote, str(local), timeout=600)
                phone_hash, pc_hash = phone_apk_sha256(adb, remote), _sha256_file(local) if local.exists() else None
                if phone_hash:
                    ok, how = phone_hash == pc_hash, "huella igual en el móvil y en el PC"
                else:                                   # no sha256sum on this phone (older toybox, D-26)
                    size = phone_file_size(adb, remote)
                    ok, how = size is not None and local.exists() and size == local.stat().st_size, \
                        "mismo tamaño; huella calculada solo en el PC"
                if not ok or not pc_hash:
                    raise AdbError(f"la copia de {remote} no coincide con el móvil")
                manifest["apks"].append({"remote": remote, "local": str(local), "sha256": pc_hash, "checked": how})
        except AdbError as exc:
            write_json(folder / "manifest.json", {**manifest, "error": str(exc)[:200]})
            results.append({"package": pkg, "result": "not_quarantined", "reason": str(exc)[:200]})
            continue
        if not manifest["apks"]:
            results.append({"package": pkg, "result": "not_quarantined", "reason": "no se encontró su APK"})
            continue
        write_json(folder / "manifest.json", manifest)
        e = journal.add(plan["plan_id"], "uninstall", pkg, user, {"apks": [a["local"] for a in manifest["apks"]]},
                        new="uninstalled -k")
        adb.run("shell", "pm", "uninstall", "-k", "--user", str(user), pkg)
        if _installed(adb, pkg, user):
            admin = pkg in adb.shell("dumpsys device_policy")
            journal.set(e, "failed", "sigue instalada" + (" (es administradora del dispositivo)" if admin else ""))
            results.append({"package": pkg, "result": "failed", "quarantine": str(folder),
                            "hint": ("Es administradora del dispositivo: Android no deja desinstalarla. La persona debe "
                                     "quitarle ese permiso en Ajustes > Seguridad > Apps de administración del dispositivo "
                                     "(por ADB no se puede, I-12) y repetir.") if admin else
                                    "Android no la desinstaló: mira el mensaje del móvil."})
        else:
            journal.set(e, "applied", "desinstalada (datos conservados); APK en cuarentena en el PC")
            results.append({"package": pkg, "result": "uninstalled", "quarantine": str(folder),
                            "sha256": [a["sha256"] for a in manifest["apks"]]})
    return {"plan_id": plan["plan_id"], "results": results,
            "done": sum(1 for x in results if x["result"] == "uninstalled"),
            "note": "Si era stalkerware: que la persona cambie sus contraseñas desde otro dispositivo y revise sus cuentas."}


def undo_quarantine(adb: Adb, journal: Journal, entry: dict) -> bool:
    apks = [a for a in entry["prior"]["apks"] if Path(a).is_file()]
    if not apks:
        journal.set(entry, "revert_failed", "no quedan los APK de la cuarentena en el PC")
        return False
    try:
        adb.run("install-multiple", "--user", str(int(entry["user"])), *apks, timeout=600)
    except AdbError as exc:
        journal.set(entry, "revert_failed", str(exc)[:200])
        return False
    ok = _installed(adb, entry["package"], entry["user"])
    journal.set(entry, "reverted" if ok else "revert_failed", "reinstalada desde la cuarentena" if ok else "no se reinstaló")
    return ok
