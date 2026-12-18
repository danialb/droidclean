"""After a system update (OTA): what droidclean changed that the update undid, and a plan to put it back
(F-4.10; idea and rules from cleanyourphone tools/upkeep.py `recheck`/`reapply`, MIT).

- recheck (also notification channels switched off by screen: guardian mode, ad-cleaner ADR-0027, lote 9): re-reads every change still «applied» in the journal and compares it with the phone: re-enabled apps,
  settings reset to factory values, permissions given back… It also lists what droidclean switched off that is
  PROTECTED now (a role, the keyboard, an Android 17 «required» package): those should be given back, not re-applied.
- reapply_plan: only a PLAN (never acts): packages go to a normal plan (plan.py: the catalog decides again), the
  other changes to a «tweak» plan whose rows keep the ORIGINAL prior value of the journal (N-ADC-21), so a second
  undo still returns to what the person had before droidclean.
- After an update a new backup is required before applying anything (apply_plan checks the build fingerprint).
"""
from __future__ import annotations

from .adb import Adb, AdbError
from .backup import fingerprint_id, latest_backup
from .device import probe
from .guards import live_protection, protection_reason
from .journal import Journal

SKIP = {"uninstall", "lockdown", "maintenance", "airplane"}


def _channel_off(channels: dict, pkg: str, user: int, cid: str) -> bool | None:
    """Guardian mode (ad-cleaner ADR-0027; lote 9): is a channel switched off by screen still off? None = gone."""
    for app in channels.get((pkg, user), []):
        if app["id"] == cid:
            return app["importance"] == 0
    return None


def _now_state(adb: Adb, e: dict):
    from .actions import is_disabled, is_suspended
    from .tweaks import _expected, current
    a = e["action"]
    if a == "disable":
        return is_disabled(adb, e["package"], e["user"]), True
    if a == "suspend":
        return is_suspended(adb, e["package"], e["user"]), True
    ch = {"action": a, "package": e.get("package"), "target": e.get("target"), "user": e["user"], "new": e.get("new")}
    return current(adb, ch), _expected(ch)


def recheck(adb: Adb) -> dict:
    p = probe(adb)
    journal = Journal(p.device_key)
    fp = fingerprint_id(p.props.get("fingerprint", ""))
    last = latest_backup(p.device_key)                       # newest backup of ANY build of this phone
    last_fp = last[1].get("fingerprint_id") if last else None
    live = live_protection(p)
    drifted, protected_now, unreadable, ok = [], [], [], 0
    by_screen, channels = [], None
    for e in journal.entries(states={"applied"}):
        if e["action"] in SKIP:
            continue
        if e["action"] == "ui_toggle":
            target = e.get("target") or ""
            if not target.startswith("channel:"):
                by_screen.append({"entry": e["id"], "package": e.get("package"), "target": target,
                                  "why": "receta de pantalla: solo se comprueba mirando la pantalla"})
                continue
            if channels is None:
                from .scan.channels import parse
                channels = {}
                for app in parse(adb.shell("dumpsys notification", timeout=60)):
                    channels.setdefault((app["package"], app["user"]), []).extend(app["channels"])
            still = _channel_off(channels, e["package"], e["user"], target.removeprefix("channel:"))
            want_off = e["prior"].get("on") is True
            if still is None:
                unreadable.append({"entry": e["id"], "action": "ui_toggle", "why": "el canal ya no existe"})
            elif still == want_off:
                ok += 1
            else:
                drifted.append({"entry": e["id"], "action": "ui_toggle", "package": e["package"], "target": target,
                                "user": e["user"], "now": "on" if not still else "off",
                                "expected": "off" if want_off else "on"})
            continue
        pkg = e.get("package")
        if pkg and e["action"] in ("disable", "suspend") and protection_reason(pkg, live):
            protected_now.append({"entry": e["id"], "package": pkg, "why": protection_reason(pkg, live)})
            continue
        try:
            now, want = _now_state(adb, e)
        except (AdbError, ValueError) as exc:
            unreadable.append({"entry": e["id"], "action": e["action"], "why": str(exc)[:120]})
            continue
        if now == want:
            ok += 1
        else:
            drifted.append({"entry": e["id"], "action": e["action"], "package": pkg, "target": e.get("target"),
                            "user": e["user"], "now": now, "expected": want})
    has_backup = bool(latest_backup(p.device_key, fp))
    return {"fingerprint_id": fp, "system_updated": bool(last_fp and last_fp != fp), "backup_for_this_build": has_backup,
            "still_applied": ok, "drifted": drifted, "protected_now": protected_now, "unreadable": unreadable,
            "check_by_screen": by_screen,
            "advice": ("La actualización deshizo " + (f"{len(drifted)} cambios" if drifted else "nada") + ". "
                       + ("" if has_backup else "Antes de volver a aplicarlos, haz una copia nueva (backup_create): el "
                          "sistema es otro. ")
                       + ("Lo que ahora está protegido no se vuelve a quitar: devuélvelo con restore (package). "
                          if protected_now else "")
                       + ("Para volver a aplicarlo: upkeep_plan crea un plan que la persona aprueba." if drifted else ""))}


def reapply_plan(adb: Adb) -> dict:
    """Plans to put back what the update undid. Nothing is applied here."""
    from .plan import create_plan
    r = recheck(adb)
    p = probe(adb)
    out = {"recheck": {k: r[k] for k in ("drifted", "protected_now", "backup_for_this_build")}, "plans": []}
    pkgs = sorted({d["package"] for d in r["drifted"] if d["action"] in ("disable", "suspend") and d["user"] == 0})
    if pkgs:
        out["plans"].append({"kind": "packages", **{k: v for k, v in create_plan(adb, "all", 0, pkgs).items()
                                                    if k in ("plan_id", "counts", "rows")}})
    from .tweaks import change_rows_plan
    entries = {e["id"]: e for e in Journal(p.device_key).entries()}
    chans = sorted({f"channel:{d['package']}:{d['target'].removeprefix('channel:')}" for d in r["drifted"]
                    if d["action"] == "ui_toggle" and d["user"] == 0})
    if chans:                                         # guardian mode: channels the update switched back on (lote 9)
        from .uiplan import create_ui_plan
        ui = create_ui_plan(adb, channels=chans)
        out["plans"].append({"kind": "screen", "plan_id": ui["plan_id"], "counts": ui.get("counts"), "rows": ui["rows"]})
    loose = [entries[d["entry"]] for d in r["drifted"] if d["action"] not in ("disable", "suspend", "ui_toggle")]
    if loose:
        plan = change_rows_plan(adb, [{"action": e["action"], "package": e.get("package"), "target": e.get("target"),
                                       "new": e.get("new")} for e in loose], "reapply", "lo deshizo la actualización",
                                priors={i: e["prior"] for i, e in enumerate(loose)})
        out["plans"].append({"kind": "settings", "plan_id": plan["plan_id"], "counts": plan["counts"], "rows": plan["rows"]})
    out["note"] = ("Son planes: enséñalos a la persona y aplica con plan_apply solo lo que apruebe. Las filas de paquetes "
                   "las vuelve a decidir el catálogo.")
    return out
