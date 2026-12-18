"""Undo journal: every change is written BEFORE it runs and completed after (F-4.3, F-4.4).

Entries are typed actions on a validated target; undo commands are rebuilt from the type and the
recorded prior value, never from free text (the restore.sh injection of cleanyourdroid). Each entry
keeps its state (pending -> applied | failed -> reverted | revert_failed), the prior state, the new
value and the command that verifies it (N-CYD-16, N-NOBS-04/06, N-ADC-21). Atomic, strict (state.py).
Also generates restore scripts for PowerShell and sh from the journal (F-4.4).

Action types (lote 2 + lote 4):
  disable / suspend         package, prior {disabled, suspended}
  setting                   target "<ns>/<key>", prior {"value": str|None}  (None = did not exist, N-CYA-09)
  appop                     package + target op, prior {"mode": str}
  revoke                    package + target permission, prior {"granted": True}
  standby                   package, prior {"bucket": name}
  netblock                  package, prior {"enabled": True}
  chain3                    target "chain3", prior {"on": False}: the whole-phone switch per-app network rules need to
                            take effect (lote 10, ad-cleaner `msa_net`); switched back with the LAST blocked app
  wm                        target "size"|"density", prior {"value": "WxH"|"N"}
  uninstall                 package, prior {"apks": [PC paths of the quarantined APKs]}  (undo runs on the PC)
  lockdown                  target "<ns>/<key>"; no automatic undo (ADB itself is switched off)
  listener                  package + target component, prior {"allowed": True}               (H-01)
  role                      package = original holder, target role name, prior {"holders": [...]}  (H-03)
  warning                   package, prior {"text": str|None}                                  (H-04)
  hibernate                 package, prior {"hibernating": False}                              (H-07)
  battery_exempt            package, prior {"exempt": True}  (user battery-optimisation whitelist, H-09)
  permflags                 package + target permission, prior {"fixed": False}: user-set user-fixed (H-32)
  airplane                  target "airplane", prior {"on": False}                             (H-27)
  quarantine_flag           package, prior {"suspended": False}: pm suspend-quarantine (15+)  (H-05)
  distracting               package, prior {"flags": 0}: hide notifications and suggestions   (H-06)
  bg_data                   package + target uid, prior {"blocked": False}: no mobile data in background (H-08)
  sensor_privacy            target "microphone"|"camera", prior {"on": False}: whole-phone block (H-28)
  maintenance               target "art_cleanup" | "trim_caches": nothing to undo (orphaned compiled code H-34, app
                            caches F-4.19: both rebuilt by Android/the apps)
  ui_toggle                 package + target "channel:<id>" | "recipe:<recipe>:<title key>", prior {"on": bool, …}:
                            a switch flipped ON SCREEN (lote 5: F-4.12, F-5.9). No shell command undoes it
                            (N-ADC-21 d «ui_only»): restore flips it back by screen (uiplan.undo_ui_entry), or by hand.
  art_profile               package, prior {"status": compiler filter before}: `cmd package compile -m speed-profile -f`;
                            undo `compile --reset` = back to the INSTALL state, not exactly the old one (O-06, lote 8)
  data_saver                target "restrict-background", prior {"on": bool}: system Data Saver (O-16, lote 8)
  device_config             target "<namespace>/<key>" (closed list, O-26), prior {"value": str|None}: `device_config delete`;
                            undo puts the old value back
  maintenance targets also: "idle_maint" (O-09, `sm idle-maint run`)
A setting of another Android user (private space…) carries `user` and is undone with `settings --user N`.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .adb import check_package, shq
from .state import device_dir, read_json, write_json

ACTIONS = {"disable", "suspend", "setting", "appop", "revoke", "standby", "netblock", "wm", "uninstall", "lockdown",
           "listener", "role", "warning", "hibernate", "battery_exempt", "permflags", "airplane", "quarantine_flag", "distracting", "bg_data", "sensor_privacy", "maintenance",
           "ui_toggle", "art_profile", "data_saver", "device_config", "chain3"}
STATES = {"pending", "applied", "failed", "reverted", "revert_failed", "skipped"}
NAMESPACES = {"global", "secure", "system"}
KEY_RE = re.compile(r"^[A-Za-z0-9_.]+$")
OP_RE = re.compile(r"^[A-Z_]+$")
PERM_RE = re.compile(r"^android\.permission\.[A-Z_]+$")
MODES = {"allow", "ignore", "deny", "default", "foreground"}
BUCKETS = {"active", "working_set", "frequent", "rare", "restricted"}
WM_RE = {"size": re.compile(r"^\d{3,5}x\d{3,5}$"), "density": re.compile(r"^\d{2,4}$")}
COMPONENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+/[A-Za-z0-9_.$]+$")
ROLES = {"SMS", "DIALER", "BROWSER", "HOME", "ASSISTANT"}
UI_TARGET_RE = re.compile(r"^(channel|recipe):[^\x00-\x1f\x7f]{1,250}$")


def settings_args(user: int) -> list[str]:
    """`settings` for the main user stays plain; other users need --user N."""
    return ["settings"] + (["--user", str(int(user))] if int(user) else [])


def undo_args(action: str, package: str, user: int) -> list[str]:
    """adb shell arguments that undo a disable/suspend (typed, never free text)."""
    check_package(package)
    if action == "disable":
        return ["pm", "enable", "--user", str(int(user)), package]
    if action == "suspend":
        return ["pm", "unsuspend", "--user", str(int(user)), package]
    raise ValueError(f"unknown action {action!r}")


def setting_target(target: str) -> tuple[str, str]:
    ns, _, key = (target or "").partition("/")
    if ns not in NAMESPACES or not KEY_RE.match(key):
        raise ValueError(f"bad setting target {target!r}")
    return ns, key


DC_RE = re.compile(r"^([a-z_]{2,40})/([a-z_]{2,60})$")


def device_config_target(target: str) -> tuple[str, str]:
    m = DC_RE.match(target or "")
    if not m:
        raise ValueError("bad device_config target")
    return m.group(1), m.group(2)


def undo_command(entry: dict) -> tuple[str, list[str]] | None:
    """("shell", args) to run on the phone, ("adb", args) to run on the PC, or None (manual undo).
    Values that came from the phone are shell-quoted (shq)."""
    a, pkg, user, prior = entry["action"], entry.get("package"), int(entry.get("user") or 0), entry.get("prior") or {}
    u = str(user)
    if a in ("disable", "suspend"):
        return "shell", undo_args(a, pkg, user)
    if a == "setting":
        ns, key = setting_target(entry["target"])
        if prior.get("value") is None:
            return "shell", [*settings_args(user), "delete", ns, key]
        return "shell", [*settings_args(user), "put", ns, key, shq(prior["value"])]
    if a == "listener":
        if not COMPONENT_RE.match(entry["target"]):
            raise ValueError("bad component")
        return "shell", ["cmd", "notification", "allow_listener", entry["target"], u]
    if a == "role":
        holders = prior.get("holders") or []
        if entry["target"] not in ROLES or len(holders) != 1:
            raise ValueError("bad role entry")
        return "shell", ["cmd", "role", "add-role-holder", "--user", u, f"android.app.role.{entry['target']}",
                         check_package(holders[0])]
    if a == "hibernate":
        check_package(pkg)
        return "shell", ["cmd", "app_hibernation", "set-state", "--user", u, pkg, "false"]
    if a == "permflags":
        check_package(pkg)
        if not PERM_RE.match(entry["target"]):
            raise ValueError("bad permission")
        return "shell", ["pm", "clear-permission-flags", "--user", u, pkg, entry["target"], "user-set", "user-fixed"]
    if a == "airplane":
        return "shell", ["cmd", "connectivity", "airplane-mode", "disable"]
    if a == "quarantine_flag":
        check_package(pkg)
        return "shell", ["pm", "unsuspend", "--user", u, pkg]
    if a == "distracting":
        check_package(pkg)
        return "shell", ["pm", "set-distracting-restriction", "--user", u, pkg]
    if a == "bg_data":
        check_package(pkg)
        if not str(entry["target"]).isdigit():
            raise ValueError("bad uid")
        return "shell", ["cmd", "netpolicy", "remove", "restrict-background-blacklist", str(entry["target"])]
    if a == "sensor_privacy":
        if entry["target"] not in ("microphone", "camera"):
            raise ValueError("bad sensor")
        return "shell", ["cmd", "sensor_privacy", "disable", "0", entry["target"]]
    if a == "battery_exempt":
        check_package(pkg)
        return "shell", ["cmd", "deviceidle", "whitelist", f"+{pkg}"]
    if a == "warning":
        check_package(pkg)
        if prior.get("text"):
            return "shell", ["pm", "set-harmful-app-warning", "--user", u, pkg, shq(prior["text"])]
        return "shell", ["pm", "set-harmful-app-warning", "--user", u, pkg]
    if a == "appop":
        check_package(pkg)
        if not OP_RE.match(entry["target"]) or prior.get("mode") not in MODES:
            raise ValueError("bad appop entry")
        return "shell", ["cmd", "appops", "set", "--user", u, *(["--uid"] if prior.get("uid") else []), pkg, entry["target"], prior["mode"]]
    if a == "revoke":
        check_package(pkg)
        if not PERM_RE.match(entry["target"]):
            raise ValueError("bad permission")
        return "shell", ["pm", "grant", "--user", u, pkg, entry["target"]]
    if a == "standby":
        check_package(pkg)
        if prior.get("bucket") not in BUCKETS:
            raise ValueError("bad bucket")
        return "shell", ["am", "set-standby-bucket", "--user", u, pkg, prior["bucket"]]
    if a == "netblock":
        check_package(pkg)
        return "shell", ["cmd", "connectivity", "set-package-networking-enabled", "true", pkg]
    if a == "chain3":
        if entry.get("target") != "chain3" or not isinstance(prior.get("on"), bool):
            raise ValueError("bad chain3 entry")
        return "shell", ["cmd", "connectivity", "set-chain3-enabled", "true" if prior["on"] else "false"]
    if a == "wm":
        kind = entry["target"]
        if kind not in WM_RE or not WM_RE[kind].match(str(prior.get("value", ""))):
            raise ValueError("bad wm entry")
        return "shell", ["wm", kind, prior["value"]]
    if a == "uninstall":
        check_package(pkg)
        apks = [str(p) for p in prior.get("apks", [])]
        if not apks or not all(p.lower().endswith(".apk") for p in apks):
            raise ValueError("bad quarantine entry")
        return "adb", ["install-multiple", "--user", u, *apks]
    if a == "ui_toggle":
        check_package(pkg)
        if not UI_TARGET_RE.match(entry.get("target") or "") or not isinstance(prior.get("on"), bool):
            raise ValueError("bad ui_toggle entry")
        return None
    if a == "art_profile":
        check_package(pkg)
        return "shell", ["cmd", "package", "compile", "--reset", pkg]
    if a == "device_config":
        ns, key = device_config_target(entry["target"])
        if prior.get("value") is None:
            return "shell", ["cmd", "device_config", "delete", ns, key]
        return "shell", ["cmd", "device_config", "put", ns, key, shq(prior["value"])]
    if a == "data_saver":
        if not isinstance(prior.get("on"), bool):
            raise ValueError("bad data_saver entry")
        return "shell", ["cmd", "netpolicy", "set", "restrict-background", "true" if prior["on"] else "false"]
    if a in ("lockdown", "maintenance"):
        return None
    raise ValueError(f"unknown action {a!r}")


def describe_undo(entry: dict) -> str:
    cmd = undo_command(entry)
    if cmd is None:
        if entry["action"] == "maintenance":
            return ("nada que deshacer (solo se liberaron cachés o código compilado huérfano; Android y las apps lo "
                    "regeneran si hace falta)")
        if entry["action"] == "ui_toggle":
            where = entry.get("prior", {}).get("menu") or "Ajustes > Notificaciones > la app"
            verb = "encender" if entry["prior"]["on"] else "apagar"
            return (f"por pantalla: `restore` lo vuelve a {verb} con droidclean; o a mano: {where} > "
                    f"«{entry['prior'].get('title') or entry['target']}» > {verb}")
        return "a mano en el móvil: Ajustes > Opciones de desarrollador > Depuración USB"
    where, args = cmd
    return ("adb shell " if where == "shell" else "adb ") + " ".join(args)


class Journal:
    def __init__(self, device_key: str):
        self.path: Path = device_dir(device_key) / "journal.json"
        self.data = read_json(self.path, {"version": 1, "entries": []})

    def _save(self) -> None:
        write_json(self.path, self.data)

    def add(self, plan_id: str, action: str, package: str | None, user: int, prior: dict,
            target: str | None = None, new: object = None) -> dict:
        if action not in ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        if package is not None:
            check_package(package)
        elif not target:
            raise ValueError("an entry needs a package or a target")
        entry = {"id": len(self.data["entries"]) + 1, "ts": datetime.now().isoformat(timespec="seconds"),
                 "plan_id": plan_id, "action": action, "package": package, "user": int(user), "prior": prior,
                 "state": "pending", "detail": ""}
        if target is not None:
            entry["target"] = target
        if new is not None:
            entry["new"] = new
        entry["verify"] = (f"pm list packages -d --user {int(user)} (exact line)" if action == "disable"
                           else f"dumpsys package {package} | suspended=true (user {int(user)})" if action == "suspend"
                           else "re-read after writing (N-ADC-20)")
        undo_command(entry)                # refuses to journal something it could not undo safely
        self.data["entries"].append(entry)
        self._save()                       # written before the change runs
        return entry

    def set(self, entry: dict, state: str, detail: str = "") -> None:
        if state not in STATES:
            raise ValueError(state)
        entry["state"], entry["detail"] = state, detail[:300]
        entry["updated"] = datetime.now().isoformat(timespec="seconds")
        self._save()

    def entries(self, plan_id: str | None = None, states: set[str] | None = None) -> list[dict]:
        return [e for e in self.data["entries"]
                if (plan_id is None or e["plan_id"] == plan_id) and (states is None or e["state"] in states)]

    def original(self, action: str, target: str | None, package: str | None, user: int) -> dict | None:
        """Prior state recorded by the FIRST still-applied change of the same thing (N-ADC-21): a second
        change must not take droidclean's own value as the original."""
        for e in self.data["entries"]:
            if (e["state"] in ("applied", "revert_failed", "pending") and e["action"] == action and e.get("target") == target
                    and e.get("package") == package and e["user"] == int(user)):
                return e["prior"]
        return None

    def restore_scripts(self) -> dict[str, str]:
        """PowerShell and sh scripts that undo every applied change, newest first."""
        rows = [e for e in reversed(self.data["entries"]) if e["state"] in ("applied", "revert_failed", "pending")]
        ps = ["# droidclean: deshacer cambios (generado desde journal.json). Uso: .\\restore.ps1 [-Serial X]",
              "param([string]$Serial = '')", "$s = @(); if ($Serial) { $s = @('-s', $Serial) }"]
        sh = ["#!/bin/sh", "# droidclean: deshacer cambios (generado desde journal.json). Uso: ADB='adb -s X' sh restore.sh",
              'ADB="${ADB:-adb}"']
        for e in rows:
            cmd = undo_command(e)
            note = f"   # {e['ts']} {e['action']} {e.get('package') or e.get('target')}"
            if cmd is None:
                ps.append(f"# {describe_undo(e)}{note}")
                sh.append(f"# {describe_undo(e)}{note}")
                continue
            where, args = cmd
            text = " ".join(args)
            if where == "shell":
                ps.append(f'& adb @s shell "{text}"{note}')
                sh.append(f'$ADB shell "{text}"{note}')
            else:
                ps.append("& adb @s " + " ".join(f"'{a}'" if " " in a else a for a in args) + note)
                sh.append("$ADB " + " ".join(shq(a) if " " in a else a for a in args) + note)
        return {"restore.ps1": "\n".join(ps) + "\n", "restore.sh": "\n".join(sh) + "\n"}
