"""Backup before the first change, tied to the build fingerprint (F-4.15, N-CYD-04).

An OTA changes the fingerprint and forces a new backup (cleanyourphone). The backup records the
PRIOR STATE: what was already disabled / uninstalled-for-user / suspended before droidclean touched
anything, so a restore never re-enables something the person (or the maker) had switched off
(the bug of NoBS rollback, INFORME-cleanyourdroid N-CYD-04). Identifiers are not stored.
Writes only on the PC.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime

from .adb import Adb, AdbError, DeviceLost
from .device import has_device_owner, parse_users, read_roles
from .state import device_dir, read_json, write_json

SETTINGS_KEYS = {
    "global": ["private_dns_mode", "private_dns_specifier", "window_animation_scale", "transition_animation_scale",
               "animator_duration_scale", "http_proxy", "adb_enabled", "development_settings_enabled",
               "package_verifier_user_consent", "verifier_verify_adb_installs"],
    "secure": ["default_input_method", "enabled_accessibility_services", "enabled_notification_listeners"],
}


def fingerprint_id(fingerprint: str) -> str:
    return hashlib.sha256(fingerprint.encode()).hexdigest()[:12]


def _pkgs(text: str) -> list[str]:
    return sorted(set(re.findall(r"^package:([A-Za-z][\w.]*)\s*$", text, re.M)))


def user_state(adb: Adb, user: int) -> dict:
    """Package sets for one user: installed, disabled, uninstalled-for-user (-u minus normal), suspended."""
    installed = _pkgs(adb.pm(f"pm list packages --user {user}"))
    with_uninstalled = _pkgs(adb.pm(f"pm list packages -u --user {user}"))
    disabled = _pkgs(adb.pm(f"pm list packages -d --user {user}"))
    suspended: list[str] = []
    # plain grep (no -m / head: those cut dumpsys output on HyperOS 3 / Android 16, N-ADC-06)
    sus_dump = adb.shell("dumpsys package packages | grep -E 'Package \\[|suspended=true'", timeout=90)
    cur = None
    for line in sus_dump.splitlines():
        m = re.search(r"Package \[([^\]]+)\]", line)
        if m:
            cur = m.group(1)
        elif cur and "suspended=true" in line:
            mu = re.search(r"User (\d+):", line)            # each user has its own state
            if mu is None or int(mu.group(1)) == int(user):
                suspended.append(cur)
    return {"installed": installed, "disabled": disabled,
            "uninstalled_for_user": sorted(set(with_uninstalled) - set(installed)),
            "suspended": sorted(set(suspended))}


def app_facts(adb: Adb) -> dict[str, dict]:
    """Origin and sensitive permission groups of each user-installed app (main user), for scan/changes.py (S-53)."""
    from .scan.permissions import parse_dump, sensitive_groups
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    return {k: {"installer": None if r.get("installerPackageName") in (None, "null") else r["installerPackageName"],
                "permissions": sensitive_groups(r["users"].get(0, {}).get("runtime", set()))}
            for k, r in sorted(recs.items()) if not r["system"] and r["users"].get(0, {}).get("installed", True) and 0 in r["users"]}


def create_backup(adb: Adb, device_key: str, users: list[int] | None = None) -> dict:
    fp = adb.getprop("ro.build.fingerprint")
    sdk = adb.getprop("ro.build.version.sdk")
    all_users = parse_users(adb.shell("pm list users"))
    ids = users if users is not None else [u.id for u in all_users] or [0]
    settings = {ns: {k: adb.shell(f"settings get {ns} {k}").strip() for k in keys} for ns, keys in SETTINGS_KEYS.items()}
    # UA-02 (lote 10): Samsung Secure Folder, work profiles and a locked private space refuse `pm list packages --user N`.
    # One closed user must not leave the phone without a backup; the main user is never skipped.
    states, unreadable = {}, []
    for u in ids:
        try:
            states[str(u)] = user_state(adb, u)
        except DeviceLost:
            raise
        except AdbError:
            if u == 0:
                raise
            unreadable.append(u)
    data = {
        "created": datetime.now().isoformat(timespec="seconds"),
        "fingerprint_id": fingerprint_id(fp),
        "sdk": sdk,
        "users": states,
        "users_unreadable": unreadable,
        "apps": app_facts(adb),
        "users_info": [{"id": u.id, "kind": u.kind, "running": u.running} for u in all_users],
        "roles": read_roles(adb, int(sdk) if sdk.isdigit() else 0),
        "settings": settings,
        "device_owner": has_device_owner(adb.shell("dumpsys device_policy")),
    }
    path = device_dir(device_key) / "backups" / f"{datetime.now():%Y%m%d-%H%M%S}_{data['fingerprint_id']}.json"
    write_json(path, data)
    return {"path": str(path), "fingerprint_id": data["fingerprint_id"],
            "users": {u: {k: len(v) for k, v in s.items()} for u, s in data["users"].items()},
            **({"users_unreadable": unreadable, "note": "Usuarios cerrados (carpeta segura, trabajo o espacio privado): no están en la "
                "copia. Si hay que cambiar algo en ellos, abrirlos y repetir la copia."} if unreadable else {})}


def latest_backup(device_key: str, fp_id: str | None = None) -> tuple[str, dict] | None:
    """Newest backup, optionally only for this build fingerprint."""
    folder = device_dir(device_key) / "backups"
    for path in sorted(folder.glob("*.json"), reverse=True):
        if fp_id is None or path.stem.endswith("_" + fp_id):
            return str(path), read_json(path)
    return None
