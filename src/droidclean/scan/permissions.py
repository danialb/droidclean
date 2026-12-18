"""One parse of `dumpsys package packages` per scan: what each package is and what each user granted it.

N-CYP-02 (runtime permissions per package AND per user; idea from cleanyourphone tools/adb.py
parse_notification_grants, MIT, generalised), plus the fields the trust wall needs (S-44, S-46, S-47):
codePath, flags (SYSTEM, UPDATED_SYSTEM_APP, DEBUGGABLE, TEST_ONLY), targetSdk, sharedUser, appId,
installerPackageName / initiatingPackageName / originatingPackageName (Android 11+; field names
tolerant, **verificar** on 12-17, I-18) and the per-user "User N:" blocks (installed, hidden,
firstInstallTime, runtime permissions). Packages listed under "Hidden system packages:" are factory
originals of updated system apps.
Only the "Packages:" and "Hidden system packages:" sections are read; nothing is cut with head/grep -m
(N-ADC-06). Read only.
"""
from __future__ import annotations

import re

# Runtime permissions that matter for spying, grouped as the person understands them (N-CYP-02).
SENSITIVE = {
    "SMS": {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
            "android.permission.RECEIVE_MMS"},
    "registro de llamadas": {"android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
                             "android.permission.PROCESS_OUTGOING_CALLS"},
    "contactos": {"android.permission.READ_CONTACTS"},
    "ubicación": {"android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"},
    "ubicación en segundo plano": {"android.permission.ACCESS_BACKGROUND_LOCATION"},
    "micrófono": {"android.permission.RECORD_AUDIO"},
    "cámara": {"android.permission.CAMERA"},
    "llamadas y teléfono": {"android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
                            "android.permission.ANSWER_PHONE_CALLS"},
    "fotos y archivos": {"android.permission.READ_EXTERNAL_STORAGE", "android.permission.READ_MEDIA_IMAGES",
                         "android.permission.READ_MEDIA_VIDEO", "android.permission.MANAGE_EXTERNAL_STORAGE"},
}
SYSTEM_PARTITIONS = ("/system/", "/product/", "/vendor/", "/system_ext/", "/odm/", "/apex/", "/oem/")
_FIELD = re.compile(r"\b(codePath|targetSdk|sharedUser|appId|userId|installerPackageName|initiatingPackageName|"
                    r"installInitiatingPackageName|originatingPackageName|installOriginatingPackageName|"
                    r"versionName|apkSigningVersion)=(\S+)")


def parse_dump(dump: str) -> dict[str, dict]:
    pkgs: dict[str, dict] = {}
    section, cur, user, in_runtime = None, None, None, False
    for line in dump.splitlines():
        if line and not line.startswith(" "):
            section = line.strip().rstrip(":")
            cur = None
            continue
        if section not in ("Packages", "Hidden system packages"):
            continue
        m = re.match(r"\s*Package \[([^\]]+)\]", line)
        if m:
            name = m.group(1)
            if section == "Hidden system packages":
                pkgs.setdefault(name, _new(name))["factory_original"] = True
                cur = None                   # its fields describe the old system copy, not the live app
                continue
            cur = pkgs.setdefault(name, _new(name))
            user, in_runtime = None, False
            continue
        if cur is None:
            continue
        mu = re.match(r"\s*User (\d+):(.*)", line)
        if mu:
            user = int(mu.group(1))
            rest = mu.group(2)
            u = cur["users"].setdefault(user, {"runtime": set()})
            for k in ("installed", "hidden", "suspended", "stopped", "notLaunched"):
                mk = re.search(rf"\b{k}=(true|false)", rest)
                if mk:
                    u[k] = mk.group(1) == "true"
            in_runtime = False
            continue
        if "runtime permissions:" in line:
            in_runtime = user is not None
            continue
        if re.match(r"\s*(install permissions|declared permissions|requested permissions):", line):
            in_runtime = False
        mp = re.match(r"\s*([\w.]+): granted=(true|false)", line)
        if mp:
            if in_runtime and mp.group(2) == "true":
                cur["users"][user]["runtime"].add(mp.group(1))
                fl = re.search(r"flags=\[([^\]]*)\]", line)          # SYSTEM_FIXED / POLICY_FIXED cannot be revoked (S-17)
                cur["users"][user].setdefault("flags", {})[mp.group(1)] = set(re.split(r"[|\s]+", fl.group(1).strip())) if fl else set()
            elif user is None and mp.group(2) == "true":
                cur["install_perms"].add(mp.group(1))
            continue
        mf = re.search(r"\bfirstInstallTime=(\S+ \S+)", line)
        if mf and user is not None:
            cur["users"][user].setdefault("firstInstallTime", mf.group(1))
        elif mf:
            cur.setdefault("firstInstallTime", mf.group(1))
        mf = re.search(r"\b(?:pkgFlags|flags)=\[([^\]]*)\]", line)
        if mf and not line.strip().startswith("privat"):
            cur["flags"] |= set(mf.group(1).split())
        for k, v in _FIELD.findall(line):
            k = {"installInitiatingPackageName": "initiatingPackageName", "userId": "appId",
                 "installOriginatingPackageName": "originatingPackageName"}.get(k, k)
            cur.setdefault(k, v)
    for p in pkgs.values():
        code = p.get("codePath", "")
        p["system"] = ("SYSTEM" in p["flags"] or "UPDATED_SYSTEM_APP" in p["flags"] or p.get("factory_original", False)
                       or code.startswith(SYSTEM_PARTITIONS))
    return pkgs


def _new(name: str) -> dict:
    return {"package": name, "flags": set(), "install_perms": set(), "users": {}}


def sensitive_groups(granted: set[str]) -> list[str]:
    return [g for g, perms in SENSITIVE.items() if granted & perms]


def uid(user: int, app_id: str | int | None) -> int | None:
    """Linux uid of the app in that user: user*100000 + appId (uids >= 100000 are other users, S-07)."""
    try:
        return int(user) * 100000 + int(app_id) % 100000
    except (TypeError, ValueError):
        return None
