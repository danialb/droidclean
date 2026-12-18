"""Verification with and without a reboot (F-4.8, N-CYP-16, N-CYD-06).

verify_device: read-only checks that must hold after changes: HOME resolves, System UI runs, the keyboard
is not disabled, dialer/camera resolve (warnings only), every change droidclean applied is still in place
(it survived the reboot), and which processes crashed since boot (`logcat -b crash -d`, read only: never
`logcat -c`, CLAUDE.md rule 13; only process names are returned, never the stack text).

reboot_verified: the orchestrated, bounded reboot (idea from cleanyourphone tools/reboot.py, MIT;
reimplemented): `sync`, `adb reboot`, wait until the phone really goes away (else: it did not reboot),
wait for `sys.boot_completed=1` within a time limit, check it is the SAME phone (device_key), wait a bit
for the first unlock (Direct Boot until then), then verify_device. Each outcome has a message and a next
step. Waiting uses get-state directly, not Adb.run, so the expected disconnection does not trip the
sticky DeviceLost (N-ADC-07).
"""
from __future__ import annotations

import re
import time
from datetime import datetime

from .adb import Adb, AdbError, _run, _text
from .actions import health_checks, is_disabled, is_suspended
from .device import device_key, probe
from .guards import Refused, check_writable
from .journal import Journal

SETTLE_S = 15.0
OUTCOMES = {
    "ok": "Reiniciado y todo en su sitio.",
    "problems": "Reiniciado, pero algo no va bien: mira «verify» (problems o changes_not_in_place: cambios nuestros que ya no están puestos).",
    "waiting_unlock": "Reiniciado; falta el primer desbloqueo. Pide a la persona que desbloquee y llama a device_verify.",
    "not_down": "El móvil no llegó a apagarse: puede que el fabricante bloquee el reinicio por adb. Reinícialo a mano.",
    "no_boot": "No terminó de arrancar en el tiempo previsto. Mira la pantalla del móvil; no desenchufes.",
    "other_device": "El que ha vuelto no es el mismo móvil (clave distinta): no se sigue.",
}


def _crashes(adb: Adb) -> list[str]:
    out = adb.shell("logcat -b crash -d -t 300", timeout=30)
    procs = re.findall(r"Process: ([A-Za-z][\w.:]*)", out) + re.findall(r"Cmdline: (\S+)", out)
    return sorted(set(procs))


def verify_device(adb: Adb) -> dict:
    """Read-only checks after changes or a reboot (F-4.8). Needs the phone unlocked for some checks."""
    p = probe(adb)
    ime = p.ime.split("/")[0] if "/" in p.ime else ""
    problems = health_checks(adb, ime)
    warnings = []
    if not ime or p.ime.strip() == "null":
        problems.append("no hay ningún teclado elegido: no se podrá escribir (Ajustes › Teclado, o restore)")
    for label, intent in (("marcador (llamadas)", "-a android.intent.action.DIAL"),
                          ("cámara", "-a android.media.action.IMAGE_CAPTURE"),
                          # android-adb-debloat (coverage audit B): an SMS and a web link must still open something
                          ("los SMS", "-a android.intent.action.SENDTO -d smsto:600000000"),
                          ("los enlaces web", "-a android.intent.action.VIEW -d http://example.com")):
        if "/" not in adb.shell(f"cmd package resolve-activity --brief {intent}"):
            warnings.append(f"Nada abre {label}: comprueba que no se haya desactivado (en tablets sin teléfono es normal).")
    journal = Journal(p.device_key)
    lost_changes = []
    for e in journal.entries(None, {"applied"}):
        if e["action"] not in ("disable", "suspend"):
            continue
        still = is_disabled(adb, e["package"], e["user"]) if e["action"] == "disable" else is_suspended(adb, e["package"], e["user"])
        if not still:
            lost_changes.append({"package": e["package"], "action": e["action"], "entry": e["id"]})
    if lost_changes:
        warnings.append("Algunos cambios ya no están aplicados (el sistema los revirtió o se hicieron a mano).")
    uptime = adb.shell("cat /proc/uptime").split()
    return {"ok": not problems, "problems": problems, "warnings": warnings, "locked": p.locked,
            "uptime_s": float(uptime[0]) if uptime and re.fullmatch(r"[\d.]+", uptime[0]) else None,
            "changes_checked": sum(1 for e in journal.entries(None, {"applied"}) if e["action"] in ("disable", "suspend")), "changes_not_in_place": lost_changes,
            "crashed_since_boot": _crashes(adb),
            "note": "Pide a la persona que pruebe llamadas, SMS, cámara, Wi-Fi, datos y teclado."}


def _state(adb: Adb) -> str:
    try:
        return _text(_run(adb.adb + ["-s", adb.serial, "get-state"], 10).stdout).strip()
    except AdbError:
        return ""


def _boot_completed(adb: Adb) -> bool:
    try:
        proc = _run(adb.adb + ["-s", adb.serial, "shell", "getprop sys.boot_completed"], 10)
    except AdbError:
        return False
    return proc.returncode == 0 and _text(proc.stdout).strip() == "1"


def reboot_verified(adb: Adb, confirm: bool = False, down_timeout: float = 60, boot_timeout: float = 240,
                    unlock_wait: float = 60, poll: float = 2.0) -> dict:
    """Reboot and verify (N-CYP-16). Requires the person's OK (confirm=true): it closes every app."""
    if not confirm:
        raise Refused("Reiniciar cierra todas las apps: pide permiso a la persona (confirm=true).")
    p = probe(adb)
    check_writable(p)
    key = p.device_key
    last = max((datetime.fromisoformat(e.get("updated") or e["ts"]) for e in Journal(key).entries()), default=None)
    fresh = SETTLE_S - (datetime.now() - last).total_seconds() if last else 0     # N-CYP-16: Android writes package states to
    time.sleep(min(max(fresh, 0), SETTLE_S))                                      # disk a few seconds later; `sync` is not enough
    t0 = time.monotonic()
    adb.shell("sync")
    try:
        adb.raw("reboot", timeout=30)              # raw: never retried (a retry would reboot twice)
    except AdbError:
        pass                                       # the link may close mid-command; the wait below decides
    deadline = time.monotonic() + down_timeout
    while _state(adb) == "device":
        if time.monotonic() > deadline:
            return {"outcome": "not_down", "message": OUTCOMES["not_down"]}
        time.sleep(poll)
    deadline = time.monotonic() + boot_timeout
    while not (_state(adb) == "device" and _boot_completed(adb)):
        if time.monotonic() > deadline:
            return {"outcome": "no_boot", "message": OUTCOMES["no_boot"], "waited_s": round(time.monotonic() - t0)}
        time.sleep(poll)
    adb.lost = None
    if device_key(adb.getprop("ro.serialno"), adb.serial) != key:
        return {"outcome": "other_device", "message": OUTCOMES["other_device"]}
    boot_s = round(time.monotonic() - t0, 1)
    deadline = time.monotonic() + unlock_wait
    while probe(adb).locked:
        if time.monotonic() > deadline:
            return {"outcome": "waiting_unlock", "message": OUTCOMES["waiting_unlock"], "boot_s": boot_s}
        time.sleep(poll)
    v = verify_device(adb)
    outcome = "ok" if v["ok"] and not v["changes_not_in_place"] else "problems"
    return {"outcome": outcome, "message": OUTCOMES[outcome], "boot_s": boot_s, "verify": v}
