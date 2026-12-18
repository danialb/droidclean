"""«Plugged in but invisible»: ask the PC's operating system (read-only) what USB phone it sees when
`adb devices` is empty (N-CYP-18, N-ADC-16, F-0.14).

Logic copied from cleanyourphone tools/connect.py `diagnose_windows/macos/linux` (MIT). Vendor IDs: cleanyourphone
(MIT) plus facts from android-ad-cleaner tool/diagnostics.py `USB_VENDORS` (no licence: rewritten), and its
observation that adb on Windows only enumerates interfaces registered with the GUID of android_winusb.inf.
This module runs the OS's own listing commands with fixed arguments (no adb, nothing from the person or the phone),
and never prints USB serial numbers (they are cut from the hardware id).
"""
from __future__ import annotations

import glob
import json
import os
import platform
import re
import subprocess
from pathlib import Path

VENDORS = {
    "18d1": "Google", "04e8": "Samsung", "2717": "Xiaomi", "2a70": "OnePlus", "22b8": "Motorola",
    "22d9": "OPPO / realme / OnePlus", "12d1": "Huawei", "339b": "Honor", "0fce": "Sony", "1004": "LG",
    "0bb4": "HTC", "2d95": "vivo / iQOO", "29a9": "Nothing", "2a45": "Meizu", "19d2": "ZTE / nubia",
    "0b05": "Asus", "17ef": "Lenovo", "05c6": "Qualcomm (genérico)", "0e8d": "MediaTek (genérico)",
}
ADB_INTERFACE_GUID = "f72fe0d4-cbcb-407d-8814-9ed673d0dd6b"
WINDOWS_QUERY = (
    "Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\\\VID_' } | ForEach-Object { "
    "$g = (Get-ItemProperty -ErrorAction SilentlyContinue -Path ('HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\' + "
    "$_.InstanceId + '\\Device Parameters')); [pscustomobject]@{Class=$_.Class; FriendlyName=$_.FriendlyName; "
    "InstanceId=$_.InstanceId; ConfigManagerErrorCode=$_.ConfigManagerErrorCode; "
    "Guids=@($g.DeviceInterfaceGUIDs) + @($g.DeviceInterfaceGUID)} } | ConvertTo-Json -Depth 3")
NON_PHONE_WPD = ("card reader", "sd card", "memory card", "camera", "printer", "scanner", "webcam", "reader")
HINTS = {
    "usb_driver_missing": "Windows ve el móvil pero le falta el driver ADB: instala el driver del fabricante "
                          "(Samsung: «Samsung Android USB Driver») o el «Google USB Driver» y vuelve a enchufar.",
    "usb_wrong_guid": "El driver del fabricante no registra la interfaz que busca adb: instala el «Google USB Driver» "
                      "para ese dispositivo desde el Administrador de dispositivos.",
    "usb_debugging_off": "Windows ve el móvil solo como almacenamiento: activa la Depuración USB en Opciones de "
                         "desarrollador y acepta «¿Permitir depuración USB?» en el móvil.",
    "usb_not_seen": "El PC no ve ningún móvil por USB: prueba otro cable (muchos solo cargan) y otro puerto, directo "
                    "al PC.",
    "usb_several": "Hay varios móviles enchufados: deja solo uno.",
}
BRAND_NOTES = {
    "Huawei": "En Opciones de desarrollador activa también «Permitir depuración ADB en modo solo carga». HarmonyOS NEXT "
              "(5.0+) no tiene adb.",
    "Honor": "En Opciones de desarrollador activa también «Permitir depuración ADB en modo solo carga».",
    "Xiaomi": "Para tocar la pantalla y cambiar ajustes hace falta además «Depuración USB (ajustes de seguridad)».",
    "Samsung": "Instala el «Samsung Android USB Driver» si Windows no lo reconoce.",
}


def _vid(instance_id: str) -> str:
    m = re.search(r"VID_([0-9A-Fa-f]{4})", instance_id or "")
    return m.group(1).lower() if m else ""


def _hw(instance_id: str) -> str:
    """USB\\VID_2717&PID_FF48\\SERIAL -> USB\\VID_2717&PID_FF48 (the serial is personal)."""
    return "\\".join((instance_id or "").split("\\")[:2])


def diagnose_windows(pnp_json: str) -> dict:
    try:
        data = json.loads(pnp_json) if (pnp_json or "").strip() else []
    except ValueError:
        return {"code": "usb_not_seen", "devices": []}
    if isinstance(data, dict):
        data = [data]
    entries = [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
    phones = [d for d in entries if _vid(str(d.get("InstanceId") or "")) in VENDORS]
    rows = []
    for d in phones:
        name = str(d.get("FriendlyName") or "")
        guids = [str(g).strip("{}").lower() for g in (d.get("Guids") or []) if g]
        try:
            err = int(d.get("ConfigManagerErrorCode") or 0)
        except (TypeError, ValueError):
            err = 0
        rows.append({"brand": VENDORS[_vid(str(d.get("InstanceId")))], "name": name, "class": str(d.get("Class") or ""),
                     "hardware": _hw(str(d.get("InstanceId"))), "driver_ok": err == 0,
                     "adb_interface": "android" in str(d.get("Class") or "").lower() or "adb" in name.lower(),
                     "adb_guid": ADB_INTERFACE_GUID in guids if guids else None})
    brands = sorted({r["brand"] for r in rows})
    if len(brands) > 1:
        code = "usb_several"
    elif any(r["adb_interface"] and not r["driver_ok"] for r in rows):
        code = "usb_driver_missing"
    elif any(r["adb_interface"] and r["adb_guid"] is False for r in rows):
        code = "usb_wrong_guid"
    elif any(r["adb_interface"] for r in rows):
        code = "usb_adb_present"
    elif any(r["class"].upper() == "WPD" and not any(w in r["name"].lower() for w in NON_PHONE_WPD) for r in rows) or rows:
        code = "usb_debugging_off"
    else:
        code = "usb_not_seen"
    return {"code": code, "devices": rows, "brands": brands}


def diagnose_macos(text: str) -> dict:
    brands = sorted({VENDORS[m.group(1).lower()] for m in re.finditer(r"Vendor ID:\s*0x([0-9a-fA-F]{4})", text or "")
                     if m.group(1).lower() in VENDORS})
    return {"code": "usb_debugging_off" if brands else "usb_not_seen", "brands": brands, "devices": []}


def diagnose_linux(vendor_ids: list[str]) -> dict:
    brands = sorted({VENDORS[v.strip().lower()] for v in vendor_ids if v.strip().lower() in VENDORS})
    return {"code": "usb_debugging_off" if brands else "usb_not_seen", "brands": brands, "devices": []}


def _listing(system: str) -> str:
    try:
        if system == "Windows":
            cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_QUERY]
        elif system == "Darwin":
            cmd = ["system_profiler", "SPUSBDataType"]
        else:
            ids = []
            for name in glob.glob("/sys/bus/usb/devices/*/idVendor"):
                try:
                    ids.append(Path(name).read_text(encoding="ascii", errors="replace").strip())
                except OSError:
                    continue
            return "\n".join(ids)
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                           errors="replace", timeout=25, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def diagnose(listing: str | None = None, system: str | None = None) -> dict:
    """Read-only. `listing` lets tests pass the OS output (DROIDCLEAN_USB_LISTING does the same for the smoke test)."""
    system = system or platform.system()
    text = listing if listing is not None else os.environ.get("DROIDCLEAN_USB_LISTING") or _listing(system)
    out = (diagnose_windows(text) if system == "Windows" else diagnose_macos(text) if system == "Darwin"
           else diagnose_linux(text.split()))
    out["system"] = system
    out["hint"] = HINTS.get(out["code"], "adb ya ve la interfaz: mira device_list (¿pide permiso el móvil?).")
    out["brand_notes"] = [BRAND_NOTES[b] for b in out.get("brands", []) if b in BRAND_NOTES]
    return out
