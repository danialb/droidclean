"""Protection guards (F-1.9…1.12, F-3.3). The core refuses; there is no override flag (D-03).

Phase 1 implements the static protected list. Role/IME/managed guards (F-3.4, F-3.5) come in phase 2.
"""
from __future__ import annotations

import fnmatch
import json
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent.parent / "data"


@lru_cache(maxsize=1)
def protected_data() -> dict:
    return json.loads((DATA / "protected.json").read_text(encoding="utf-8"))


def protection_reason(package: str, extra_protected: dict[str, str] | None = None) -> str | None:
    """Why `package` must never be touched, or None. `extra_protected` = live roles of this phone."""
    if extra_protected and package in extra_protected:
        return extra_protected[package]
    d = protected_data()
    if package in d["exact"]:
        return d["exact"][package]["reason"]
    for prefix in d.get("financial_prefixes", []):
        if package.startswith(prefix):
            return "App bancaria o de pagos: nunca se toca"
    if any(fnmatch.fnmatchcase(package, e["glob"]) for e in d.get("exceptions", [])):
        return None  # documented exception to a broad rule (N-UAD-09)
    for prefix, row in d["prefixes"].items():
        if package.startswith(prefix):
            return row["reason"]
    for suffix, row in d["suffixes"].items():
        if package.endswith(suffix):
            return row["reason"]
    for row in d["patterns"]:
        if fnmatch.fnmatchcase(package, row["glob"]):
            return row["reason"]
    low = package.lower()
    for word, why in d["keywords"].items():
        if any(part == word or part.startswith(word) or part.endswith(word) for part in low.split(".")):
            return why
    return None


@lru_cache(maxsize=1)
def care_apps() -> dict[str, dict]:
    """Screen readers, find-my-phone and SOS apps (N-UAD-11, lote 10): never proposed, see data/care_apps.json."""
    return json.loads((DATA / "care_apps.json").read_text(encoding="utf-8"))["entries"]


def assistive_protection(accessibility: list[str]) -> dict[str, str]:
    """Known accessibility apps whose service is ON on this phone, and the voices they speak with. Only the known
    list: adware also switches its own accessibility service on, and that one must stay removable."""
    care = care_apps()
    out = {p: f"«{care[p]['name']}» está en uso ahora: {care[p]['loses']} Si no se usa, la persona la apaga en "
              "Ajustes › Accesibilidad." for p in accessibility if care.get(p, {}).get("kind") == "accessibility"}
    if out:
        out |= {p: f"{e['loses']} Hay un servicio de accesibilidad encendido." for p, e in care.items() if e["kind"] == "voice"}
    return out


def role_protection(roles: dict[str, list[str]], ime: str) -> dict[str, str]:
    """Packages protected on THIS phone because they hold a role or are the keyboard."""
    out = {}
    for role, pkgs in roles.items():
        for p in pkgs:
            out[p] = f"Tiene el rol {role} en este móvil"
    if ime and "/" in ime:
        out[ime.split("/")[0]] = "Es el teclado activo en este móvil"
    return out


class Refused(RuntimeError):
    """The core refuses to change the phone. `reason` is shown to the person as is."""


def check_writable(probe) -> None:
    """Fail closed before ANY change (F-3.4, cleanyourphone guard_writable adapted, MIT):
    managed phone, TV/watch/car, SDK < 23 or unknown, locked screen, beta build without confirmation.
    Extra users (private space, clone profile, Secure Folder, Dual apps) do NOT block: we act only on
    the chosen user (INFORME-cleanyourphone risk notes)."""
    if probe.managed.get("device_owner") or probe.managed.get("profile_owner"):
        raise Refused("El móvil está gestionado por una empresa o centro (Device/Profile Owner): solo diagnóstico.")
    if probe.form_factor in ("tv", "watch", "auto"):
        raise Refused(f"Este dispositivo es {probe.form_factor}: droidclean solo cambia móviles y tablets.")
    if probe.sdk < 23:
        raise Refused(f"Android con SDK {probe.sdk or 'desconocido'}: demasiado antiguo o ilegible para cambiarlo con seguridad.")
    if probe.locked:
        raise Refused("La pantalla está bloqueada: desbloquea el móvil y vuelve a intentarlo.")


def check_essentials(probe) -> None:
    """Refuse to CHANGE more when the phone already lacks an essential app (cleanyourphone `missing_roles`, MIT
    idea; coverage audit B, 18 dic): no Home, no keyboard, or (with telephony) no dialer or SMS app. Undo never
    goes through here (restore can be what brings the missing app back)."""
    missing = []
    if not probe.roles.get("HOME"):
        missing.append("pantalla de inicio")
    if not (probe.ime or "").strip() or probe.ime.strip() == "null":
        missing.append("teclado")
    if probe.telephony:
        if not probe.roles.get("DIALER"):
            missing.append("app de llamadas")
        if not probe.roles.get("SMS"):
            missing.append("app de SMS")
    if missing:
        raise Refused("El móvil no tiene " + ", ".join(missing) + " por defecto (o no se pudo leer): antes de cambiar nada "
                      "hay que elegirla en Ajustes › Aplicaciones predeterminadas, o deshacer con `restore`.")


def _required_path(device_key: str):
    from .state import device_dir
    return device_dir(device_key) / "system_required.json"


def device_required(device_key: str) -> dict[str, str]:
    """Packages THIS phone refused to disable as «required» (Android 17, H-37), remembered on the PC."""
    from .state import read_json
    return read_json(_required_path(device_key), {})


def remember_required(device_key: str, package: str, reason: str) -> None:
    from .state import write_json
    data = device_required(device_key)
    data[package] = reason
    write_json(_required_path(device_key), data)


def live_protection(probe) -> dict[str, str]:
    """Role holders and keyboard of THIS phone, re-read before every batch (F-3.5), plus the packages this
    phone has declared «required» (H-37) and the accessibility apps in use (N-UAD-11)."""
    return {**device_required(probe.device_key), **assistive_protection(probe.accessibility),
            **({probe.webview: "Dibuja las páginas web dentro de las demás apps en este móvil (WebView)"} if probe.webview else {}),
            **role_protection(probe.roles, probe.ime)}
