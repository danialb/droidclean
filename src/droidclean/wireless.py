"""Wireless debugging (Android 11+): pair with a QR code or a pairing code, connect, disconnect (F-0.12,
N-CYP-04, N-CYP-18). Copied and adapted from cleanyourphone tools/connect.py and tools/qr.py (MIT); the QR encoder
is Project Nayuki's (MIT, `_vendor/qrcodegen.py`, unchanged).

Safety:
- the pairing secret is generated here (`secrets`), lives only in this process's memory and inside the QR page,
  which is written to the PC state folder and DELETED when pairing ends or expires (5 min); it is never returned to
  the model, logged or put in a report;
- only private / link-local addresses are accepted (the phone is on the same Wi-Fi), never a public IP;
- a Wi-Fi connection never identifies a phone by `IP:port` (device.device_key, UnknownDevice);
- droidclean never switches wireless debugging ON by itself: the person does it on the phone. lock_down switches it
  off at the end (F-4.18).
"""
from __future__ import annotations

import ipaddress
import secrets
import string
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .adb import ADDRESS_RE, AdbError, InvalidArgument, host_run, list_devices, platform_tools_version
from .guards import Refused

MIN_WIFI_ADB = (31, 0, 0)
PAIRING_SERVICE = "_adb-tls-pairing._tcp"
CONNECT_SERVICE = "_adb-tls-connect._tcp"
_ALPHABET = string.ascii_letters + string.digits
_FORBIDDEN = set(';:\\,"')
PENDING: dict[str, dict] = {}          # name -> {"password", "page", "expires"}: memory only
STEPS = ("En el móvil: Ajustes > Opciones de desarrollador > Depuración inalámbrica (activarla) > "
         "«Vincular dispositivo con código QR», y escanear el código de la página. El móvil y el PC tienen que estar "
         "en la misma red Wi-Fi.")


@dataclass(frozen=True)
class MdnsEntry:
    name: str
    service: str
    host: str
    port: int


def parse_mdns(text: str) -> list[MdnsEntry]:
    """`adb mdns services`; malformed lines are skipped (cleanyourphone connect.py parse_mdns, MIT)."""
    found = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) != 3 or not parts[1].startswith("_"):
            continue
        name, service, address = parts
        host, sep, port = address.rpartition(":")
        if not sep or not host or not port.isdigit():
            continue
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        found.append(MdnsEntry(name, service.rstrip("."), host, int(port)))
    return found


def private_address(host_port: str) -> str:
    """Accept only `IP:port` on the local network (RFC 1918, link-local, ULA)."""
    if not ADDRESS_RE.match(host_port or ""):
        raise InvalidArgument("dirección no válida: tiene que ser IP:puerto, como sale en el móvil")
    host, _, port = host_port.rpartition(":")
    ip = ipaddress.ip_address(host.strip("[]").split("%")[0])
    if not (ip.is_private or ip.is_link_local) or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise Refused("Solo se conecta a un móvil de la red local (dirección privada), nunca a una dirección de Internet.")
    if not 1 <= int(port) <= 65535:
        raise InvalidArgument("puerto no válido")
    return host_port


def _address(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def new_pairing_secret() -> tuple[str, str]:
    """(service name, password) for `adb pair` (cleanyourphone qr.py, MIT)."""
    name = "dc-" + "".join(secrets.choice(_ALPHABET) for _ in range(8))
    password = "".join(secrets.choice(_ALPHABET) for _ in range(10))
    return name, password


def pairing_payload(name: str, password: str) -> str:
    for label, value in (("name", name), ("password", password)):
        if not value or _FORBIDDEN & set(value):
            raise ValueError(f"invalid pairing {label}")
    return f"WIFI:T:ADB;S:{name};P:{password};;"


def qr_svg(text: str, scale: int = 8, border: int = 4) -> str:
    from ._vendor import qrcodegen
    code = qrcodegen.QrCode.encode_text(text, qrcodegen.QrCode.Ecc.MEDIUM)
    size = code.get_size()
    total = size + 2 * border
    cells = [f"M{x + border} {y + border}h1v1h-1z" for y in range(size) for x in range(size) if code.get_module(x, y)]
    px = total * scale
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{px}" height="{px}" viewBox="0 0 {total} {total}" '
            f'shape-rendering="crispEdges"><rect width="{total}" height="{total}" fill="#fff"/>'
            f'<path d="{" ".join(cells)}" fill="#000"/></svg>')


def _page_dir() -> Path:
    from .state import root
    d = root() / "wifi"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _check_tools() -> None:
    v = platform_tools_version()
    if v is not None and v < MIN_WIFI_ADB:
        raise Refused(f"Este adb es {'.'.join(map(str, v))}: el emparejamiento por Wi-Fi necesita Platform-Tools 31.0.0 o más.")


def _forget(name: str) -> None:
    info = PENDING.pop(name, None)
    if info:
        try:
            Path(info["page"]).unlink(missing_ok=True)
        except OSError:
            pass


def _expire() -> None:
    for name, info in list(PENDING.items()):
        if info["expires"] < datetime.now():
            _forget(name)


def qr_start() -> dict:
    """Step 1: create a one-time pairing secret and a local page with its QR. Returns the page path, never the secret."""
    _check_tools()
    _expire()
    res = host_run(["mdns", "check"])
    if res.returncode != 0 or "unavailable" in (res.stdout + res.stderr).lower():
        raise Refused("El adb de este PC no puede buscar móviles en la red (mDNS): usa el emparejamiento por código "
                      "o el cable USB.")
    name, password = new_pairing_secret()
    svg = qr_svg(pairing_payload(name, password))
    page = _page_dir() / f"vincular-{name}.html"
    page.write_text(
        "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>Vincular el móvil con droidclean</title><style>body{font-family:sans-serif;text-align:center;"
        "background:#fff;color:#000;margin:2em}</style></head><body><h1>Vincular el móvil</h1>"
        f"<p>{STEPS}</p>{svg}<p>Este código sirve una sola vez y caduca en 5 minutos. La página se borra sola.</p>"
        "</body></html>", encoding="utf-8")
    PENDING[name] = {"password": password, "page": str(page), "expires": datetime.now() + timedelta(minutes=5)}
    return {"pairing": name, "page": str(page), "steps": STEPS, "expires_in_s": 300,
            "next": "Que la persona abra la página en el navegador del PC y escanee el QR; luego wifi_pair_wait."}


def qr_wait(name: str, timeout: float = 90, sleep=None, clock=None) -> dict:
    """Step 2: wait for the phone to advertise our pairing service, pair, then connect. The page is deleted."""
    sleep, clock = sleep or time.sleep, clock or time.monotonic
    _expire()
    info = PENDING.get(name)
    if not info:
        raise Refused("Ese emparejamiento no existe o caducó: empieza otra vez con wifi_pair_qr.")
    end = clock() + min(max(timeout, 5), 300)
    try:
        while clock() < end:
            entry = next((e for e in parse_mdns(host_run(["mdns", "services"]).stdout)
                          if e.service == PAIRING_SERVICE and e.name == name), None)
            if entry:
                return _pair_and_connect(entry.host, entry.port, info["password"], sleep, clock)
            sleep(1.5)
        return {"connected": False, "reason": "el móvil no apareció: ¿escaneó el QR? ¿misma red Wi-Fi?"}
    finally:
        _forget(name)


def _pair_and_connect(host: str, port: int, secret: str, sleep, clock) -> dict:
    res = host_run(["pair", _address(host, port), secret])
    if "Successfully paired" not in res.stdout + res.stderr:
        return {"connected": False, "paired": False, "reason": "el emparejamiento falló (código caducado o equivocado)"}
    end = clock() + 20
    while clock() < end:
        for e in parse_mdns(host_run(["mdns", "services"]).stdout):
            if e.service == CONNECT_SERVICE and e.host == host:
                return connect(_address(e.host, e.port), paired=True)
        sleep(1.5)
    return {"connected": False, "paired": True,
            "reason": "emparejado, pero no anunció la conexión: pide a la persona la «Dirección IP y puerto» de la "
                      "pantalla de Depuración inalámbrica y usa wifi_connect"}


def pair_code(host_port: str, code: str) -> dict:
    """Pairing with the 6-digit code shown on «Vincular dispositivo con código de vinculación»."""
    _check_tools()
    private_address(host_port)
    if not (code or "").isdigit() or len(code) != 6:
        raise InvalidArgument("el código de vinculación tiene 6 cifras")
    res = host_run(["pair", host_port, code])
    if "Successfully paired" not in res.stdout + res.stderr:
        return {"paired": False, "reason": "no se pudo emparejar: comprueba el código y que no haya caducado"}
    return {"paired": True, "next": "Ahora wifi_connect con la «Dirección IP y puerto» de la pantalla principal de "
                                    "Depuración inalámbrica (es otro puerto)."}


def connect(host_port: str, paired: bool = False) -> dict:
    private_address(host_port)
    res = host_run(["connect", host_port])
    text = res.stdout + res.stderr
    ok = "connected to" in text and "failed" not in text.lower()
    row = next((d for d in list_devices() if d.serial == host_port), None)
    out = {"connected": bool(ok and row and row.state == "device"), "serial": host_port, "paired": paired,
           "state": row.state if row else None}
    if out["connected"]:
        from .adb import Adb
        from .device import device_key, UnknownDevice
        a = Adb(host_port)
        try:
            out["device_key"] = device_key(a.getprop("ro.serialno"), host_port, a.getprop("ro.boot.serialno"))
        except UnknownDevice as exc:
            out["identity"] = str(exc)
        out["model"] = row.props.get("model", "")
    elif row and row.state == "unauthorized":
        out["reason"] = "el móvil pide permiso: que la persona pulse «Permitir» en la pantalla"
    else:
        out["reason"] = "no conectó: ¿sigue activa la Depuración inalámbrica? ¿misma red Wi-Fi?"
    return out


def disconnect(host_port: str) -> dict:
    private_address(host_port)
    host_run(["disconnect", host_port])
    return {"disconnected": host_port not in {d.serial for d in list_devices()}}


def transports() -> list[dict]:
    """Every row of `adb devices -l` with its transport; an mDNS row and an IP:port row of the same model are the
    same phone (cleanyourphone connect.py online_phones, MIT)."""
    from .device import is_network_serial
    rows = list_devices()
    ip_models = {d.props.get("model") for d in rows if d.state == "device" and is_network_serial(d.serial)
                 and "._tcp" not in d.serial}
    out = []
    for d in rows:
        if "._adb-tls-connect" in d.serial and d.props.get("model") in ip_models:
            continue
        out.append({"serial": d.serial, "state": d.state, "model": d.props.get("model", ""),
                    "transport": "wifi" if is_network_serial(d.serial) else "usb"})
    return out


def failure_hint(exc: AdbError) -> str:
    return getattr(exc, "hint", "") or "Revisa que el móvil y el PC estén en la misma red Wi-Fi."
