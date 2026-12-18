"""Private DNS: state and an optional block test (F-2.12, N-CYP-22).

from cleanyourphone tools/adb.py:dns_status and tools/extra.py:dns_check, DNS_PROVIDERS,
valid_hostname (MIT). Read-only. The block test makes the PHONE resolve two names, so it is opt-in.
"""
from __future__ import annotations

import re
import secrets

from ..adb import Adb, AdbError

DNS_PROVIDERS = {
    "adguard": ("dns.adguard-dns.com", "AdGuard DNS: anuncios y rastreadores"),
    "adguard-family": ("family.adguard-dns.com", "AdGuard Family: anuncios, rastreadores y webs para adultos"),
    "controld": ("p2.freedns.controld.com", "Control D gratis: anuncios y rastreadores"),
    "mullvad": ("adblock.dns.mullvad.net", "Mullvad DNS: anuncios y rastreadores"),
    "quad9": ("dns.quad9.net", "Quad9: solo malware y phishing, NO quita anuncios (para quien solo quiere seguridad, H-38)"),
}
BLOCKED_IPS = {"0.0.0.0", "::", "127.0.0.1", "::1"}
NXDOMAIN_MARKERS = ("unknown host", "bad address", "name or service not known", "no address associated", "cannot resolve")


def valid_hostname(hostname: str) -> bool:
    hostname = (hostname or "").strip()
    if not hostname or ".." in hostname or len(hostname) > 253:
        return False
    if any(not label or len(label) > 63 for label in hostname.split(".")):
        return False
    return bool(re.match(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$", hostname))


def dns_status(adb: Adb) -> dict:
    mode = adb.shell("settings get global private_dns_mode").strip()
    spec = adb.shell("settings get global private_dns_specifier").strip()
    for value in (mode, spec):
        low = value.lower()
        if low.startswith("error") or "permission denial" in low or "can't find service" in low:
            raise AdbError(f"cannot read Private DNS state: {value}")
    if not mode or mode == "null":
        mode = "opportunistic"   # Android's default ("Automático")
    if mode not in ("off", "opportunistic", "hostname"):
        raise AdbError(f"unexpected Private DNS mode: {mode!r}")
    spec = "" if spec == "null" else spec
    known = next((k for k, (h, _) in DNS_PROVIDERS.items() if h == spec), None)
    label = {"off": "desactivado", "opportunistic": "automático (el de la red)", "hostname": f"fijo: {spec}"}[mode]
    return {"mode": mode, "specifier": spec, "label": label, "known_provider": known,
            "warning": None if mode != "hostname" or known or not spec else
            "DNS privado fijado a un servidor desconocido: ¿lo configuraste tú? Un DNS ajeno puede espiar o redirigir."}


def _resolve(adb: Adb, host: str) -> dict:
    if not valid_hostname(host):
        raise AdbError(f"bad hostname {host!r}")
    res = adb.run("shell", f"ping -c 1 -W 3 {host}", timeout=20)
    text = (res.stdout + "\n" + res.stderr).strip()
    m = re.search(r"PING \S+ \(([^)]+)\)", text)
    ip = m.group(1) if m else ""
    low = text.lower()
    if ip in BLOCKED_IPS:
        state = "blocked"
    elif any(k in low for k in NXDOMAIN_MARKERS):
        state = "nxdomain"
    else:
        state = "ok" if ip else "unknown"
    return {"ip": ip, "state": state, "replied": res.returncode == 0}


def dns_check(adb: Adb) -> dict:
    """A fresh random subdomain of an ad network (beats the resolver cache) + a control domain."""
    ad_domain = f"dc-{secrets.token_hex(4)}.adnxs.com"
    ad, control = _resolve(adb, ad_domain), _resolve(adb, "wikipedia.org")
    online = control["state"] == "ok" and control["ip"] not in BLOCKED_IPS
    blocked = None if not online else True if ad["state"] in ("blocked", "nxdomain") else False if ad["state"] == "ok" else None
    return {"ad_domain": ad_domain, "ad_state": ad["state"], "ads_blocked": blocked, "online": online,
            "control_state": control["state"]}


def dns_scan(adb: Adb, test_block: bool = False) -> dict:
    out = {"status": dns_status(adb), "presets": {k: {"host": h, "what": w} for k, (h, w) in DNS_PROVIDERS.items()},
           "note": "Un DNS que bloquea anuncios no quita los de YouTube ni los de dentro de muchas apps."}
    if test_block:
        out["block_test"] = dns_check(adb)
    return out
