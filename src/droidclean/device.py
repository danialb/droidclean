"""Read-only facts about the connected phone (docs/FUNCIONES-A-REUTILIZAR.md layer 0, F-0.9/0.11/0.13, F-2.7/2.8).

Capabilities by SDK follow docs/VERSIONES-ANDROID.md (Android 10-17 = SDK 29-37, full since 18 dic: D-26).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

from .adb import Adb, DeviceNotReady

SUPPORTED_SDK = range(29, 38)      # Android 10..17: full support (10-11 added for budget phones, D-26)
BEST_EFFORT_SDK = range(23, 29)    # Android 6..9: best effort
ANDROID_BY_SDK = {23: "6", 24: "7", 25: "7.1", 26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11",
                  31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17"}

PROPS = {
    "brand": "ro.product.brand",
    "manufacturer": "ro.product.manufacturer",
    "model": "ro.product.model",
    "device": "ro.product.device",
    "release": "ro.build.version.release",
    "sdk": "ro.build.version.sdk",
    "codename": "ro.build.version.codename",
    "fingerprint": "ro.build.fingerprint",
    "display_id": "ro.build.display.id",
    "security_patch": "ro.build.version.security_patch",
    "characteristics": "ro.build.characteristics",
    "abi": "ro.product.cpu.abi",
    "miui": "ro.miui.ui.version.name",
    "hyperos": "ro.mi.os.version.name",
    "coloros": "ro.build.version.oplusrom",
    "opporom": "ro.build.version.opporom",          # ColorOS / Realme UI before the 2021 OPlus rename (Android 10-11)
    "realmeui": "ro.build.version.realmeui",
    "originos": "ro.vivo.os.version",
    "vivo_display": "ro.vivo.os.build.display.id",     # lote 9: «Funtouch OS_…» vs «OriginOS …» (ad-cleaner)
    "mi_incremental": "ro.mi.os.version.incremental",
    "oplus_market": "ro.vendor.oplus.market.name",     # OPPO/realme/OnePlus commercial name (verificar)
    "oneui": "ro.build.version.oneui",
    "emui": "ro.build.version.emui",
    "magicos": "ro.build.version.magic",
    "flyme": "ro.build.display.id.flyme",
    "serialno": "ro.serialno",
    "boot_serialno": "ro.boot.serialno",
    "adbinput": "persist.security.adbinput",           # Xiaomi: «USB debugging (Security settings)» (F-0.14)
}

ROLES = ("HOME", "DIALER", "SMS", "BROWSER", "ASSISTANT", "EMERGENCY", "CALL_SCREENING", "NOTES", "WALLET")


@dataclass
class User:
    id: int
    name: str
    flags: str
    running: bool
    kind: str  # "main" | "work" | "private" | "guest" | "secondary" | "unknown"


@dataclass
class Probe:
    serial: str
    device_key: str
    brand: str
    model: str
    rom: str
    sdk: int
    android: str
    support: str            # "full" | "best_effort" | "unsupported"
    is_beta: bool
    form_factor: str        # "phone" | "tablet" | "tv" | "watch" | "auto" | "unknown"
    props: dict[str, str]
    capabilities: list[str]
    users: list[User] = field(default_factory=list)
    roles: dict[str, list[str]] = field(default_factory=dict)
    telephony: bool = True             # android.hardware.telephony: without it no dialer/SMS role is expected
    ime: str = ""
    webview: str = ""                   # the app that draws web pages inside other apps on THIS phone (F-2.11)
    accessibility: list[str] = field(default_factory=list)   # packages with an accessibility service switched ON (N-UAD-11)
    managed: dict[str, bool] = field(default_factory=dict)
    locked: bool | None = None
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def webview_package(dump: str) -> str:
    m = re.search(r"Current WebView package \(name, version\):\s*\(([\w.]+)", dump or "")
    return m.group(1) if m else ""


def accessibility_packages(value: str) -> list[str]:
    """`pkg/cls:pkg/cls` (or «null») -> sorted package names."""
    return sorted({c.split("/")[0].strip() for c in (value or "").strip().split(":") if "/" in c})


GENERIC_SERIALS = {"", "unknown", "0123456789abcdef", "null"}
NETWORK_SERIAL_RE = re.compile(r":\d+$")
# from cleanyourphone tools/adb.py _MDNS_SERIAL_RE (MIT): adb-<serialno>-<random>._adb-tls-connect._tcp
MDNS_SERIAL_RE = re.compile(r"^adb-(?P<serialno>.+)-[A-Za-z0-9]+(?: \(\d+\))?\._adb[A-Za-z-]*\._tcp\.?$")


class UnknownDevice(DeviceNotReady):
    """A Wi-Fi connection whose phone cannot be identified (N-CYP-04): never keyed by IP:port."""


def clean_serialno(value: str) -> str:
    v = (value or "").strip()
    return "" if v.lower() in GENERIC_SERIALS or re.fullmatch(r"0+", v) else v


def is_network_serial(serial: str) -> bool:
    """True for a Wi-Fi transport: `IP:port`, `[IPv6]:port` or an mDNS service name."""
    return bool(NETWORK_SERIAL_RE.search(serial or "")) or "._tcp" in (serial or "")


def mdns_serialno(name: str) -> str:
    m = MDNS_SERIAL_RE.match(name or "")
    return clean_serialno(m.group("serialno")) if m else ""


def device_key(serialno: str, fallback: str, boot_serialno: str = "") -> str:
    """'sn-' + 16 hex of SHA-256 of the phone's serial number: survives USB<->Wi-Fi, never stores the serial
    (cleanyourphone tools/adb.py `_identity`, MIT; N-CYP-04). Order: ro.serialno -> ro.boot.serialno -> the serial
    inside an mDNS name -> the USB serial. Generic serials («unknown», 0123456789abcdef, zeros) do not identify a
    phone; an `IP:port` never does (it can belong to another phone tomorrow): UnknownDevice."""
    base = clean_serialno(serialno) or clean_serialno(boot_serialno) or mdns_serialno(fallback)
    if not base:
        if is_network_serial(fallback):
            raise UnknownDevice("no se puede identificar este móvil por Wi-Fi (no da su número de serie)",
                                hint="Conéctalo una vez por cable USB para identificarlo, o usa el cable.")
        base = clean_serialno(fallback) or (fallback or "").strip()
    return "sn-" + hashlib.sha256(base.encode()).hexdigest()[:16]


def has_device_owner(policy: str) -> bool:
    """`dumpsys device_policy` of a managed phone has «Device Owner:»; every Android 16 phone, managed or not, has
    «Device Owner Type: -1» (seen on the emulator, I-29), which must not count."""
    return bool(re.search(r"Device Owner(?! Type)", policy))


def rom_family(p: dict[str, str]) -> str:
    if p.get("hyperos"):
        return "HyperOS"
    if p.get("miui"):
        return "MIUI"
    if p.get("realmeui"):
        return "Realme UI"
    if p.get("coloros") or p.get("opporom"):
        return "ColorOS"
    if "funtouch" in (p.get("vivo_display") or "").lower():
        return "Funtouch OS"
    if p.get("originos") or "originos" in (p.get("vivo_display") or "").lower():
        return "OriginOS"
    if p.get("oneui"):
        return "One UI"
    if p.get("magicos"):
        return "MagicOS"
    if p.get("emui"):
        return "EMUI"
    if p.get("flyme"):
        return "Flyme"
    brand = (p.get("brand") or "").lower()
    if brand in ("google",):
        return "Pixel"
    maker = (p.get("manufacturer") or "").lower()
    for key in (brand, maker):          # I-21: by brand/manufacturer only (skin props unconfirmed, «verificar»)
        if key in BRAND_SKINS:
            return BRAND_SKINS[key]
    if brand in LOWCOST_BRANDS or maker in LOWCOST_BRANDS:
        return "AOSP-like (gama baja)"
    return "AOSP-like"


# I-21 (docs/informes/INFORME-MARCAS.md): skin by ro.product.brand / ro.product.manufacturer, lower-case.
BRAND_SKINS = {
    "motorola": "Motorola (Hello UI)", "sony": "Xperia", "nokia": "Nokia/HMD", "hmd": "Nokia/HMD", "hmd global": "Nokia/HMD",
    "asus": "ZenUI", "zte": "MiFavor", "nubia": "nubia UI", "lenovo": "ZUI", "tcl": "TCL UI", "alcatel": "TCL UI",
    "nothing": "Nothing OS", "fairphone": "Fairphone OS", "lge": "LG UX", "lg": "LG UX",
    "tecno": "HiOS", "infinix": "XOS", "itel": "itel OS",
}
LOWCOST_BRANDS = {"ulefone", "rugone", "doogee", "oukitel", "blackview", "umidigi", "cubot", "blu", "gionee", "wiko",
                  "unihertz", "leagoo", "zopo", "uhans", "homtom", "vertex", "allview", "dcode", "gigaset", "lava"}
# Brands with documented factory-firmware malware (Triada, xHelper, Adups, Keenadu, Midnight Mimosa, Cosiloon):
# disabling packages by ADB does not remove firmware malware, so the person is told so (INFORME-MARCAS §12-13).
FIRMWARE_RISK = {"tecno", "infinix", "itel", "ulefone", "doogee", "cubot", "blu", "gionee", "leagoo", "zopo", "uhans",
                 "homtom", "vertex", "allview", "dcode", "gigaset", "lava"}


def firmware_warning(p: dict[str, str]) -> str:
    keys = {(p.get("brand") or "").lower(), (p.get("manufacturer") or "").lower()}
    if keys & FIRMWARE_RISK:
        return ("Esta marca ha tenido modelos con malware dentro del sistema de fábrica (Triada, Adups, Keenadu…). "
                "Desactivar apps por ADB no lo quita: si los escaneos ven señales, la solución es instalar el "
                "sistema oficial del fabricante o cambiar de móvil (INFORME-MARCAS).")
    return ""


def capabilities_for(sdk: int) -> list[str]:
    """Static capabilities by SDK (docs/VERSIONES-ANDROID.md §1). Probe before use in actions."""
    caps = []
    if sdk >= 23:
        caps += ["disable_user", "uninstall_keep_user", "install_existing", "appops", "standby_bucket"]
    if sdk >= 24:
        caps.append("suspend")
    if sdk >= 31:
        caps += ["mic_camera_indicators", "app_hibernation", "untrusted_touch_block"]
    if sdk >= 33:
        caps += ["notif_permission", "restricted_settings"]
    if sdk >= 34:
        caps += ["cmd_role_holders", "role_emergency", "full_screen_intent_limited", "min_target_sdk_23"]
    if sdk >= 35:
        caps += ["private_space"]
    if sdk >= 36:
        caps += ["advanced_protection"]
    if sdk >= 37:
        caps += ["sms_otp_delay"]
    return caps


_USER_RE = re.compile(r"UserInfo\{(\d+):([^:}]*):([0-9a-fA-F]+)\}( running)?")


def parse_users(text: str) -> list[User]:
    users = []
    for m in _USER_RE.finditer(text):
        uid, name, flags, running = int(m.group(1)), m.group(2), m.group(3), bool(m.group(4))
        lname = name.lower()
        f = int(flags, 16)
        if uid == 0:
            kind = "main"
        elif "private" in lname:
            kind = "private"
        elif f & 0x20 or "work" in lname:          # FLAG_MANAGED_PROFILE
            kind = "work"
        elif f & 0x4:                               # FLAG_GUEST
            kind = "guest"
        else:
            kind = "secondary"
        users.append(User(uid, name, flags, running, kind))
    return users


def _form_factor(characteristics: str, features: str) -> str:
    c = characteristics.lower()
    if "tv" in c or "android.software.leanback" in features:
        return "tv"
    if "watch" in c or "android.hardware.type.watch" in features:
        return "watch"
    if "automotive" in features:
        return "auto"
    if "tablet" in c:
        return "tablet"
    return "phone" if c else "unknown"


def parse_dumpsys_role(dump: str, role: str, user: int) -> list[str]:
    """Holders from `dumpsys role` (Android 10+), for phones whose `cmd role` has no get-role-holders (D-26)."""
    cur_user, cur_role, out = None, None, []
    for line in dump.splitlines():
        m = re.search(r"\buser_?[iI]d=(\d+)", line)
        if m:
            cur_user = int(m.group(1))
        m = re.search(r"\bname=android\.app\.role\.(\w+)", line)
        if m:
            cur_role = m.group(1)
        m = re.search(r"\bholders=([^\n]*)", line)
        if m and cur_role == role and cur_user in (None, int(user)):
            out += [p for p in re.split(r"[,\s\[\]]+", m.group(1)) if re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", p)]
    return sorted(set(out))


def read_roles(adb: Adb, sdk: int) -> dict[str, list[str]]:
    """Role holders. SDK 34+: cmd role; older: dumpsys role (fallback chain from cleanyourphone, MIT)."""
    roles: dict[str, list[str]] = {}
    for role in ROLES:
        out = adb.shell(f"cmd role get-role-holders android.app.role.{role} 2>/dev/null").strip()
        if re.search(r"Unknown command|Error|Exception|usage", out, re.I):
            out = ""                       # older RoleShellCommand (Android 10-11, D-26): use dumpsys role below
        pkgs = [p for p in re.split(r"[;\s]+", out) if re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", p or "")]
        roles[role] = pkgs
    if not any(roles.values()) and sdk >= 29:
        dump = adb.shell("dumpsys role")
        for role in ROLES:
            roles[role] = parse_dumpsys_role(dump, role, 0)     # block by block: an empty role never borrows the next one
    return roles


def probe(adb: Adb) -> Probe:
    script = "; ".join(f"echo {k}=$(getprop {v})" for k, v in PROPS.items())
    props: dict[str, str] = {}
    for line in adb.shell(script).splitlines():
        key, sep, value = line.partition("=")
        if sep and key in PROPS:
            props[key] = value.strip()
    sdk = int(props.get("sdk") or 0) if (props.get("sdk") or "").isdigit() else 0
    warnings: list[str] = []
    support = "full" if sdk in SUPPORTED_SDK else "best_effort" if sdk in BEST_EFFORT_SDK else "unsupported"
    if support == "unsupported":
        warnings.append(f"SDK {sdk} fuera de soporte: solo diagnóstico.")
    codename = props.get("codename", "")
    is_beta = bool(codename) and codename != "REL"

    features = adb.shell("pm list features 2>/dev/null")
    users = parse_users(adb.shell("pm list users 2>/dev/null"))
    if any(u.kind == "private" for u in users):
        warnings.append("Hay un espacio privado: sus apps solo se ven si está desbloqueado.")

    policy = adb.shell("dumpsys device_policy 2>/dev/null")
    managed = {
        "device_owner": has_device_owner(policy),
        "profile_owner": bool(re.search(r"Profile Owner", policy)),
    }
    if managed["device_owner"]:
        warnings.append("Móvil gestionado por una empresa (Device Owner): solo diagnóstico.")
    if firmware_warning(props):
        warnings.append(firmware_warning(props))

    window = adb.shell("dumpsys window 2>/dev/null | grep -E 'mDreamingLockscreen|isKeyguardShowing|mShowingLockscreen'")
    locked = None
    if window.strip():
        locked = bool(re.search(r"(isKeyguardShowing|mShowingLockscreen|mDreamingLockscreen)=true", window))

    serialno = props.pop("serialno", "")
    boot_serialno = props.pop("boot_serialno", "")
    probe_obj = Probe(
        serial=adb.serial,
        device_key=device_key(serialno, adb.serial, boot_serialno),
        brand=props.get("brand", ""),
        model=props.get("model", ""),
        rom=rom_family(props),
        sdk=sdk,
        android=ANDROID_BY_SDK.get(sdk, props.get("release", "")),
        support=support,
        is_beta=is_beta,
        form_factor=_form_factor(props.get("characteristics", ""), features),
        props=props,
        capabilities=capabilities_for(sdk),
        users=users,
        roles=read_roles(adb, sdk),
        telephony="android.hardware.telephony" in features if features.strip() else True,
        ime=adb.shell("settings get secure default_input_method").strip(),
        webview=webview_package(adb.shell("dumpsys webviewupdate")),
        accessibility=accessibility_packages(adb.shell("settings get secure enabled_accessibility_services")),
        managed=managed,
        locked=locked,
        warnings=warnings,
    )
    from .brand_hints import before_changes
    probe_obj.warnings += before_changes(probe_obj)                  # F-0.14: said before anything fails
    return probe_obj
