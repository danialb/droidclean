"""System-level audit for spying (H-11…H-15, INFORME-HERRAMIENTAS-NUEVAS; ideas from MVT, reimplemented).

H-11 adb_keys          which computers are authorised to debug this phone (`dumpsys adb`: user_keys,
                       keystore with lastConnection). This PC is recognised by ~/.android/adbkey.pub. Only the
                       host part of the key comment is shown (`usuario@EQUIPO` -> `…@EQUIPO`); keys are not
                       returned. Revoking is only possible on screen (Developer options).
H-12 settings_writers  which package last wrote each SENSITIVE setting (`dumpsys settings`: `name:… pkg:…`).
                       A user app writing accessibility / DNS / Play Protect is a strong signal; `com.android.shell`
                       means ADB (droidclean's own writes are recognised from the journal). Values are never
                       returned (they can hold personal data, N-CYP-12/13).
H-13 dangerous_settings Play Protect and install-verification switches, wireless debugging… (key names from
                       MVT ANDROID_DANGEROUS_SETTINGS, facts; texts rewritten). Missing keys = «no disponible».
H-14 triggers          apps that wake up by themselves (`cmd package query-receivers`): boot, unlock, SMS,
                       calls, app installs, charger.
H-15 declared          capabilities an app DECLARES even if not switched on yet (`cmd package query-services`):
                       accessibility, notification listener, VPN, autofill, keyboard; device admin receivers.
Formats of `dumpsys adb` and `dumpsys settings` are **verificar** on real phones (I-18). Read only.
"""
from __future__ import annotations

import datetime as dt
import os
import re
from pathlib import Path

from ..adb import Adb

# H-12: settings that matter for spying and who normally writes them
SENSITIVE_SETTINGS = {
    "enabled_accessibility_services": "servicios de accesibilidad", "accessibility_enabled": "accesibilidad",
    "enabled_notification_listeners": "acceso a notificaciones", "private_dns_mode": "DNS privado",
    "private_dns_specifier": "servidor DNS privado", "http_proxy": "proxy", "global_http_proxy_host": "proxy",
    "package_verifier_enable": "verificación de apps (Play Protect)", "verifier_verify_adb_installs": "verificar apps por ADB",
    "install_non_market_apps": "orígenes desconocidos", "default_input_method": "teclado", "enabled_input_methods": "teclados",
    "always_on_vpn_app": "VPN siempre activa", "adb_enabled": "depuración USB", "adb_wifi_enabled": "depuración inalámbrica",
    "development_settings_enabled": "opciones de desarrollador", "autofill_service": "autorrelleno",
    "credential_service": "gestor de contraseñas", "sms_default_application": "app de SMS",
}
NORMAL_WRITERS = ("android", "com.android.settings", "com.android.systemui", "com.android.providers.settings",
                  "com.google.android.gms", "com.google.android.permissioncontroller", "com.android.permissioncontroller",
                  "com.android.phone", "com.android.vending", "com.google.android.setupwizard", "com.android.managedprovisioning")
NORMAL_PREFIXES = ("com.samsung.", "com.sec.", "com.miui.", "com.xiaomi.", "com.coloros.", "com.oplus.", "com.huawei.",
                   "com.oneplus.", "com.motorola.", "com.vivo.", "com.android.")

# H-13: (namespace, key, bad values, points, explanation)
DANGEROUS = [
    ("global", "package_verifier_enable", {"0"}, 4, "la verificación de apps (Play Protect) está apagada"),
    ("global", "verifier_verify_adb_installs", {"0"}, 2, "las apps instaladas por ADB no se revisan"),
    ("global", "package_verifier_user_consent", {"-1"}, 2, "se rechazó que Google revise apps desconocidas"),
    ("global", "upload_apk_enable", {"0"}, 1, "no se envían apps desconocidas a revisar"),
    ("global", "adb_install_need_confirm", {"0"}, 1, "instalar por ADB no pide confirmación (Xiaomi)"),
    ("global", "send_security_reports", {"0"}, 1, "los informes de seguridad están apagados"),
    ("global", "adb_wifi_enabled", {"1"}, 2, "la depuración inalámbrica está encendida: cualquiera en la misma Wi-Fi emparejado puede usar ADB"),
    ("secure", "install_non_market_apps", {"1"}, 1, "permitidos los orígenes desconocidos (ajuste antiguo)"),
]

# H-14: broadcasts that wake an app up
TRIGGERS = {"android.intent.action.BOOT_COMPLETED": ("al encender el móvil", 1),
            "android.intent.action.LOCKED_BOOT_COMPLETED": ("antes de desbloquear tras encender", 1),
            "android.intent.action.USER_PRESENT": ("al desbloquear", 1),
            "android.provider.Telephony.SMS_RECEIVED": ("al llegar un SMS", 2),
            "android.intent.action.PHONE_STATE": ("con cada llamada", 1),
            "android.intent.action.NEW_OUTGOING_CALL": ("al llamar", 1),
            "android.intent.action.PACKAGE_ADDED": ("al instalarse otra app", 1),
            "android.intent.action.ACTION_POWER_CONNECTED": ("al enchufar el cargador", 0)}
# H-15: capabilities declared (services) and device admin (receivers)
DECLARED = {"android.accessibilityservice.AccessibilityService": "accesibilidad",
            "android.service.notification.NotificationListenerService": "leer notificaciones",
            "android.net.VpnService": "VPN", "android.service.autofill.AutofillService": "autorrelleno de contraseñas",
            "android.view.InputMethod": "teclado"}
ADMIN_ACTION = "android.app.action.DEVICE_ADMIN_ENABLED"
PKG_IN_COMPONENT = re.compile(r"([A-Za-z][\w]*(?:\.[\w]+)+)/")


def _pkgs(text: str) -> set[str]:
    return set(PKG_IN_COMPONENT.findall(text or ""))


# ---- H-11 ------------------------------------------------------------------------------------------

def pc_key() -> str | None:
    """Public key of THIS computer's adb (first token of adbkey.pub), to recognise it on the phone."""
    home = os.environ.get("ANDROID_USER_HOME") or str(Path.home() / ".android")
    f = Path(home) / "adbkey.pub"
    try:
        return f.read_text(encoding="utf-8", errors="replace").split()[0]
    except (OSError, IndexError):
        return None


def adb_keys(adb: Adb) -> dict:
    out = parse_adb_keys(adb.shell("dumpsys adb", timeout=30))
    # cleanyourandroid §3.6 (lote 9): Android 11+ forgets an authorisation not used for 7 days, unless the person
    # switched off «Revocar automáticamente las autorizaciones de ADB» (adb_allowed_connection_time = 0)
    v = adb.shell("settings get global adb_allowed_connection_time").strip()
    ms = int(v) if v.isdigit() else None
    sdk = adb.getprop("ro.build.version.sdk")
    if sdk.isdigit() and int(sdk) < 30:
        out["auto_revoke"] = {"days": None, "text": "Android 10 o anterior: las autorizaciones no caducan solas; revócalas al terminar."}
        return out
    out["auto_revoke"] = ({"days": None, "text": "El móvil NO olvida nunca los ordenadores autorizados (caducidad "
                                                 "desactivada): conviene revocarlos al terminar."} if ms == 0 else
                          {"days": round((ms or 604800000) / 86400000, 1),
                           "text": f"Android olvida cada ordenador autorizado si no se usa en {round((ms or 604800000) / 86400000)} "
                                   "días: la próxima vez habrá que volver a pulsar «Permitir» en el móvil."})
    return out


def parse_adb_keys(out: str) -> dict:
    """H-11 on text (phone or bugreport, H-35)."""
    mine = pc_key()
    keys: dict[str, dict] = {}
    for m in re.finditer(r"(QAAAA[A-Za-z0-9+/=]{60,})\s+([^\s\"<]+)", out):
        key, comment = m.group(1), m.group(2)
        host = comment.split("@", 1)[1] if "@" in comment else "?"
        keys.setdefault(key, {"computer": "…@" + host, "this_pc": key == mine, "last_connection": None})
    for m in re.finditer(r"key=\"(QAAAA[A-Za-z0-9+/=]{60,})[^\"]*\"[^>]*?lastConnection=\"(\d+)\"", out):
        if m.group(1) in keys:
            try:
                keys[m.group(1)]["last_connection"] = dt.datetime.fromtimestamp(int(m.group(2)) / 1000).strftime("%Y-%m-%d %H:%M")
            except (OverflowError, OSError, ValueError):
                pass
    rows = list(keys.values())
    others = [r for r in rows if not r["this_pc"]]
    readable = bool(out.strip()) and "Permission Denial" not in out
    return {"readable": readable, "computers": rows, "others": len(others),
            "findings": ([{"points": 2, "why": f"{len(others)} ordenador(es) más tienen permiso para depurar este móvil por ADB: "
                                              + ", ".join(r["computer"] for r in others[:5])
                                              + ". Si no los reconoces, quítalos en Opciones de desarrollador > "
                                                "«Revocar autorizaciones de depuración USB»."}] if others else []),
            "note": "Formato de `dumpsys adb` **verificar** en un móvil real (I-18)."}


# ---- H-12 ------------------------------------------------------------------------------------------

def settings_writers(adb: Adb, droidclean_targets: set[str] | None = None, user_apps: set[str] | None = None) -> dict:
    return parse_settings_writers(adb.shell("dumpsys settings", timeout=60), droidclean_targets, user_apps)


def parse_settings_writers(out: str, droidclean_targets: set[str] | None = None, user_apps: set[str] | None = None) -> dict:
    """H-12 on text (phone or bugreport, H-35)."""
    ns, user, rows = None, None, []
    for line in out.splitlines():
        h = re.search(r"(GLOBAL|SECURE|SYSTEM) SETTINGS \(user (\d+)\)", line)
        if h:
            ns, user = h.group(1).lower(), int(h.group(2))
            continue
        m = re.search(r"\bname:(\S+) pkg:(\S+)", line)
        if m and ns and m.group(1) in SENSITIVE_SETTINGS:
            rows.append({"setting": f"{ns}/{m.group(1)}", "what": SENSITIVE_SETTINGS[m.group(1)], "user": user,
                         "written_by": m.group(2)})
    findings, by_app = [], {}
    for r in rows:
        w = r["written_by"]
        if w == "com.android.shell":
            r["note"] = ("droidclean (está en su registro)" if droidclean_targets and r["setting"] in droidclean_targets
                         else "cambiado por ADB desde un ordenador")
            if "droidclean" not in r["note"]:
                findings.append({"points": 1, "why": f"«{r['what']}» lo cambió alguien por ADB, no desde Ajustes"})
        elif user_apps is not None and w in user_apps:
            r["note"] = "lo cambió una app instalada aparte"
            by_app.setdefault(w, []).append(r["what"])
            findings.append({"points": 4, "why": f"la app {w} cambió «{r['what']}»"})
        elif w in NORMAL_WRITERS or w.startswith(NORMAL_PREFIXES):
            r["note"] = "sistema o Ajustes"
        else:
            r["note"] = "revisar"
    return {"readable": bool(rows) or "SETTINGS" in out, "sensitive": rows, "changed_by_apps": by_app,
            "findings": findings,
            "note": "Solo se dice quién escribió cada ajuste, nunca su valor. Formato **verificar** (I-18)."}


# ---- H-13 ------------------------------------------------------------------------------------------

def dangerous_settings(adb: Adb) -> dict:
    rows, findings = [], []
    for ns, key, bad, pts, why in DANGEROUS:
        v = adb.shell(f"settings get {ns} {key}").strip()
        state = "no disponible" if v in ("", "null") else ("riesgo" if v in bad else "bien")
        rows.append({"setting": f"{ns}/{key}", "value": None if state == "no disponible" else v, "state": state})
        if state == "riesgo":
            findings.append({"points": pts, "why": why})
    return {"settings": rows, "findings": findings,
            "note": "Nombres de clave de la lista de ajustes peligrosos de MVT; su efecto por marca **verificar** (S-11, I-14)."}


# ---- H-14 / H-15 -----------------------------------------------------------------------------------

def triggers(adb: Adb, user: int = 0) -> dict[str, list[str]]:
    """package -> list of «when it wakes up» texts."""
    out: dict[str, list[str]] = {}
    for action, (text, _pts) in TRIGGERS.items():
        res = adb.shell(f"cmd package query-receivers --brief --user {int(user)} -a {action}")
        for pkg in _pkgs(res):
            out.setdefault(pkg, []).append(text)
    return out


def trigger_points(texts: list[str]) -> int:
    pts = {t: p for t, p in TRIGGERS.values()}
    return sum(pts.get(t, 0) for t in texts)


def declared(adb: Adb, user: int = 0) -> dict[str, list[str]]:
    """package -> capabilities it declares (may still be switched off)."""
    out: dict[str, list[str]] = {}
    for action, label in DECLARED.items():
        for pkg in _pkgs(adb.shell(f"cmd package query-services --brief --user {int(user)} -a {action}")):
            out.setdefault(pkg, []).append(label)
    for pkg in _pkgs(adb.shell(f"cmd package query-receivers --brief --user {int(user)} -a {ADMIN_ACTION}")):
        out.setdefault(pkg, []).append("administrador del dispositivo")
    return out


# ---- H-17 / H-31: what is happening RIGHT NOW --------------------------------------------------------

FGS_TYPES = {0x08: "ubicación", 0x20: "grabar o proyectar la pantalla", 0x40: "cámara", 0x80: "micrófono"}


def _fgs(text: str) -> dict[str, set[str]]:
    """Foreground services by sensitive type from `dumpsys activity services` (foregroundServiceType bits)."""
    out: dict[str, set[str]] = {}
    pkg = None
    for line in text.splitlines():
        m = re.search(r"ServiceRecord\{[0-9a-f]+ u\d+ ([A-Za-z][\w.]*)/", line)
        if m:
            pkg = m.group(1)
            continue
        m = re.search(r"foregroundServiceType=0x([0-9a-fA-F]+)", line)
        if m and pkg:
            bits = int(m.group(1), 16)
            for bit, label in FGS_TYPES.items():
                if bits & bit:
                    out.setdefault(label, set()).add(pkg)
    return out


def live_activity(adb: Adb) -> dict:
    """«¿Me vigilan ahora mismo?» (H-17) + «¿quién pinta encima ahora?» (H-31). Package names only, never
    content. Formats differ by version: **verificar** (I-18)."""
    using: dict[str, set[str]] = {k: set() for k in ("micrófono", "cámara", "grabar o proyectar la pantalla", "ubicación")}
    for label, pkgs in _fgs(adb.shell("dumpsys activity services", timeout=60)).items():
        using[label] |= pkgs
    audio = adb.shell("dumpsys audio", timeout=30)
    rec = audio.split("RecordActivityMonitor", 1)[1] if "RecordActivityMonitor" in audio else ""
    using["micrófono"] |= set(re.findall(r"\bpack(?:age)?:\s*([A-Za-z][\w.]+)", rec))
    cam = adb.shell("dumpsys media.camera 2>/dev/null", timeout=30)
    using["cámara"] |= set(re.findall(r"Client Package Name:\s*([A-Za-z][\w.]+)", cam))
    proj = adb.shell("dumpsys media_projection", timeout=30)
    using["grabar o proyectar la pantalla"] |= {p for p in re.findall(r"\bpackage(?:Name)?[=:]\s*([A-Za-z][\w.]+)", proj)
                                               if p != "null"}
    wins = adb.shell("dumpsys window windows", timeout=60)
    overlays = sorted(set(re.findall(r"\bpackage=([A-Za-z][\w.]+) appop=SYSTEM_ALERT_WINDOW", wins)))
    third = {l[8:].strip() for l in adb.pm("pm list packages -3").splitlines() if l.startswith("package:")}
    rows = [{"what": k, "apps": sorted(v), "installed_by_person": sorted(v & third)} for k, v in using.items() if v]
    findings = [{"points": 3, "why": f"{', '.join(r['installed_by_person'])} está usando ahora: {r['what']}"}
                for r in rows if r["installed_by_person"]]
    if set(overlays) & third:
        findings.append({"points": 2, "why": "se está dibujando encima de otras apps ahora mismo: " + ", ".join(sorted(set(overlays) & third))})
    return {"in_use": rows, "overlays_now": overlays, "findings": findings,
            "note": "Instantánea de este momento. Android también lo enseña con los puntos verdes de la barra de estado."}


# ---- H-25 -------------------------------------------------------------------------------------------

def advanced_protection(adb: Adb, sdk: int) -> dict:
    """Android 16+ Advanced Protection state (H-25, resolves I-09). Only reads: the `set-*` subcommands are
    forbidden (D-23)."""
    if sdk < 36:
        return {"available": False}
    def q(cmd: str):
        out = adb.shell(f"cmd advanced_protection {cmd} 2>&1").strip().lower()
        return True if out == "true" else False if out == "false" else None
    on, usb = q("is-protection-enabled"), q("is-usb-data-protection-enabled")
    return {"available": on is not None, "enabled": on, "usb_data_protection": usb,
            "note": ("Con la Protección avanzada activa, Android bloquea instalar apps fuera de la tienda y protege el USB: "
                     "es lo más recomendable si la persona teme un ataque dirigido.") if on is not None else
                    "Este móvil no responde a la consulta (verificar)."}


# ---- H-19: what wakes the phone up / H-20: install history / H-18: data sent per app ----------------

def _uid_map(adb: Adb) -> dict[int, str]:
    out = {}
    for line in adb.pm("pm list packages -U").splitlines():
        m = re.match(r"package:([\w.]+)\s+uid:(\d+)", line.strip())
        if m:
            out.setdefault(int(m.group(2)) % 100000, m.group(1))
    return out


def wakeups(adb: Adb) -> dict[str, dict]:
    """package -> {"alarm_wakeups": n, "jobs": n} from `dumpsys alarm` and `dumpsys jobscheduler` (H-19).
    Formats **verificar** by version (I-18)."""
    out: dict[str, dict] = {}
    alarm = adb.shell("dumpsys alarm", timeout=60)
    stats = alarm.split("Alarm Stats:", 1)[1] if "Alarm Stats:" in alarm else ""
    for m in re.finditer(r"^\s+(?:u\d+a?\d*:)?([A-Za-z][\w.]+)\s+\+\S+\s+running,\s+(\d+)\s+wakeups", stats, re.M):
        out.setdefault(m.group(1), {"alarm_wakeups": 0, "jobs": 0})["alarm_wakeups"] += int(m.group(2))
    jobs = adb.shell("dumpsys jobscheduler", timeout=60)
    for m in re.finditer(r"JOB #u\d+a?\d*/\d+: [0-9a-f]+ ([A-Za-z][\w.]+)/", jobs):
        out.setdefault(m.group(1), {"alarm_wakeups": 0, "jobs": 0})["jobs"] += 1
    return out


def install_history(adb: Adb, ioc_pkgs: set[str] | None = None) -> dict:
    """Installs, uninstalls and updates the phone still remembers (H-20): `dumpsys batterystats --history`
    events `pkginst=`/`pkgunin=` (relative time) and daily stats `Update <pkg> vers=`; plus apps uninstalled but
    with data kept (`pm list packages -u`). Names and times only. **verificar** tags on real phones."""
    hist = adb.shell("dumpsys batterystats --history", timeout=120)
    daily = adb.shell("dumpsys batterystats", timeout=120)
    installed = {l[8:].strip() for l in adb.pm("pm list packages").splitlines() if l.startswith("package:")}
    with_u = {l[8:].strip() for l in adb.pm("pm list packages -u").splitlines() if l.startswith("package:")}
    return parse_install_history(hist, daily, sorted(with_u - installed), ioc_pkgs)


def parse_install_history(hist: str, daily: str, kept_data: list[str], ioc_pkgs: set[str] | None = None) -> dict:
    """H-20 on text (phone or bugreport, H-35)."""
    events = []
    for m in re.finditer(r"^\s*(\+\S+).*?\b(pkginst|pkgunin)=(\d+):([A-Za-z][\w.]+)", hist, re.M):
        events.append({"when": m.group(1).lstrip("+") + " desde que empezó el registro",
                       "what": "instalada" if m.group(2) == "pkginst" else "desinstalada", "package": m.group(4)})
    updates = sorted(set(re.findall(r"\bUpdate ([A-Za-z][\w.]+) vers=", daily)))
    findings = []
    for e in events + [{"package": p, "what": "desinstalada con datos guardados"} for p in kept_data]:
        if ioc_pkgs and e["package"] in ioc_pkgs:
            findings.append({"points": 10, "why": f"{e['package']} (stalkerware o spyware conocido) aparece como {e['what']}: "
                                                  "estuvo en este móvil"})
    return {"events": events[-200:], "updated": updates[:200], "uninstalled_keeping_data": kept_data,
            "findings": findings, "note": "Android solo recuerda unos días de historial. Sirve como prueba (S-12)."}


def traffic(adb: Adb, min_mb: int = 20) -> dict:
    """Bytes received/sent per app, split foreground/background, from `dumpsys netstats detail` (H-18).
    Signal: an app sending a lot in the background, more than it receives. Numbers only; **verificar** format."""
    text = adb.shell("dumpsys netstats detail", timeout=120)
    per: dict[int, dict] = {}
    uid, bucket = None, None
    for line in text.splitlines():
        m = re.search(r"\buid=(-?\d+) set=(\w+)", line)
        if m:
            uid, bucket = int(m.group(1)), ("bg" if m.group(2) in ("DEFAULT", "DBG_VPN_IN") else "fg")
            continue
        m = re.search(r"\brb=(\d+).*?\btb=(\d+)", line)
        if m and uid is not None and uid >= 10000:
            d = per.setdefault(uid % 100000, {"rx_fg": 0, "tx_fg": 0, "rx_bg": 0, "tx_bg": 0})
            d[f"rx_{bucket}"] += int(m.group(1))
            d[f"tx_{bucket}"] += int(m.group(2))
    names = _uid_map(adb)
    third = {l[8:].strip() for l in adb.pm("pm list packages -3").splitlines() if l.startswith("package:")}
    rows, findings = [], []
    for u, d in per.items():
        pkg = names.get(u, f"uid {u}")
        mb = {k: round(v / 1_048_576, 1) for k, v in d.items()}
        rows.append({"package": pkg, "installed_by_person": pkg in third, **mb})
        if pkg in third and mb["tx_bg"] >= min_mb and d["tx_bg"] > d["rx_bg"]:
            findings.append({"points": 3, "why": f"{pkg} ha enviado {mb['tx_bg']} MB en segundo plano, más de lo que recibe "
                                                 "(posible envío de datos)"})
    rows.sort(key=lambda r: -(r["tx_bg"] + r["tx_fg"]))
    return {"apps": rows[:60], "findings": findings, "note": "Desde el último reinicio de estadísticas. Solo cifras."}


# ---- H-26 -------------------------------------------------------------------------------------------

def developer_verification(adb: Adb, sdk: int) -> dict:
    """Android 17 developer verification policy (H-26): apps of unverified developers can no longer be installed
    outside ADB and the advanced flow, so an app installed BY ADB weighs more (S-46). Read only."""
    if sdk < 37:
        return {"available": False}
    pol = adb.shell("pm get-developer-verification-policy --user 0 2>&1").strip()
    prov = adb.shell("pm get-developer-verification-service-provider 2>&1").strip()
    bad = re.compile(r"Unknown command|Error|Exception", re.I)
    return {"available": not bad.search(pol), "policy": None if bad.search(pol) else pol[:120],
            "provider": None if bad.search(prov) else prov[:120],
            "note": "Desde 2026–2027 Android exige desarrolladores verificados fuera de la tienda; ADB queda exento: "
                    "una app instalada por ADB merece más atención. Valores **verificar** en un Android 17 real."}

