"""Reversible tweaks with an id, a plan and a typed undo (F-4.11, F-4.13, F-4.14, F-4.16, F-4.18, S-37,
S-38, S-39; lote 8: O-06, O-07, O-08, O-09, O-10, O-11, O-16, O-17, O-20, O-26; N-ADC-20, N-ADC-21, N-ADC-30, N-CYA-09, N-CYA-10). Idea of ids + dry run + revert from
cleanyourdroid tools/tune.py (no licence: reimplemented); setting names are facts.

Rules enforced here:
- every write is RE-READ and only counts if the phone really changed (vivo/Xiaomi ignore some writes,
  N-ADC-20);
- the prior value is the one before droidclean's FIRST change of that thing (Journal.original, N-ADC-21);
  a key that did not exist is restored with `settings delete`, never `put null` (N-CYA-09);
- a tweak with several writes is all or nothing: if one fails, the ones already done are undone (N-ADC-30);
- private DNS is checked after writing (the phone must still reach the internet) and reverted at once if
  not (N-CYA-10); only from Android 9 (SDK 28);
- package tweaks never touch protected apps, role holders or the keyboard, and never silence alarm apps;
- `lock_down` (switch ADB off at the end, CLAUDE.md rule 12) cannot be undone over ADB: only by hand.
Values that come from the phone are quoted with shq() before going back into the phone's shell.
"""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta

from .adb import Adb, AdbError, InvalidArgument, check_package, shq
from .backup import fingerprint_id
from .brand_hints import before_changes
from .device import parse_dumpsys_role, probe
from .guards import Refused, check_writable, live_protection, protection_reason
from .journal import (BUCKETS, COMPONENT_RE, PERM_RE, ROLES, Journal, device_config_target, setting_target, settings_args,
                      undo_command)
from .scan.dns import DNS_PROVIDERS, dns_check, valid_hostname
from .scan.permissions import parse_dump
from .state import device_dir, write_json

NOTIF = "android.permission.POST_NOTIFICATIONS"
BG_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
BUCKET_NAMES = {5: "exempted", 10: "active", 20: "working_set", 30: "frequent", 40: "rare", 45: "restricted"}
ALARM_LIKE = re.compile(r"clock|alarm|deskclock|reloj|droom|sleep\.|medisafe|mytherapy|pill|medica|insulin|gluco|dexcom|freestylelibre", re.I)
ALARM_SAFE = {"silence", "no_wake", "hide_distractions", "hibernate", "no_background", "standby_restricted", "quarantine_system"}


def alarm_apps(adb: Adb, user: int = 0) -> set[str]:
    """Apps that really set alarms (they answer SET_ALARM), whatever their name (P59, lote 10)."""
    out = adb.shell(f"cmd package query-activities --brief --user {int(user)} -a android.intent.action.SET_ALARM")
    return {l.strip().split("/")[0] for l in out.splitlines() if re.fullmatch(r"\s*[\w.]+/[\w.$]+\s*", l)}
XIAOMI = {"xiaomi", "redmi", "poco"}

SETTINGS_TWEAKS = {
    "animations": {"title": "Animaciones más rápidas (0,5x)", "risk": "cosmético: se puede volver a 1x en Opciones de desarrollador",
                   "keys": [("global", "window_animation_scale", "0.5"), ("global", "transition_animation_scale", "0.5"),
                            ("global", "animator_duration_scale", "0.5")]},
    "scans": {"title": "Apagar la búsqueda continua de Wi-Fi y Bluetooth", "risk": "bajo: la ubicación sin GPS es algo peor",
              "keys": [("global", "wifi_scan_always_enabled", "0"), ("global", "ble_scan_always_enabled", "0")]},
    "phantom": {"title": "Parar el «phantom process killer»", "min_sdk": 32,
                "risk": "medio: es una válvula de seguridad de memoria; vigila la RAM libre después",
                "keys": [("global", "settings_enable_monitor_phantom_procs", "false")]},
    "private_dns": {"title": "DNS privado que bloquea anuncios", "min_sdk": 28, "needs_host": True,
                    "risk": "bajo: no quita los anuncios de YouTube ni de dentro de muchas apps; si el servidor cae, se deshace solo",
                    "keys": [("global", "private_dns_mode", "hostname"), ("global", "private_dns_specifier", "{host}")]},
    "ads_xiaomi": {"title": "Apagar anuncios y recomendaciones de Xiaomi/HyperOS sin tocar apps (S-38)", "brands": XIAOMI,
                   "risk": "bajo; nombres de claves de cleanyourdroid (dispositivo POCO F5), **verificar** por versión",
                   "keys": [("global", "passport_ad_status", "OFF"), ("global", "personalized_ad_enabled", "0"),
                            ("global", "com.miui.home.setting_recommend_app", "0"),
                            ("system", "com.xiaomi.market.enable_app_chooser_recommend", "0")]},
    "quick_apps_vivo": {"title": "Apagar las miniapps («quick apps») de vivo/iQOO, por donde entran anuncios (N-ADC-22)",
                        "brands": {"vivo", "iqoo"}, "only_if_set": True, "risk": "bajo: las miniapps dejan de abrirse; las apps normales no cambian",
                        "keys": [("secure", "switch_quick_app_service", "0")]},
    "speed_undo": {"title": "Deshacer «trucos de velocidad» dañinos ya activados (S-39)", "dynamic": True,
                   "risk": "ninguno: vuelve a los valores normales de Android"},
    # lote 8 (docs/informes/INFORME-OPTIMIZACION.md): O-07, O-11, O-08, O-16
    "battery_defaults": {"title": "Volver a encender el ahorro inteligente de Android (O-07)", "dynamic": True,
                         "risk": "bajo; alguien lo apagó a propósito: confirmar con la persona"},
    "battery_saver_auto": {"title": "Ahorro de batería automático al 30 % (O-11)",
                           "risk": "bajo: al 30 % limita sincronización, animaciones y ubicación; claves **verificar** por marca",
                           "keys": [("global", "automatic_power_save_mode", "0"), ("global", "low_power_trigger_level", "30")]},
    "refresh_60": {"title": "Pantalla a 60 Hz para gastar menos batería (O-08)", "high_refresh": True,
                   "risk": "bajo: se ve algo menos fluida; algunas marcas ignoran estas claves (se relee)",
                   "keys": [("system", "peak_refresh_rate", "60.0"), ("system", "min_refresh_rate", "60.0")]},
    "data_saver": {"title": "Ahorro de datos del sistema: sin datos móviles en segundo plano (O-16)", "data_saver": True,
                   "risk": "medio: con datos móviles los avisos de apps no exentas llegan tarde; con Wi-Fi no cambia nada"},
    # lote 8, rest: O-10, O-17, O-26
    "cached_freezer": {"title": "Congelar las apps en caché (menos CPU en reposo, O-10)", "min_sdk": 30,
                       "risk": "medio-bajo: si el móvil se cuelga o una app rara falla al volver, deshacer (`restore`); "
                               "muchos fabricantes ya lo traen encendido; clave **verificar**",
                       "keys": [("global", "cached_apps_freezer", "enabled")]},
    "captive_portal": {"title": "No consultar a Google cada vez que se conecta a una Wi-Fi (privacidad, O-17)",
                       "risk": "medio: ya no avisará de Wi-Fi sin Internet ni abrirá la página de acceso de hoteles y "
                               "cafeterías; clave **verificar**",
                       "keys": [("global", "captive_portal_mode", "0")]},
    "device_config_undo": {"title": "Deshacer valores forzados de `device_config` por «trucos» (O-26)", "dynamic": True,
                           "risk": "medio: vuelve al valor que manda Android/Google; solo claves de una lista cerrada"},
    "block_mic_camera": {"title": "Bloquear micrófono y cámara de TODO el móvil (interruptores de privacidad, H-28)",
                         "min_sdk": 31, "sensors": True,
                         "risk": "alto para el uso diario: tampoco funcionan llamadas ni videollamadas hasta deshacerlo"},
}
PACKAGE_TWEAKS = {
    "silence": {"title": "Silenciar las notificaciones de la app", "min_sdk": 33, "risk": "no avisará de nada"},
    "no_background": {"title": "No dejar que funcione en segundo plano", "risk": "medio: sus avisos pueden llegar tarde o no llegar",
                      "ops": [("RUN_ANY_IN_BACKGROUND", "ignore"), ("RUN_IN_BACKGROUND", "ignore")]},
    "no_overlay": {"title": "No dejar que se dibuje encima de otras apps", "risk": "bajo: burbujas o ventanas flotantes dejan de verse",
                   "ops": [("SYSTEM_ALERT_WINDOW", "ignore")]},
    "no_clipboard": {"title": "No dejar que lea el portapapeles (S-37)", "min_sdk": 29, "risk": "bajo: no podrá pegar lo copiado",
                     "ops": [("READ_CLIPBOARD", "ignore")]},
    "no_wake": {"title": "Que no encienda la pantalla ni se abra a pantalla completa (H-19)", "min_sdk": 31,
                "risk": "bajo: sus avisos no encenderán la pantalla; nunca en apps de alarmas o llamadas",
                "ops": [("TURN_SCREEN_ON", "ignore"), ("USE_FULL_SCREEN_INTENT", "ignore", 34)]},
    "standby_restricted": {"title": "Grupo de espera «restringido» (casi no se despierta)", "min_sdk": 31,
                           "risk": "medio: mensajes y sincronización llegan tarde"},
    "no_network": {"title": "Cortar el acceso a Internet de la app", "risk": "la app deja de funcionar si necesita red",
                   "probe": "set-package-networking-enabled"},
    "change_home": {"title": "Usar esta app como pantalla de inicio (N-CYD-01)", "min_sdk": 29,
                    "risk": "medio: cambia el escritorio; los iconos hay que volver a colocarlos. Se deshace con restore"},
    "quarantine_system": {"title": "Cuarentena del sistema (suspendida y sus partes invisibles para otras apps, H-05)",
                          "min_sdk": 35, "risk": "medio: la app deja de funcionar hasta deshacerlo; **verificar** qué ve la persona"},
    "hide_distractions": {"title": "Ocultar sus notificaciones y sugerencias sin quitarle permisos (H-06)",
                          "risk": "bajo: sirve también para apps de sistema a las que no se puede quitar el permiso"},
    "no_background_data": {"title": "Sin datos móviles en segundo plano (H-08)",
                           "risk": "bajo: con Wi-Fi sigue igual; con datos móviles solo funciona abierta"},
    "hibernate": {"title": "Hibernar la app (se para, se vacía su caché y no se despierta sola) (H-07)", "min_sdk": 31,
                  "risk": "bajo: vuelve a funcionar en cuanto la persona la abre"},
    "location_foreground": {"title": "Ubicación solo mientras se usa la app (O-20)",
                            "risk": "medio: mapas, transporte o seguimiento que la persona quiere dejan de funcionar en "
                                    "segundo plano; siempre preguntar"},
    "art_profile": {"title": "Recompilar la app con su perfil de uso (ART, O-06)",
                    "risk": "bajo; solo ayuda si estaba sin compilar; unos minutos de CPU (mejor cargando); deshacer "
                            "= `compile --reset` (vuelve al estado de instalación, no exactamente al anterior)"},
    "no_battery_exemption": {"title": "Quitarle la exención de ahorro de batería (H-09)",
                             "risk": "bajo: sus avisos pueden retrasarse con la pantalla apagada"},
}


# ---- reading ----------------------------------------------------------------------------------------

def read_setting(adb: Adb, ns: str, key: str, user: int = 0) -> str | None:
    setting_target(f"{ns}/{key}")
    v = adb.shell(" ".join(settings_args(user)) + f" get {ns} {key}").strip()
    return None if v in ("null", "") else v


def role_holders(adb: Adb, role: str, user: int) -> list[str]:
    if role not in ROLES:
        raise ValueError(role)
    out = adb.shell(f"cmd role get-role-holders --user {int(user)} android.app.role.{role} 2>&1")
    if re.search(r"Unknown command|Error|Exception|usage", out, re.I):
        return parse_dumpsys_role(adb.shell("dumpsys role"), role, user)
    return sorted(p for p in re.split(r"[;\s]+", out) if re.fullmatch(r"[A-Za-z][\w]*(\.[\w]+)+", p or ""))


def hibernating(adb: Adb, pkg: str, user: int) -> bool | None:
    out = adb.shell(f"cmd app_hibernation get-state --user {int(user)} {check_package(pkg)} 2>&1").strip().lower()
    return True if out == "true" else False if out == "false" else None


def battery_whitelist(adb: Adb) -> dict[str, str]:
    """package -> 'user' | 'system' | 'system-excidle' from `cmd deviceidle whitelist` (H-09)."""
    out = {}
    for line in adb.shell("cmd deviceidle whitelist").splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 2 and parts[0] in ("user", "system", "system-excidle"):
            out.setdefault(parts[1], parts[0])
    return out


def harmful_warning(adb: Adb, pkg: str, user: int) -> str | None:
    out = adb.shell(f"pm get-harmful-app-warning --user {int(user)} {check_package(pkg)}").strip()
    return out or None


def read_appop(adb: Adb, pkg: str, op: str, user: int) -> str | None:
    out = adb.shell(f"cmd appops get --user {int(user)} {check_package(pkg)} {op} 2>&1")
    if "Unknown operation" in out:                      # e.g. TURN_SCREEN_ON before Android 14 (I-30)
        return None
    m = re.search(rf"\b{op}: (\w+)", out)
    return m.group(1) if m else "default"


def appop_by_uid(adb: Adb, pkg: str, op: str, user: int) -> bool:
    """Android keeps this op for the whole uid («Uid mode: USE_FULL_SCREEN_INTENT: allow», 14+): that one wins, so a change of the
    package's own mode would do nothing (seen on 16, I-30)."""
    return f"Uid mode: {op}:" in adb.shell(f"cmd appops get --user {int(user)} {check_package(pkg)} {op} 2>&1")


SENSOR_IDS = {"microphone": "1", "camera": "2"}


def sensor_blocked(dump: str, sensor: str, user: int = 0) -> bool | None:
    """Privacy switch of one sensor in `dumpsys sensor_privacy`. Real Android 13-16 (I-30) lists only the sensors ever
    switched: `user_id=0 … sensor=1 … toggle_type=1 state_type=1` (1 = blocked, 2 = free); 12 has `is_enabled=`.
    None = not understood: never take that as «free» (the microphone would stay muted)."""
    if "users=" in dump or "SENSOR PRIVACY MANAGER STATE" in dump:      # without users= nobody ever switched one (16)
        mine = next((part for part in re.split(r"(?=user_id=)", dump) if part.startswith(f"user_id={int(user)}\n")), "")
        for block in re.split(r"(?=\bsensor=)", mine)[1:]:
            if re.match(rf"sensor={SENSOR_IDS[sensor]}\b", block):
                return bool(re.search(r"\bstate_type=1\b|\b(?:is_)?enabled=true\b", block))
        return False
    m = re.search(rf"{sensor}[^\n]*?(?:enabled|state)\s*[=:]\s*(true|false|enabled|disabled|1|2|0)\b", dump, re.I)
    return m.group(1).lower() in ("true", "enabled", "1") if m else None


def keeps_awake(adb: Adb, pkg: str, user: int) -> list[str]:
    """Accesses that make Android start the app again at once, so hibernating it lasts a blink; and stopping an app takes its
    accessibility service away for good (both seen on real Android 13, I-30)."""
    held = {"lee las notificaciones": "enabled_notification_listeners", "tiene un servicio de accesibilidad": "enabled_accessibility_services"}
    return [what for what, key in held.items()
            if any(c.split("/")[0] == pkg for c in (read_setting(adb, "secure", key, user) or "").split(":"))]


def settle(read, want, waits=(0, 0.3, 0.5, 1, 1.5)):
    """Re-read until `want(value)`: some changes land half a second after the command returns (notification access, I-30)."""
    now = None
    for w in waits:
        time.sleep(w)
        now = read()
        if want(now):
            break
    return now


def perm_granted(adb: Adb, pkg: str, user: int, perm: str = NOTIF) -> bool | None:
    rec = parse_dump(adb.shell(f"dumpsys package {check_package(pkg)}")).get(pkg)
    if not rec or user not in rec["users"]:
        return None
    return perm in rec["users"][user]["runtime"]


def read_bucket(adb: Adb, pkg: str, user: int) -> str | None:
    out = adb.shell(f"am get-standby-bucket --user {int(user)} {check_package(pkg)}").strip()
    if out.isdigit():
        return BUCKET_NAMES.get(int(out))
    return out if out in BUCKETS else None


def net_enabled(adb: Adb, pkg: str) -> bool | None:
    out = adb.shell(f"cmd connectivity get-package-networking-enabled {check_package(pkg)}").strip().lower()
    out = out.rsplit(":", 1)[-1].strip() if ":" in out else out   # HyperOS answers «<pkg>:allow|deny» (ad-cleaner, lote 9)
    return True if out in ("true", "allow") else False if out in ("false", "deny") else None


def wm_override(adb: Adb, kind: str) -> str | None:
    out = adb.shell(f"wm {kind}")
    m = re.search(r"Override (?:size|density): (\S+)", out)
    return m.group(1) if m else None


HARMFUL_SETTINGS = [      # (ns, key, bad value or "*" = any non-empty, value that undoes it, why) — O-07, **verificar**
    ("global", "mobile_data_always_on", "1", "0", "datos móviles siempre encendidos aunque haya Wi-Fi: gasta batería"),
    ("global", "wifi_scan_throttle_enabled", "0", "1", "sin límite de búsquedas de Wi-Fi de las apps: gasta batería"),
    ("system", "pointer_location", "1", "0", "«Ubicación del puntero» dibujada encima de todo"),
    ("system", "show_touches", "1", "0", "«Mostrar toques» dibujados encima de todo"),
    ("global", "wait_for_debugger", "1", "0", "una app espera a un depurador al abrirse: parece colgada"),
    ("global", "debug_app", "*", "", "hay una app marcada para depurar (Opciones de desarrollador)"),
    ("global", "overlay_display_devices", "*", "", "pantallas secundarias simuladas: gastan GPU"),
    ("global", "activity_manager_constants", "*", "", "ajuste fino de memoria cambiado a mano (cadena de constantes)"),
    ("global", "device_idle_constants", "*", "", "ajuste fino de Doze cambiado a mano"),
    ("global", "alarm_manager_constants", "*", "", "ajuste fino de alarmas cambiado a mano"),
    ("global", "job_scheduler_constants", "*", "", "ajuste fino de trabajos en segundo plano cambiado a mano"),
]
BATTERY_DEFAULTS = [      # O-07: Android's own battery helpers switched off (asked, never assumed)
    ("global", "app_standby_enabled", "0", "1", "los grupos de espera de apps están apagados"),
    ("global", "adaptive_battery_management_enabled", "0", "1", "la batería adaptativa está apagada"),
]


def battery_defaults(adb: Adb) -> list[dict]:
    return [{"what": what, "change": {"action": "setting", "target": f"{ns}/{key}", "new": good}}
            for ns, key, bad, good, what in BATTERY_DEFAULTS if read_setting(adb, ns, key) == bad]


def max_refresh(adb: Adb) -> float | None:
    """Highest refresh rate the display offers (`dumpsys display` modes, O-08; format **verificar**)."""
    rates = [float(x) for x in re.findall(r"(?:fps|refreshRate)=([\d.]+)", adb.shell("dumpsys display"))]
    return max(rates) if rates else None


def art_status(adb: Adb, pkg: str) -> str | None:
    """Compiler filter of the app's code (`dumpsys package` «Dexopt state», `status=`), O-06; **verificar** 14+."""
    dump = adb.shell(f"dumpsys package dexopt 2>/dev/null | grep -A4 {shq('[' + check_package(pkg) + ']')}")
    m = re.search(r"status=([\w-]+)", dump) or re.search(r"\[status=([\w-]+)\]", dump)
    return m.group(1) if m else None


def speed_tricks(adb: Adb) -> list[dict]:
    """Harmful «speed» settings already switched on (S-39, N-AAD-05), each with the change that undoes it."""
    found = []
    if read_setting(adb, "global", "always_finish_activities") == "1":
        found.append({"what": "«No mantener actividades» activado: cada app se reinicia al cambiar de una a otra (más lento y gasta batería)",
                      "change": {"action": "setting", "target": "global/always_finish_activities", "new": "0"}})
    for key in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
        v = read_setting(adb, "global", key)
        if v in ("0", "0.0"):
            found.append({"what": f"animaciones apagadas ({key}=0): algunas apps fallan o se ven raras",
                          "change": {"action": "setting", "target": f"global/{key}", "new": "1.0"}})
    # O-07: developer and energy settings that make the phone worse (each restored to Android's normal value)
    for ns, key, bad, good, what in HARMFUL_SETTINGS:
        v = read_setting(adb, ns, key)
        if (v not in (None, "", "null") and bad == "*") or (bad != "*" and v == bad):
            found.append({"what": what, "change": {"action": "setting", "target": f"{ns}/{key}", "new": good}})
    for kind in ("size", "density"):
        if wm_override(adb, kind):
            found.append({"what": f"tamaño de pantalla forzado ({kind}): letras y botones fuera de su sitio",
                          "change": {"action": "wm", "target": kind, "new": "reset"}})
    return found


def current(adb: Adb, ch: dict):
    a, pkg, user = ch["action"], ch.get("package"), ch.get("user", 0)
    if a in ("setting", "lockdown"):
        return read_setting(adb, *setting_target(ch["target"]), user=user)
    if a == "listener":
        on = read_setting(adb, "secure", "enabled_notification_listeners", user) or ""
        return "allowed" if ch["target"] in on.split(":") else "disallowed"
    if a == "role":
        return ",".join(role_holders(adb, ch["target"], user)) or None
    if a == "warning":
        return harmful_warning(adb, pkg, user)
    if a == "quarantine_flag":
        from .actions import is_suspended
        return "suspended" if is_suspended(adb, pkg) else "normal"
    if a == "distracting":
        dump = adb.shell(f"dumpsys package {check_package(pkg)}")
        m = re.search(rf"User {int(user)}:[^\n]*distractionFlags=(\d+)", dump)
        if m:
            return "hidden" if int(m.group(1)) else "normal"
        return "normal" if re.search(rf"User {int(user)}:", dump) else None
    if a == "bg_data":
        out = adb.shell("cmd netpolicy list restrict-background-blacklist")
        return "blocked" if str(ch["target"]) in re.findall(r"\d+", out) else "allowed"
    if a == "sensor_privacy":
        on = sensor_blocked(adb.shell("dumpsys sensor_privacy"), ch["target"])
        return None if on is None else "on" if on else "off"
    if a == "airplane":
        out = adb.shell("cmd connectivity airplane-mode").strip().lower()
        return "on" if out == "enabled" else "off" if out == "disabled" else None
    if a == "permflags":
        out = adb.shell(f"dumpsys package {check_package(pkg)}")
        m = re.search(re.escape(ch["target"]) + r": granted=\w+, flags=\[([^\]]*)\]", out)
        if not m:
            return None
        return "fixed" if "USER_FIXED" in m.group(1) else "free"
    if a == "hibernate":
        h = hibernating(adb, pkg, user)
        return None if h is None else ("hibernating" if h else "awake")
    if a == "battery_exempt":
        kind = battery_whitelist(adb).get(pkg)
        return "exempt" if kind == "user" else "system" if kind else "normal"
    if a == "appop":
        return read_appop(adb, pkg, ch["target"], user)
    if a == "revoke":
        g = perm_granted(adb, pkg, user, ch.get("target") or NOTIF)
        return None if g is None else ("granted" if g else "revoked")
    if a == "standby":
        return read_bucket(adb, pkg, user)
    if a == "netblock":
        e = net_enabled(adb, pkg)
        return None if e is None else ("enabled" if e else "blocked")
    if a == "chain3":
        out = adb.shell("cmd connectivity get-chain3-enabled").strip().lower().rsplit(":", 1)[-1]
        return "on" if out in ("enabled", "true") else "off" if out in ("disabled", "false") else None
    if a == "wm":
        return wm_override(adb, ch["target"]) or "reset"
    if a == "device_config":
        ns, key = device_config_target(ch["target"])
        v = adb.shell(f"cmd device_config get {ns} {key} 2>/dev/null").strip()
        return None if v in ("", "null") else v
    if a == "data_saver":
        out = adb.shell("cmd netpolicy get restrict-background").lower()
        return "on" if "enabled" in out or out.strip().endswith("true") else "off" if out.strip() else None
    if a == "art_profile":
        return art_status(adb, pkg)
    raise ValueError(a)


# ---- writing (each followed by a re-read) -----------------------------------------------------------

def _write(adb: Adb, ch: dict) -> None:
    a, pkg, u = ch["action"], ch.get("package"), str(int(ch.get("user", 0)))
    if a in ("setting", "lockdown"):
        ns, key = setting_target(ch["target"])
        adb.shell(" ".join(settings_args(int(u))) + f" put {ns} {key} {shq(ch['new'])}")
    elif a == "listener":
        if not COMPONENT_RE.match(ch["target"]):
            raise ValueError("bad component")
        adb.run("shell", "cmd", "notification", "disallow_listener", ch["target"], u)
    elif a == "role":
        if ch["target"] not in ROLES:
            raise ValueError("bad role")
        adb.run("shell", "cmd", "role", "add-role-holder", "--user", u, f"android.app.role.{ch['target']}",
                check_package(ch["new"]))
    elif a == "warning":
        adb.shell(f"pm set-harmful-app-warning --user {u} {check_package(pkg)} {shq(ch['new'])}")
    elif a == "hibernate":
        adb.run("shell", "cmd", "app_hibernation", "set-state", "--user", u, check_package(pkg), "true")
    elif a == "airplane":
        adb.run("shell", "cmd", "connectivity", "airplane-mode", "enable")
    elif a == "quarantine_flag":
        adb.run("shell", "pm", "suspend-quarantine", "--user", u, check_package(pkg))
    elif a == "distracting":
        adb.run("shell", "pm", "set-distracting-restriction", "--user", u, "--flag", "hide-notifications",
                "--flag", "hide-from-suggestions", check_package(pkg))
    elif a == "bg_data":
        adb.run("shell", "cmd", "netpolicy", "add", "restrict-background-blacklist", str(int(ch["target"])))
    elif a == "sensor_privacy":
        if ch["target"] not in ("microphone", "camera"):
            raise ValueError("bad sensor")
        adb.run("shell", "cmd", "sensor_privacy", "enable", "0", ch["target"])
    elif a == "permflags":
        adb.run("shell", "pm", "set-permission-flags", "--user", u, check_package(pkg), NOTIF, "user-set", "user-fixed")
    elif a == "battery_exempt":
        adb.run("shell", "cmd", "deviceidle", "whitelist", f"-{check_package(pkg)}")
    elif a == "appop":
        adb.run("shell", "cmd", "appops", "set", "--user", u, *(["--uid"] if ch.get("uid") else []), check_package(pkg), ch["target"], ch["new"])
    elif a == "revoke":
        if not PERM_RE.match(ch["target"]):
            raise ValueError("bad permission")
        adb.run("shell", "pm", "revoke", "--user", u, check_package(pkg), ch["target"])
    elif a == "standby":
        adb.run("shell", "am", "set-standby-bucket", "--user", u, check_package(pkg), "restricted")
    elif a == "netblock":
        adb.run("shell", "cmd", "connectivity", "set-package-networking-enabled", "false", check_package(pkg))
    elif a == "chain3":
        adb.run("shell", "cmd", "connectivity", "set-chain3-enabled", "true")
    elif a == "wm":
        adb.run("shell", "wm", ch["target"] if ch["target"] in ("size", "density") else "size", "reset")
    elif a == "data_saver":
        adb.run("shell", "cmd", "netpolicy", "set", "restrict-background", "true")
    elif a == "device_config":
        ns, key = device_config_target(ch["target"])
        adb.run("shell", "cmd", "device_config", "delete", ns, key)
    elif a == "art_profile":
        adb.run("shell", "cmd", "package", "compile", "-m", "speed-profile", "-f", check_package(pkg), timeout=600)
    else:
        raise ValueError(a)


def _expected(ch: dict):
    if ch["action"] in ("setting", "device_config") and ch["new"] == "":
        return None                                   # an emptied list reads back as null
    return {"revoke": "revoked", "standby": "restricted", "netblock": "blocked",
            "listener": "disallowed", "hibernate": "hibernating", "battery_exempt": "normal", "airplane": "on",
            "quarantine_flag": "suspended", "distracting": "hidden", "bg_data": "blocked", "sensor_privacy": "on",
            "data_saver": "on", "chain3": "on", "art_profile": "speed-profile"}.get(ch["action"], ch["new"])


def _prior(ch: dict, value) -> dict:
    a = ch["action"]
    if a == "setting":
        return {"value": value}
    if a == "appop":
        return {"mode": value}
    if a == "revoke":
        return {"granted": True}
    if a == "standby":
        return {"bucket": value}
    if a == "netblock":
        return {"enabled": True}
    if a == "wm":
        return {"value": value}
    if a == "listener":
        return {"allowed": True}
    if a == "role":
        return {"holders": value.split(",") if value else []}
    if a == "warning":
        return {"text": value}
    if a == "hibernate":
        return {"hibernating": False}
    if a == "permflags":
        return {"fixed": False}
    if a == "airplane":
        return {"on": False}
    if a == "quarantine_flag":
        return {"suspended": False}
    if a == "distracting":
        return {"flags": 0}
    if a == "bg_data":
        return {"blocked": False}
    if a == "sensor_privacy":
        return {"on": False}
    if a == "battery_exempt":
        return {"exempt": True}
    if a in ("data_saver", "chain3"):
        return {"on": False}
    if a == "art_profile":
        return {"status": value}
    if a == "device_config":
        return {"value": value}
    return {"value": value}


def _prior_matches(ch: dict, prior: dict, now) -> bool:
    a = ch["action"]
    if a == "revoke":
        return now == "granted"
    if a == "netblock":
        return now == "enabled"
    if a == "listener":
        return now == "allowed"
    if a == "role":
        return now == (",".join(sorted(prior.get("holders") or [])) or None)
    if a == "warning":
        return now == prior.get("text")
    if a == "hibernate":
        return now == "awake"
    if a == "permflags":
        return now == "free"
    if a in ("airplane", "sensor_privacy"):
        return now == "off"
    if a == "quarantine_flag":
        return now == "normal"
    if a == "distracting":
        return now == "normal"
    if a == "bg_data":
        return now == "allowed"
    if a == "battery_exempt":
        return now == "exempt"
    if a in ("data_saver", "chain3"):
        return now == "off"
    if a == "art_profile":                        # --reset = back to the install state, not exactly the old one
        return now != "speed-profile" or prior.get("status") == "speed-profile"
    return now == (prior.get("value") if a in ("setting", "wm", "device_config") else prior.get("mode") if a == "appop" else prior.get("bucket"))


def undo_entry(adb: Adb, journal: Journal, entry: dict) -> bool:
    """Undo one lote-4 entry and re-read it (N-ADC-20). «chain3» goes back with the LAST app whose network is blocked."""
    if entry["state"] == "reverted":
        return True
    blocked = [e for e in journal.entries(states={"applied"}) if e["action"] == "netblock" and e is not entry]
    if entry["action"] == "chain3" and blocked:
        journal.set(entry, "applied", "sigue encendido: otra app bloqueada lo necesita; se apagará con la última")
        return True
    cmd = undo_command(entry)
    if cmd is None:
        journal.set(entry, "revert_failed", "se deshace a mano")
        return False
    where, args = cmd
    if where != "shell":
        raise ValueError("not a phone-side undo")
    adb.run("shell", *args)
    ch = {"action": entry["action"], "package": entry.get("package"), "target": entry.get("target"), "user": entry["user"]}
    ok = _prior_matches(ch, entry["prior"], settle(lambda: current(adb, ch), lambda v: _prior_matches(ch, entry["prior"], v)))
    journal.set(entry, "reverted" if ok else "revert_failed", "verificado" if ok else "no volvió al valor anterior")
    if ok and entry["action"] == "netblock" and not blocked:
        for e in journal.entries(states={"applied"}):
            if e["action"] == "chain3":
                undo_entry(adb, journal, e)
    return ok


def chain3_change(adb: Adb) -> list[dict]:
    """Per-app network rules only work while «chain 3» is on (Android 14+ has the switch; ad-cleaner `msa_net` turns it
    on every time, lote 10). Without that command in the help nothing is added."""
    if "set-chain3-enabled" not in adb.shell("cmd connectivity help"):
        return []
    return [{"action": "chain3", "target": "chain3", "new": "on"}]


# ---- planning ---------------------------------------------------------------------------------------

def _changes_for(adb: Adb, p, tid: str, pkg: str | None, user: int, host: str | None) -> tuple[list[dict], str | None]:
    """(changes, reason it cannot be done)."""
    if pkg is None:
        t = SETTINGS_TWEAKS[tid]
        if t.get("brands") and p.brand.lower() not in t["brands"]:
            return [], f"solo para {', '.join(sorted(t['brands']))}"
        if t.get("dynamic"):
            if tid == "device_config_undo":
                from .scan.insights import device_config_overrides
                return [{"action": "device_config", "target": f"{f['namespace']}/{f['key']}", "new": ""}
                        for f in device_config_overrides(adb)["forced"]], None
            return [x["change"] for x in (battery_defaults(adb) if tid == "battery_defaults" else speed_tricks(adb))], None
        if t.get("high_refresh"):
            top = max_refresh(adb)
            if top is None or top <= 61:
                return [], "la pantalla no pasa de 60 Hz (o no se pudo leer): no hace falta"
        if t.get("data_saver"):
            return [{"action": "data_saver", "target": "restrict-background", "new": "on"}], None
        if t.get("sensors"):
            if "sensor_privacy" not in adb.shell("cmd -l"):
                return [], "este Android no tiene el servicio de privacidad de sensores por ADB"
            return [{"action": "sensor_privacy", "target": s, "new": "on"} for s in ("microphone", "camera")], None
        if t.get("needs_host"):
            if not host or not valid_hostname(host):
                return [], "falta un servidor DNS válido (host)"
        if t.get("only_if_set") and any(read_setting(adb, ns, k) is None for ns, k, _v in t["keys"]):
            return [], "este móvil no tiene ese ajuste"
        return [{"action": "setting", "target": f"{ns}/{k}", "new": v.replace("{host}", host or "")} for ns, k, v in t["keys"]], None
    t = PACKAGE_TWEAKS[tid]
    if tid == "silence":
        out = [{"action": "revoke", "package": pkg, "target": NOTIF, "new": "revoked", "user": user}]
        if p.sdk >= 33:                       # H-32: and it cannot ask again (set-permission-flags is 13+)
            out.append({"action": "permflags", "package": pkg, "target": NOTIF, "new": "fixed", "user": user})
        return out, None
    if tid == "hibernate":
        held = keeps_awake(adb, pkg, user)
        if held:
            return [], f"{' y '.join(held)}: Android la despertaría al momento. Antes, quitarle esos accesos (disarm_plan)"
        return [{"action": "hibernate", "package": pkg, "new": "hibernating", "user": user}], None
    if tid == "quarantine_system":
        if "suspend-quarantine" not in adb.shell("pm help 2>&1"):
            return [], "este Android no tiene `pm suspend-quarantine`"
        return [{"action": "quarantine_flag", "package": pkg, "new": "suspended", "user": user}], None
    if tid == "art_profile":
        st = art_status(adb, pkg)
        if st in ("speed-profile", "speed", "everything"):
            return [], f"ya está compilada ({st}): no ganaría nada"
        return [{"action": "art_profile", "package": pkg, "new": "speed-profile", "user": user}], None
    if tid == "hide_distractions":
        return [{"action": "distracting", "package": pkg, "new": "hidden", "user": user}], None
    if tid == "no_background_data":
        m = re.search(r"uid:(\d+)", next((l for l in adb.pm(f"pm list packages -U --user {int(user)}").splitlines()
                                            if l.strip().startswith(f"package:{pkg} ") or l.strip() == f"package:{pkg}"), ""))
        if not m:
            return [], "no se pudo saber su identificador (uid)"
        uid_ = int(user) * 100000 + int(m.group(1)) % 100000
        return [{"action": "bg_data", "package": pkg, "target": str(uid_), "new": "blocked", "user": user}], None
    if tid == "no_battery_exemption":
        kind = battery_whitelist(adb).get(pkg)
        if kind and kind != "user":
            return [], "la exención la puso el propio sistema: no se toca"
        return [{"action": "battery_exempt", "package": pkg, "new": "normal", "user": user}], None
    if tid == "standby_restricted":
        if read_bucket(adb, pkg, user) == "exempted":
            return [], "está exenta del ahorro de batería: antes, no_battery_exemption"
        return [{"action": "standby", "package": pkg, "new": "restricted", "user": user}], None
    if tid == "no_network":
        if t["probe"] not in adb.shell("cmd connectivity help"):
            return [], "este Android no permite cortar la red por app desde ADB"
        return [*chain3_change(adb), {"action": "netblock", "package": pkg, "new": "blocked", "user": user}], None
    if tid == "change_home":
        out = adb.shell(f"cmd package query-activities --brief --user {int(user)} -a android.intent.action.MAIN -c android.intent.category.HOME")
        if pkg not in {l.strip().split("/")[0] for l in out.splitlines() if "/" in l}:
            return [], "esa app no es una pantalla de inicio"
        if len(role_holders(adb, "HOME", user)) != 1:
            return [], "no se puede leer cuál es la pantalla de inicio actual: se cambia a mano en Ajustes › Aplicaciones predeterminadas"
        return [{"action": "role", "package": role_holders(adb, "HOME", user)[0], "target": "HOME", "new": pkg, "user": user}], None
    if tid == "location_foreground":                     # the op alone does nothing since Android 10: it is a permission (I-30)
        if perm_granted(adb, pkg, user, BG_LOCATION) is None:
            return [], "no se puede leer el permiso de ubicación"
        if not perm_granted(adb, pkg, user, BG_LOCATION):
            return [], "no tiene la ubicación «siempre»: ya solo puede usarla abierta (o no la usa)"
        return [{"action": "revoke", "package": pkg, "target": BG_LOCATION, "new": "revoked", "user": user}], None
    if tid == "no_wake" and p.sdk >= 34:                  # there these two are permissions the app must have asked for
        asked = adb.shell(f"dumpsys package {check_package(pkg)}")
        t = {**t, "ops": [op for op in t["ops"] if f"android.permission.{op[0]}" in asked]}
        if not t["ops"]:
            return [], "no tiene permiso para encender la pantalla: no hace falta"
    ops = [op for op in t["ops"] if (len(op) < 3 or p.sdk >= op[2]) and read_appop(adb, pkg, op[0], user) is not None]
    if not ops:
        return [], "este Android no deja cambiarlo por ADB"
    return [{"action": "appop", "package": pkg, "target": op[0], "new": op[1], "user": user,
             **({"uid": True} if tid == "no_wake" and appop_by_uid(adb, pkg, op[0], user) else {})} for op in ops], None


def fill_changes(adb: Adb, journal: Journal, row: dict, changes: list[dict], user: int, why: str | None = None) -> None:
    """Read the current value of every change, keep the ORIGINAL prior (N-ADC-21) and give the row its status."""
    for ch in changes:
        ch.setdefault("user", user)
        try:
            now = current(adb, ch)
        except (AdbError, ValueError) as exc:
            why = f"no se puede leer el valor actual ({exc})"
            break
        if now is None and ch["action"] in ("revoke", "netblock", "standby", "hibernate", "permflags", "distracting",
                                            "data_saver", "chain3", "sensor_privacy", "appop"):
            why = "no se puede leer el estado actual: no se cambia a ciegas"
            break
        orig = journal.original(ch["action"], ch.get("target"), ch.get("package"), user)
        ch["current"] = now
        ch["prior"] = orig if orig is not None else {**_prior(ch, now), **({"uid": True} if ch.get("uid") else {})}
        ch["already"] = now == _expected(ch)
    row["changes"] = changes
    if why:
        row["status"], row["reason"] = "UNSUPPORTED", why
    elif not changes or all(c["already"] for c in changes):
        row["status"], row["reason"] = "SKIP", "ya está así"
    else:
        row["status"], row["reason"] = "APPLY", "listo para aplicar si la persona lo aprueba"


def save_tweak_plan(adb: Adb, p, rows: list[dict], user: int) -> dict:
    """Store a `tweak` plan (30 min, tied to this phone and build)."""
    now = datetime.now()
    plan = {"plan_id": "p-" + secrets.token_hex(4), "kind": "tweak", "created": now.isoformat(timespec="seconds"),
            "expires": (now + timedelta(minutes=30)).isoformat(timespec="seconds"), "device_key": p.device_key,
            "serial": adb.serial, "fingerprint_id": fingerprint_id(p.props.get("fingerprint", "")), "user": user,
            "rows": rows, "counts": {s: sum(1 for r in rows if r["status"] == s)
                                     for s in ("APPLY", "ASK", "SKIP", "BLOCKED", "MISSING", "UNSUPPORTED")}}
    blockers = before_changes(p)                       # F-0.14: Xiaomi's second switch, said before trying
    if blockers:
        plan["warnings"] = blockers
    write_json(device_dir(p.device_key) / "plans" / f"{plan['plan_id']}.json", plan)
    return plan


def create_tweak_plan(adb: Adb, tweaks: list[str], packages: list[str] | None = None, user: int = 0,
                      dns_host: str | None = None) -> dict:
    """Plan of tweaks (saved like plan_create, expires in 30 min). Row ids: `<tweak>` or `<tweak>:<package>`."""
    p = probe(adb)
    live = live_protection(p)
    journal = Journal(p.device_key)
    installed = {l[8:].strip() for l in adb.pm(f"pm list packages --user {int(user)}").splitlines() if l.startswith("package:")}
    alarms = alarm_apps(adb, user) if ALARM_SAFE & set(tweaks) else set()
    rows = []
    for tid in tweaks:
        if tid not in SETTINGS_TWEAKS and tid not in PACKAGE_TWEAKS:
            raise InvalidArgument(f"tweak desconocido {tid!r}; existen: {sorted(SETTINGS_TWEAKS) + sorted(PACKAGE_TWEAKS)}")
        meta = SETTINGS_TWEAKS.get(tid) or PACKAGE_TWEAKS[tid]
        targets = [None] if tid in SETTINGS_TWEAKS else [check_package(x) for x in (packages or [])]
        if tid in PACKAGE_TWEAKS and not targets:
            raise InvalidArgument(f"{tid} necesita la lista de apps (packages)")
        for pkg in targets:
            row = {"row": tid if pkg is None else f"{tid}:{pkg}", "tweak": tid, "package": pkg, "title": meta["title"],
                   "risk": meta["risk"], "changes": []}
            why = None
            if meta.get("min_sdk") and p.sdk < meta["min_sdk"]:
                why = f"necesita Android con SDK {meta['min_sdk']} o más"
            elif pkg and pkg not in installed:
                row["status"], row["reason"] = "MISSING", "no está instalada para este usuario"
                rows.append(row)
                continue
            elif pkg and tid != "change_home" and protection_reason(pkg, live):     # becoming Home harms nobody
                row["status"], row["reason"] = "BLOCKED", protection_reason(pkg, live)
                rows.append(row)
                continue
            elif tid in ALARM_SAFE and pkg and (ALARM_LIKE.search(pkg) or pkg in alarms):
                why = "es o parece una app de alarmas, sueño o medicación: si se limita, puede no sonar a su hora"
            changes = []
            if not why:
                changes, why = _changes_for(adb, p, tid, pkg, user, dns_host)
            fill_changes(adb, journal, row, changes, user, why)
            if row["status"] == "APPLY" and tid == "private_dns" and dns_host not in {h for h, _w in DNS_PROVIDERS.values()}:
                row["status"], row["reason"] = "ASK", "servidor DNS que no está en la lista de conocidos: confirmar con la persona"
            rows.append(row)
    return save_tweak_plan(adb, p, rows, user)


def change_rows_plan(adb: Adb, changes: list[dict], tweak: str, reason: str, priors: dict | None = None) -> dict:
    """A tweak plan from loose changes (selection import N-CYP-15, reapply after an update F-4.10). Each change is
    re-checked on THIS phone: installed, protected, current value. `priors[i]` keeps the ORIGINAL prior of the
    journal (N-ADC-21); otherwise this phone's own current value becomes the prior."""
    p = probe(adb)
    live = live_protection(p)
    journal = Journal(p.device_key)
    installed = {l[8:].strip() for l in adb.pm("pm list packages --user 0").splitlines() if l.startswith("package:")}
    rows = []
    for i, c in enumerate(changes):
        ch = {"action": c["action"], "package": c.get("package"), "target": c.get("target"), "new": c.get("new"), "user": 0}
        pkg = ch["package"]
        row = {"row": f"{tweak}:{i + 1}", "tweak": tweak, "package": pkg,
               "title": f"{c['action']} {pkg or ch['target']}", "risk": "el mismo que en el móvil de origen", "changes": [ch]}
        if pkg and pkg not in installed:
            row.update(status="MISSING", reason="no está instalada en este móvil")
        elif pkg and protection_reason(pkg, live):
            row.update(status="BLOCKED", reason=protection_reason(pkg, live))
        else:
            if ch["action"] == "bg_data" and not str(ch.get("target") or "").isdigit():
                m = re.search(r"uid:(\d+)", next((l for l in adb.pm("pm list packages -U --user 0").splitlines()
                                                    if l.strip().startswith(f"package:{pkg} ")), ""))
                if not m:
                    row.update(status="UNSUPPORTED", reason="no se pudo saber su uid")
                    rows.append(row)
                    continue
                ch["target"] = m.group(1)
            try:
                now = current(adb, ch)
            except (AdbError, ValueError) as exc:
                row.update(status="UNSUPPORTED", reason=f"no se puede leer ({str(exc)[:80]})")
                rows.append(row)
                continue
            orig = (priors or {}).get(i) or journal.original(ch["action"], ch.get("target"), pkg, 0)
            ch["current"], ch["prior"] = now, orig if orig is not None else _prior(ch, now)
            ch["already"] = now == _expected(ch)
            row.update(status="SKIP" if ch["already"] else "APPLY", reason="ya está así" if ch["already"] else reason)
            if ch["action"] == "netblock" and not ch["already"]:
                for c3 in chain3_change(adb):                      # without it the rule exists but blocks nothing
                    now = current(adb, c3)
                    c3.update(user=0, current=now, prior=_prior(c3, now), already=now == "on")
                    if now is not None:
                        row["changes"] = [c3, ch]
        rows.append(row)
    return save_tweak_plan(adb, p, rows, 0)


def _give_back(adb: Adb, journal: Journal, e: dict, why: str, untouched: bool) -> None:
    """A write that did not read back as expected may still have changed something (the READ failed, or it lands later): ALWAYS
    put the old value back before calling it «failed»; if that fails too it stays open, so `restore` tries again (N-ADC-30,
    lote 10). `untouched` (it read the same as before) only softens a failed undo: there was nothing to give back."""
    try:
        back = undo_entry(adb, journal, e)
    except (AdbError, ValueError):
        back = False
    if not back and not untouched:
        journal.set(e, "revert_failed", f"{why}; no se pudo devolver: repetir restore")
        return
    why += "; devuelto a como estaba" if back else ""
    journal.set(e, "failed", why)


def apply_tweak_plan(adb: Adb, p, plan: dict, approved: list[str], protocol_ok: bool = False) -> dict:
    """Apply approved rows; each row all or nothing; private DNS verified; health checks at the end."""
    from .actions import essentials, health_checks
    rows = {r["row"]: r for r in plan["rows"]}
    todo = []
    for rid in approved:
        r = rows.get(rid)
        if not r:
            raise Refused(f"{rid} no está en el plan {plan['plan_id']}.")
        if r["status"] not in ("APPLY", "ASK"):
            raise Refused(f"{rid} está como {r['status']}: no se aplica ({r['reason']}).")
        if r.get("needs_protocol") and not protocol_ok:
            raise Refused(f"{rid} es stalkerware/vigilancia: aplica antes el protocolo y repite con protocol_ok=true.")
        todo.append(r)
    journal = Journal(p.device_key)
    live = live_protection(p)
    results, done_entries = [], []
    worked = essentials(adb)
    for r in todo:
        if r["tweak"] == "disarm":
            from .guards import protected_data
            if r["package"] in protected_data()["exact"]:      # a disarm target may hold a role: its own guard
                results.append({"row": r["row"], "result": "refused", "reason": "protegida"})
                continue
        elif r["package"] and r["tweak"] != "change_home" and protection_reason(r["package"], live):
            results.append({"row": r["row"], "result": "refused", "reason": protection_reason(r["package"], live)})
            continue
        row_entries, ok, detail = [], True, ""
        for ch in r["changes"]:
            if ch["already"]:
                continue
            e = journal.add(plan["plan_id"], ch["action"], ch.get("package"), ch.get("user", 0), ch["prior"],
                            target=ch.get("target"), new=ch["new"])
            try:
                _write(adb, ch)
                now = settle(lambda: current(adb, ch), lambda v: v == _expected(ch))
                if ch["action"] == "hibernate" and now == "hibernating":       # is it still asleep a moment later? (I-30)
                    time.sleep(1.5)
                    now = current(adb, ch)
            except AdbError as exc:
                now, detail = None, str(exc)[:200]
            if now == _expected(ch):
                journal.set(e, "applied", "releído: cambió")
                row_entries.append(e)
            else:
                why = detail or f"el móvil no cambió (sigue en {now!r}): lo ignora"
                _give_back(adb, journal, e, why, untouched=now is not None and now == ch["current"])
                detail = ("la app aún no tiene perfil de uso (recién instalada o casi sin usar): Android la compilará solo"
                          if ch["action"] == "art_profile" and now == "verify" else f"{ch['action']} {ch.get('target') or ''}: {why}")
                ok = False
                break
        if ok and r["tweak"] == "private_dns" and row_entries:
            online = False
            for _ in range(3):
                time.sleep(2)
                if dns_check(adb)["online"]:
                    online = True
                    break
            if not online:
                ok, detail = False, "con ese DNS el móvil se quedaba sin Internet: deshecho al momento (N-CYA-10)"
        if not ok:
            for e in reversed(row_entries):
                undo_entry(adb, journal, e)
            results.append({"row": r["row"], "result": "rolled_back", "reason": detail or "una de sus escrituras no se aplicó: todo o nada"})
            continue
        done_entries += row_entries
        results.append({"row": r["row"], "result": "applied" if row_entries else "already", "writes": len(row_entries)})
    ime = p.ime.split("/")[0] if "/" in p.ime else ""
    problems = health_checks(adb, ime, worked)
    if problems:
        for e in reversed(done_entries):
            undo_entry(adb, journal, e)
        for x in results:
            if x["result"] == "applied":
                x["result"] = "rolled_back"
    return {"plan_id": plan["plan_id"], "results": results, "health_problems": problems,
            "done": sum(1 for x in results if x["result"] == "applied")}


def lock_down(adb: Adb, confirm: bool = False) -> dict:
    """Switch off wireless debugging, developer options and USB debugging (F-4.18, rule 12). Last step of a
    session: afterwards droidclean cannot reach the phone and nothing of this can be undone over ADB."""
    if not confirm:
        raise Refused("Esto apaga la depuración: droidclean dejará de ver el móvil. Pide permiso (confirm=true).")
    p = probe(adb)
    check_writable(p)
    journal = Journal(p.device_key)
    sent = []
    for key in ("adb_wifi_enabled", "development_settings_enabled", "adb_enabled"):
        ch = {"action": "lockdown", "target": f"global/{key}", "new": "0"}
        prior = read_setting(adb, "global", key)
        e = journal.add("lockdown", "lockdown", None, 0, {"value": prior}, target=ch["target"], new="0")
        try:
            _write(adb, ch)
            journal.set(e, "applied", "enviado (no se puede releer: ADB se apaga)" if key == "adb_enabled" else "enviado")
        except AdbError as exc:
            journal.set(e, "applied" if key == "adb_enabled" else "failed", str(exc)[:200])
        sent.append(key)
    return {"sent": sent, "note": "Para volver a usar droidclean: Ajustes > Información del teléfono > tocar 7 veces "
                                  "«Número de compilación» y activar «Depuración USB». Si este ordenador no es de confianza, ANTES de "
                                  "apagarla hay que tocar «Revocar autorizaciones de depuración USB» en Opciones de desarrollador "
                                  "(no se puede por ADB; en Android 10 no caducan solas)."}


def isolate(adb: Adb, confirm: bool = False) -> dict:
    """Airplane mode while evidence of a stalkerware is kept (H-27, S-12): the spy app can no longer send
    anything or receive orders. Undo with restore. Refused over wireless ADB (the link itself would drop)."""
    if not confirm:
        raise Refused("El modo avión corta llamadas, SMS y datos (el 112 sigue funcionando). Pide permiso (confirm=true).")
    if ":" in adb.serial or "adb-tls" in adb.serial:
        raise Refused("Estás conectado por Wi-Fi: el modo avión cortaría la conexión con el móvil. Usa el cable USB.")
    p = probe(adb)
    check_writable(p)
    ch = {"action": "airplane", "target": "airplane", "new": "on"}
    now = current(adb, ch)
    if now is None:
        raise Refused("Este Android no deja leer el modo avión por ADB: actívalo a mano desde los ajustes rápidos.")
    if now == "on":
        return {"result": "already", "note": "El modo avión ya estaba activado."}
    journal = Journal(p.device_key)
    e = journal.add("isolate", "airplane", None, 0, {"on": False}, target="airplane", new="on")
    _write(adb, ch)
    ok = current(adb, ch) == "on"
    journal.set(e, "applied" if ok else "failed", "releído" if ok else "el móvil no lo activó")
    return {"result": "isolated" if ok else "failed", "entry": e["id"],
            "note": "Guarda las pruebas ahora (report_create, screen_record). Para volver: restore (o quitar el modo avión a mano)."}


FIREWALL_GUIDE = (  # H-39: droidclean never installs anything (D-06); this is advice for the person
    "Si quieres cortar Internet app por app (más de lo que permite ADB), instala TÚ un cortafuegos sin root: "
    "RethinkDNS (código abierto, Apache-2.0) o NetGuard (GPL-3.0), desde F-Droid o Play. Funcionan como una VPN local: "
    "ocupan la ranura de VPN, así que no se pueden usar a la vez con otra VPN. En RethinkDNS, modo «DNS y cortafuegos»; "
    "bloquea por app los datos móviles, el Wi-Fi o ambos.")


def art_cleanup(adb: Adb, confirm: bool = False) -> dict:
    """Free space taken by orphaned compiled code (H-34, `pm art cleanup`, Android 14+). Nothing personal is
    deleted and nothing needs undoing; measured before and after (F-2.9)."""
    if not confirm:
        raise Refused("Limpieza de mantenimiento: pide permiso a la persona (confirm=true).")
    p = probe(adb)
    check_writable(p)
    if p.sdk < 34:
        raise Refused("`pm art cleanup` existe desde Android 14.")
    def free_kb():
        lines = adb.shell("df -k /data").splitlines()
        parts = lines[-1].split() if len(lines) > 1 else []
        return int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else None
    before = free_kb()
    journal = Journal(p.device_key)
    e = journal.add("maintenance", "maintenance", None, 0, {}, target="art_cleanup", new="done")
    out = adb.shell("pm art cleanup 2>&1", timeout=600).strip()
    after = free_kb()
    journal.set(e, "applied", out[:200])
    freed = (after - before) // 1024 if before is not None and after is not None else None
    return {"output": out[:300], "freed_mb": freed,
            "note": "Medido con `df` de /data antes y después; otras apps pueden haber escrito mientras tanto."}


def flash_maintenance(adb: Adb, confirm: bool = False) -> dict:
    """O-09: run now the flash maintenance Android does at night (`sm idle-maint run`: trim and compaction). Only
    while CHARGING; nothing to undo (journal «maintenance»). Android already does it daily: rarely noticeable."""
    if not confirm:
        raise Refused("Mantenimiento de la memoria: pide permiso a la persona (confirm=true).")
    p = probe(adb)
    check_writable(p)
    if not re.search(r"(AC|USB|Wireless) powered:\s*true", adb.shell("dumpsys battery")):
        raise Refused("Solo con el móvil cargando (es trabajo intenso de unos minutos).")
    if "idle-maint" not in adb.shell("sm 2>&1"):
        raise Refused("Este Android no ofrece `sm idle-maint` por ADB.")
    from .scan.bench import parse_latency
    before = parse_latency(adb.shell("dumpsys diskstats", timeout=60))["write_latency_ms"]
    journal = Journal(p.device_key)
    e = journal.add("maintenance", "maintenance", None, 0, {}, target="idle_maint", new="done")
    out = adb.shell("sm idle-maint run 2>&1", timeout=900).strip()
    journal.set(e, "applied", out[:200])
    after = parse_latency(adb.shell("dumpsys diskstats", timeout=60))["write_latency_ms"]
    return {"output": out[:300], "write_latency_ms_before": before, "write_latency_ms_after": after,
            "note": "Android ya lo hace cada noche cargando y en reposo; si la latencia no baja, no había nada que mejorar."}


def trim_caches(adb: Adb, confirm: bool = False) -> dict:
    """F-4.19: ask Android to free app caches (`pm trim-caches`): caches are rebuilt by the apps, nothing personal is lost.
    Measured before and after; journaled as maintenance (no undo, like H-34)."""
    if not confirm:
        raise Refused("Liberar cachés: pregunta antes a la persona (confirm=true). Las apps las regeneran.")
    p = probe(adb)
    check_writable(p)
    from .scan.storage import _df
    before = _df(adb, "/data")
    j = Journal(p.device_key)
    e = j.add("maintenance", "maintenance", None, 0, {}, target="trim_caches")
    adb.run("shell", "pm", "trim-caches", "999999999999")
    after = _df(adb, "/data")
    freed = round(((after or {}).get("free_gb", 0) - (before or {}).get("free_gb", 0)) * 1024)
    j.set(e, "applied", f"liberados ~{freed} MB")
    return {"freed_mb": max(freed, 0), "before": before, "after": after}
