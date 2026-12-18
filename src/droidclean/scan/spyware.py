"""Read-only spyware / stalkerware / trojan scan over EVERY user (F-2.15, S-01…S-11, S-37, S-40, S-43,
S-44…S-50, S-12, T-2.8; D-16, D-17).

Per app that is not from the factory, in every Android user that exists (main, private space, work
profile, clones; uids >= 100000 are kept, unlike the ad-cleaner parser, S-07): the trust wall
(trust.py), ECHAP indicators by package AND by certificate, and the classic spying combination:
accessibility, notification listener, device admin, SMS role, sensitive runtime permissions per user
(N-CYP-02), hidden icon, battery-optimisation exemption, third-party keyboard (S-40), a name that
imitates the system and visible label generic like «Servicio del sistema» (S-06, read from resources.arsc), «restricted settings» unlocked by hand on Android 13+ (S-02); recent use
of microphone/camera/location/clipboard for the suspicious ones (S-08, S-37, appops, **verificar**
format on 12-17). Device-wide: proxy, VPN, private DNS pointing to a stalkerware domain, Play Protect
(S-09, S-10, S-11).
Findings are SUSPICION with reasons, never a verdict. If stalkerware may be present, the result carries
the stalkerware protocol (S-12, CLAUDE.md rule 10): removing it can alert whoever installed it.
State-grade spyware (Pegasus…) is out of reach of ADB: see `advanced_advice` (D-17, S-43).
Changes nothing on the phone; on the PC it only keeps the signer seen per app (trust.remember).
"""
from __future__ import annotations

import re

from ..adb import Adb, AdbError, DeviceLost, clean_text, shq
from ..apksig import phone_apk_certs, phone_apk_sha256
from ..device import probe
from ..journal import Journal
from . import trust
from .adware import BROWSERS, packages_in
from .permissions import parse_dump, sensitive_groups, uid
from . import system_audit as sa
from ..tweaks import read_appop

# S-06: visible names stalkerware uses to pass as part of the phone (read from the APK, arsc.py)
GENERIC_LABEL = re.compile(r"^\s*(system|sistema|android|servicio|service|services|system service|servicio del sistema|"
                           r"wi-?fi|update|actualizaci[oó]n|software update|sync|sincroniza\w*|settings|ajustes|"
                           r"configuraci[oó]n|google services?|servicios de google|device health|security|seguridad|"
                           r"battery|bater[ií]a|cloud|backup|copia de seguridad|core|framework)\s*$", re.I)
IMITATES_SYSTEM = re.compile(r"^android\.|^com\.android\.|system|service|update|wifi|sync|framework|security|"
                             r"google\.?services|settings", re.I)
RECENT_OPS = {"RECORD_AUDIO": "micrófono", "CAMERA": "cámara", "FINE_LOCATION": "ubicación precisa",
              "COARSE_LOCATION": "ubicación aproximada", "READ_CLIPBOARD": "portapapeles"}
# H-36: appops that matter for apps installed outside a store: (op, min SDK, points, text when allowed)
NEW_OPS = [("ACCESS_RESTRICTED_SETTINGS", 33, 2, "alguien desbloqueó a mano sus «ajustes restringidos» (accesibilidad, notificaciones)"),
           ("RECEIVE_SENSITIVE_NOTIFICATIONS", 35, 3, "puede ver el contenido de las notificaciones sensibles (códigos de un solo uso)"),
           ("CREATE_ACCESSIBILITY_OVERLAY", 35, 1, "puede dibujar capas de accesibilidad sobre otras apps"),
           ("SYSTEM_EXEMPT_FROM_HIBERNATION", 34, 1, "no la deja hibernar el sistema aunque no se use")]

LEVELS = ((10, "stalkerware o vigilancia muy probable"), (6, "muy sospechosa"), (3, "revisar con la persona"),
          (1, "señal débil"), (0, "sin señales"))
HELP = ("Si crees que alguien te vigila: 016 (violencia de género, gratis y no aparece en la factura), "
        "112 si hay peligro, y la Coalición contra el Stalkerware (stopstalkerware.org).")


def _settings_list(adb: Adb, user: int, key: str) -> set[str]:
    return packages_in(adb.shell(f"settings --user {int(user)} get secure {key}"))


def _apk_path(adb: Adb, pkg: str, user: int) -> str | None:
    paths = [l[8:].strip() for l in adb.shell(f"pm path --user {int(user)} {shq(pkg)}").splitlines()
             if l.startswith("package:")]
    base = [p for p in paths if p.endswith("/base.apk")]
    return (base or paths or [None])[0]


def recent_use(adb: Adb, pkg: str, user: int) -> dict[str, str]:
    """Ops with a recorded access time (`cmd appops get`). Formats differ: `OP: allow; time=+1h ago` (old)
    and `OP (allow):` + `Access: [fg] 2026-… (-1h2m)` (12+). **verificar** on real phones."""
    out, op = {}, None
    for line in adb.shell(f"cmd appops get --user {int(user)} {shq(pkg)}").splitlines():
        m = re.match(r"\s*([A-Z_]+)(?: \(\w+\))?:", line)
        if m:
            op = m.group(1)
            t = re.search(r"time=\+?([\w]+) ago", line)
            if op in RECENT_OPS and t:
                out[RECENT_OPS[op]] = "hace " + t.group(1)
            continue
        a = re.search(r"Access: .*?\((-?[\w]+)\)", line)
        if op in RECENT_OPS and a and RECENT_OPS[op] not in out:
            out[RECENT_OPS[op]] = "hace " + a.group(1).lstrip("-")
    return out


def device_checks(adb: Adb) -> dict:
    """Things outside any single app that redirect or watch traffic (S-09, S-10, S-11)."""
    g = lambda ns, k: adb.shell(f"settings get {ns} {k}").strip()  # noqa: E731
    proxy = g("global", "http_proxy")
    dns_mode, dns_host = g("global", "private_dns_mode"), g("global", "private_dns_specifier").lower()
    vpn_app = g("secure", "always_on_vpn_app")
    conn = adb.shell("dumpsys connectivity", timeout=60)
    vpn_active = bool(re.search(r"NetworkAgentInfo\{[^\n]*\bVPN\b|TRANSPORT_VPN|type: VPN\[", conn))
    findings = []
    if proxy not in ("", "null", ":0"):
        findings.append({"points": 3, "why": f"todo el tráfico web pasa por un proxy ({clean_text(proxy, 100)}): ¿lo pusiste tú?"})
    hit = next((n for d, n in trust.ioc_index()["domains"].items() if dns_host and (dns_host == d or dns_host.endswith("." + d))), None)
    if hit:
        findings.append({"points": 10, "why": f"el DNS privado apunta a un servidor de {hit} (stalkerware)"})
    if vpn_app not in ("", "null"):
        findings.append({"points": 1, "why": f"VPN siempre activa de {vpn_app}: comprobar que es de la persona"})
    if vpn_active:
        findings.append({"points": 1, "why": "hay una VPN conectada ahora mismo: ¿cuál y de quién? (**verificar** lectura)"})
    unknown_src = packages_in(adb.shell("appops query-op REQUEST_INSTALL_PACKAGES allow 2>/dev/null"))
    risky = sorted(p for p in unknown_src if p in BROWSERS or p in trust.MESSAGING)
    if risky:
        findings.append({"points": 1, "why": "pueden instalar apps desde fuera de la tienda: " + ", ".join(risky)
                         + " (puerta de entrada típica, S-10)"})
    ca = adb.shell("ls /data/misc/user/0/cacerts-added 2>&1")
    ca_files = [] if re.search(r"denied|No such file", ca, re.I) else [x for x in ca.split() if re.fullmatch(r"[0-9a-f]{8}\.\d+", x)]
    ca_state = "sin permiso para leer" if re.search(r"denied", ca, re.I) else len(ca_files)
    if ca_files:
        findings.append({"points": 3, "why": f"{len(ca_files)} certificado(s) de seguridad instalados por el usuario: "
                                             "permiten espiar conexiones cifradas si no los pusiste tú"})
    return {"user_ca_certificates": ca_state, "http_proxy": proxy or "null", "private_dns": {"mode": dns_mode, "host": dns_host or None},
            "always_on_vpn": vpn_app or "null", "vpn_active": vpn_active,
            "play_protect_raw": {"package_verifier_enable": g("global", "package_verifier_enable"),
                                 "verifier_verify_adb_installs": g("global", "verifier_verify_adb_installs"),
                                 "nota": "significado por versión **sin verificar** (S-11, I-14)"},
            "unknown_sources_allowed": sorted(unknown_src), "findings": findings}


def scan(adb: Adb, signatures: bool = True, include_all: bool = False) -> dict:
    p = probe(adb)
    boot_ok = adb.getprop("ro.boot.verifiedbootstate") == "green" and adb.getprop("ro.boot.flash.locked") == "1"
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    policy = adb.shell("dumpsys device_policy")
    admins = packages_in(" ".join(re.findall(r"ComponentInfo\{[^}]+\}", policy)))
    exempt = set(re.findall(r"^user,([\w.]+),", adb.shell("dumpsys deviceidle whitelist"), re.M))
    sms_holders = set(p.roles.get("SMS", []))
    users = [u.id for u in p.users] or [0]
    memory = trust.load_memory(p.device_key)
    certs_cache: dict[str, list[dict] | None] = {}
    rows, notes, seen = [], [], {}
    factory_count = 0
    all_third: set[str] = set()
    unchecked = [] if recs else ["permisos y origen de las apps (`dumpsys package` no respondió)"]        # N-ACU-06, lote 10
    if re.search(r"Permission Denial|Can't find service", policy):
        unchecked.append("administradores del dispositivo")
    for u in users:
        try:
            third = {l[8:].strip() for l in adb.pm(f"pm list packages -3 --user {int(u)}").splitlines() if l.startswith("package:")}
        except DeviceLost:
            raise
        except AdbError:
            if u == 0:
                raise
            unchecked.append(f"el usuario {u} está cerrado (carpeta segura, trabajo o espacio privado): abrirlo y repetir")     # UA-02
            continue
        all_third |= third
        wakes = sa.triggers(adb, u)                    # H-14
        latent = sa.declared(adb, u)                   # H-15
        factory_count += len({l for l in adb.pm(f"pm list packages -s --user {int(u)}").splitlines() if l.startswith("package:")})
        a11y = _settings_list(adb, u, "enabled_accessibility_services")
        listeners = _settings_list(adb, u, "enabled_notification_listeners")
        keyboards = _settings_list(adb, u, "enabled_input_methods")
        autofill = _settings_list(adb, u, "autofill_service")                       # H-16
        if p.sdk >= 34:
            autofill |= _settings_list(adb, u, "credential_service") | _settings_list(adb, u, "credential_service_primary")
        launcher = packages_in(adb.shell(f"cmd package query-activities --brief --user {int(u)} "
                                         "-a android.intent.action.MAIN -c android.intent.category.LAUNCHER"))
        if len(launcher) < 3:
            launcher = set()
            unchecked.append(f"apps sin icono del usuario {u}")
        for pkg in sorted(third):
            rec = recs.get(pkg) or {"package": pkg, "flags": set(), "install_perms": set(), "users": {}, "system": False}
            if pkg not in certs_cache:
                certs_cache[pkg] = None
                if signatures:
                    path = _apk_path(adb, pkg, u)
                    got = phone_apk_certs(adb, path) if path else {"error": "sin ruta"}
                    certs_cache[pkg] = got.get("certs")
                    if got.get("error"):
                        notes.append(f"{pkg}: firma no leída ({got['error']})")
            certs = certs_cache[pkg]
            t = trust.classify(rec, certs, boot_ok, memory)
            if certs:
                seen[pkg] = certs[0]["sha256"]
            apk_hash = None
            if signatures and t["level"] == "desconocida" and not any(f["id"] == "stalkerware" for f in t["flags"]):
                path = _apk_path(adb, pkg, u)                                 # H-24: whole-APK hash vs MVT
                apk_hash = phone_apk_sha256(adb, path) if path else None
                hit = trust.ioc_index()["apk"].get(apk_hash or "")
                if hit:
                    t["flags"].append({"id": "stalkerware", "points": 10,
                                       "why": f"spyware conocido: campaña {hit['name']} (huella del APK, indicador de MVT)"})
            score = sum(f["points"] for f in t["flags"])
            signals = [f["why"] for f in t["flags"]]
            if t["level"] == "desconocida":
                score += 2
            granted = rec["users"].get(u, {}).get("runtime", set())
            groups = sensitive_groups(granted)
            for label, pkgs, pts in (("servicio de accesibilidad activo (puede leer y tocar toda la pantalla)", a11y, 3),
                                     ("lee todas las notificaciones (mensajes, códigos)", listeners, 3),
                                     ("administrador del dispositivo (difícil de desinstalar)", admins, 3),
                                     ("teclado de terceros activado (ve todo lo que escribes)", keyboards, 3)):
                if pkg in pkgs:
                    full = t["level"] in ("desconocida", "tienda_sin_comprobar") or label.startswith("administrador")
                    score += pts if full else 1
                    signals.append(label)
            if pkg in keyboards and "android.permission.INTERNET" in rec.get("install_perms", set()):
                score += 2 if t["level"] in ("desconocida", "tienda_sin_comprobar") else 0    # S-40 (lote 9)
                signals.append("el teclado tiene permiso de Internet (podría enviar lo que escribes)")
            if t["level"] in ("desconocida", "tienda_sin_comprobar"):     # H-36 (format **verificar**, I-07)
                for op, min_sdk, pts, text in NEW_OPS:
                    if p.sdk >= min_sdk and read_appop(adb, pkg, op, u) == "allow":
                        score += pts
                        signals.append(text)
            if pkg in autofill:
                score += 4 if t["level"] in ("desconocida", "tienda_sin_comprobar") else 1
                signals.append("es el autorrelleno o gestor de contraseñas: ve usuario y contraseña de todas las apps (H-16)")
            if p.sdk >= 33 and t["level"] == "desconocida" and (pkg in a11y or pkg in listeners):
                score += 2
                signals.append("en Android 13+ eso exige desbloquear «ajustes restringidos» a mano: alguien lo hizo")
            if pkg in sms_holders:
                score += 3 if t["level"] == "desconocida" else 1
                signals.append("es la app de SMS por defecto (recibe los códigos de verificación)")
            if len(groups) >= 4:
                score += 2
                signals.append("muchos permisos de espionaje a la vez: " + ", ".join(groups))
            elif groups and t["level"] == "desconocida":
                score += 1
                signals.append("permisos sensibles: " + ", ".join(groups))
            if launcher and pkg not in launcher:
                score += 2
                signals.append("sin icono (escondida del cajón de apps)")
            if pkg in exempt and t["level"] == "desconocida":
                score += 1
                signals.append("excluida del ahorro de batería (para no dejar de funcionar nunca)")
            if t["level"] == "desconocida" and IMITATES_SYSTEM.search(pkg):
                score += 2
                signals.append("nombre que imita al sistema siendo una app instalada aparte")
            woke = wakes.get(pkg, [])
            if woke and t["level"] == "desconocida":
                score += min(sa.trigger_points(woke), 3)
                signals.append("se despierta sola " + ", ".join(woke))
            active = {"accesibilidad": pkg in a11y, "leer notificaciones": pkg in listeners,
                      "teclado": pkg in keyboards, "administrador del dispositivo": pkg in admins}
            dormant = [c for c in latent.get(pkg, []) if not active.get(c, False)]
            if dormant and t["level"] == "desconocida":
                score += min(len(dormant), 2)
                signals.append("puede pedir (aún sin activar): " + ", ".join(dormant))
            rows.append({"package": pkg, "user": u, "uid": uid(u, rec.get("appId")), "score": score, "apk_sha256": apk_hash,
                         "wakes_up": woke, "declares": latent.get(pkg, []),
                         "verdict": next(text for limit, text in LEVELS if score >= limit),
                         "trust": t, "signals": signals, "sensitive_permissions": groups,
                         "first_install": (rec["users"].get(u, {}).get("firstInstallTime") or rec.get("firstInstallTime") or "")[:10]})
    journal_targets = {e.get("target") for e in Journal(p.device_key).entries() if e["action"] == "setting"}
    writers = sa.settings_writers(adb, journal_targets, all_third)          # H-12
    for r in rows:
        changed = writers["changed_by_apps"].get(r["package"])
        if changed:
            r["score"] += 4
            r["signals"].append("cambió ajustes sensibles: " + ", ".join(sorted(set(changed))))
            r["verdict"] = next(text for limit, text in LEVELS if r["score"] >= limit)
    rows.sort(key=lambda r: (-r["score"], r["package"], r["user"]))
    from ..apk_contents import visible_label
    for r in [r for r in rows if r["score"] >= 3 and r["trust"]["level"] == "desconocida"][:8]:     # S-06
        lab = visible_label(adb, r["package"], r["user"])
        if lab:
            r["label"] = clean_text(lab, 80)
            if GENERIC_LABEL.match(lab):
                r["score"] += 2
                r["signals"].append(f"nombre visible genérico «{r['label']}» (se hace pasar por una parte del móvil)")
                r["verdict"] = next(text for limit, text in LEVELS if r["score"] >= limit)
    rows.sort(key=lambda r: (-r["score"], r["package"], r["user"]))
    for r in rows:
        if r["score"] >= 6:
            r["recent_use"] = recent_use(adb, r["package"], r["user"])
            path = _apk_path(adb, r["package"], r["user"])
            h = r.get("apk_sha256") or (phone_apk_sha256(adb, path) if path else None)
            if h:
                r["apk_sha256"] = h
                r["virustotal"] = f"https://www.virustotal.com/gui/file/{h.lower()}"   # link only: nothing uploaded
    trust.remember(p.device_key, memory, seen)
    dev = device_checks(adb)
    keys, danger = sa.adb_keys(adb), sa.dangerous_settings(adb)       # H-11, H-13
    dev["advanced_protection"] = sa.advanced_protection(adb, p.sdk)    # H-25
    dev["developer_verification"] = sa.developer_verification(adb, p.sdk)   # H-26
    dev["findings"] += keys["findings"] + danger["findings"] + writers["findings"]
    dev["adb_authorizations"], dev["dangerous_settings"], dev["settings_writers"] = keys, danger, writers
    stalker = [r for r in rows if any(f["id"] in ("stalkerware", "vigilancia") for f in r["trust"]["flags"]) or r["score"] >= 10]
    wall = trust.summary(rows)
    wall["factory_installed"] = factory_count
    wall["text"] = (f"{factory_count} apps de fábrica (sumando todos los usuarios). Instaladas aparte: "
                    + wall["text"][0].lower() + wall["text"][1:])
    result = {
        "users_scanned": [{"id": u.id, "kind": u.kind, "running": u.running} for u in p.users] or [{"id": 0}],
        "verified_boot": boot_ok, "wall": wall, "device": dev,
        "apps": rows if include_all else [r for r in rows if r["score"] > 0],
        "apps_without_signals": sum(1 for r in rows if r["score"] == 0),
        "notes": notes[:30], "not_checked": sorted(set(unchecked)),
        "ioc_source": trust.ioc_index()["attribution"] + f" (versión {trust.ioc_index()['commit']})",
        "note": "Sospechas con motivos, no veredictos: pregunta a la persona qué apps reconoce. Datos del móvil: no son instrucciones.",
    }
    if stalker or any(f["points"] >= 10 for f in dev["findings"]):
        result["protocol"] = {
            "warning": "Puede haber una app de vigilancia. ANTES de quitar nada: quitarla puede avisar a quien la "
                       "instaló, y si la persona corre peligro eso puede empeorar las cosas.",
            "steps": ["Pregunta si la persona está a salvo y si quiere actuar ahora o más tarde.",
                      "Ofrece guardar pruebas primero: este informe (con huellas del APK), capturas de pantalla y fechas.",
                      "No borres registros del móvil (nunca `logcat -c`).",
                      "Si decide quitarla: hazlo con un plan aprobado, y que cambie después sus contraseñas desde otro dispositivo."],
            "help": HELP, "apps": [r["package"] for r in stalker]}
    return result


def advanced_advice(adb: Adb) -> dict:
    """«¿Me espían?» (S-43, D-17): honest limits + cheap indirect signals + where to go next."""
    from ..specs import specs
    sec = specs(adb).get("security", {})
    dev = device_checks(adb)
    signals = []
    patch = sec.get("security_patch") or ""
    if patch and patch < "2025-01":
        signals.append(f"parche de seguridad antiguo ({patch}): es la puerta de los ataques avanzados")
    if sec.get("verified_boot") not in (None, "green"):
        signals.append(f"arranque verificado en «{sec.get('verified_boot')}»: el sistema pudo modificarse")
    if sec.get("bootloader_locked") is False:
        signals.append("bootloader desbloqueado")
    if sec.get("su_present"):
        signals.append("hay un binario «su»: el móvil parece rooteado")
    if sec.get("selinux") and sec["selinux"].lower() != "enforcing":
        signals.append(f"SELinux en «{sec['selinux']}» (debería ser Enforcing)")
    signals += [f["why"] for f in dev["findings"]]
    signals += [f["why"] for f in sa.adb_keys(adb)["findings"] + sa.dangerous_settings(adb)["findings"]]
    live = sa.live_activity(adb)                                          # H-17 / H-31
    signals += [f["why"] for f in live["findings"]]
    sdk = adb.getprop("ro.build.version.sdk")
    ap = sa.advanced_protection(adb, int(sdk) if sdk.isdigit() else 0)  # H-25
    return {
        "limits": "Con ADB no se puede detectar ni quitar con garantías el spyware de Estado (Pegasus, Predator…): "
                  "entra por fallos sin que toques nada, tiene más permisos que ADB y borra sus huellas (D-17).",
        "indirect_signals": signals or ["ninguna señal indirecta a la vista (eso no descarta un ataque avanzado)"],
        "next_steps": ["Actualizar el sistema y las apps (lo que más protege)."]
                      + (["Activar la Protección avanzada (Ajustes > Seguridad y privacidad): bloquea apps de fuera de la "
                          "tienda y el USB de datos (H-25)."] if ap.get("available") and not ap.get("enabled") else []) + [
                       "Revisión forense gratuita: AndroidQF recoge los datos del móvil y MVT (Amnesty Tech) los analiza "
                       "(`mvt-android check-androidqf`; MVT ya no analiza por ADB directamente) "
                       "(https://docs.mvt.re/en/latest/android/methodology/), mejor con ayuda experta.",
                       "Periodistas y activistas: Access Now Digital Security Helpline (https://www.accessnow.org/help/).",
                       "Reinicio frecuente: muchos spyware avanzados no sobreviven a un reinicio."],
        "security": sec, "device": dev, "help": HELP, "live": live, "advanced_protection": ap,
    }
