"""Anti-scam review (S-52): what today's phone scams leave behind, in one read-only pass.

- NFC relay («NGate» and similar): a fake bank app becomes the contactless-payment app and forwards the card somebody
  taps. Signal: the default payment app, or any app able to act as a card, that is neither factory nor a known bank/wallet.
- Remote control apps («soy del banco, instala AnyDesk»): legal tools, so a question, louder if their service is ON.
- Call forwarding: Android only says whether it is on; the person dials the codes (droidclean never dials).
- Wireless debugging left on while nobody uses it (RatHat, 2026, switches it on to leave its sandbox).
- Accessibility services of unknown apps, and chat/browser apps allowed to install APKs (how the fake app arrives).
Formats marked **verificar**, I-28. Nothing here is a verdict."""
from __future__ import annotations

import re

from ..adb import Adb
from ..device import is_network_serial, probe
from ..guards import care_apps, protection_reason
from .adware import BROWSERS, STORES, packages_in
from .permissions import parse_dump
from .trust import MESSAGING

# Ids checked on Google Play, 18 dic 2026, except RustDesk (not published there: it comes as an APK or from F-Droid).
REMOTE = {"com.anydesk.anydeskandroid": "AnyDesk", "com.teamviewer.quicksupport.market": "TeamViewer QuickSupport",
          "com.teamviewer.host.market": "TeamViewer Host", "com.carriez.flutter_hbb": "RustDesk", "com.sand.airdroid": "AirDroid",
          "com.sand.airmirror": "AirMirror", "com.splashtop.sos": "Splashtop SOS", "com.logmein.rescuemobile": "LogMeIn Rescue"}
CODES = {"ver": "*#21#", "quitar el desvío de todas las llamadas": "##21#", "quitar todos los desvíos": "##002#"}
IF_REAL = ["No uses este móvil para el banco hasta terminar.",
           "Llama a tu banco DESDE OTRO teléfono, al número que pone en la tarjeta, y cuéntalo: pueden parar los cargos.",
           "Cambia las contraseñas del banco y del correo desde otro dispositivo.",
           "En España, ayuda gratuita en el 017 (INCIBE). Si hay cargos, denuncia en Policía o Guardia Civil."]


def scan(adb: Adb) -> dict:
    p = probe(adb)
    recs = parse_dump(adb.shell("dumpsys package packages", timeout=120))
    findings, unchecked = [], [] if recs else ["origen de las apps"]

    def origin(pkg: str) -> str:
        r = recs.get(pkg, {})
        if r.get("system"):
            return "de fábrica"
        who = r.get("installerPackageName")
        return f"instalada desde {STORES[who]}" if who in STORES else "NO viene de una tienda" if r else "origen desconocido"

    def known(pkg: str) -> bool:
        return bool(recs.get(pkg, {}).get("system") or protection_reason(pkg))

    def add(kind: str, level: str, pkg: str | None, why: str, do: str) -> None:
        findings.append({"kind": kind, "level": level, "package": pkg, "why": why, "do": do})

    # 1. contactless payments
    default = adb.shell("settings get secure nfc_payment_default_component").strip()
    pay = default.split("/")[0] if "/" in default else (p.roles.get("WALLET") or [""])[0]
    cards = packages_in(adb.shell("cmd package query-services --brief --user 0 -a android.nfc.cardemulation.action.HOST_APDU_SERVICE"))
    for pkg in sorted(cards | ({pay} - {""})):
        if known(pkg):
            continue
        sideloaded = origin(pkg).startswith(("NO", "origen"))
        add("nfc", "alto" if pkg == pay or sideloaded else "preguntar", pkg,
            ("es la app que paga al acercar el móvil" if pkg == pay else "puede hacerse pasar por una tarjeta sin contacto") + f"; {origin(pkg)}",
            "¿Para qué la usas? Gimnasios, hoteles y transporte también lo hacen. Si no la reconoces: quarantine_plan, y mirar los cargos de la tarjeta.")
    # 2. remote control
    for pkg in sorted(set(REMOTE) & set(recs)):
        on = pkg in p.accessibility
        add("control_remoto", "alto" if on else "preguntar", pkg, f"{REMOTE[pkg]} deja manejar este móvil desde otro sitio" +
            ("; y tiene ENCENDIDO el control de la pantalla" if on else "") + f"; {origin(pkg)}",
            "¿La pusiste tú? ¿Te la pidió alguien por teléfono? Ningún banco la pide. Si no se usa: desinstalarla desde el propio móvil.")
    # 3. call forwarding
    reg = adb.shell("dumpsys telephony.registry")
    cf = re.findall(r"mCallForwarding=(true|false)", reg)
    if p.telephony and not cf:
        unchecked.append("desvío de llamadas: marcar *#21#")
    if "true" in cf:
        add("desvio_llamadas", "preguntar", None, "Android dice que hay un desvío de llamadas activo",
            "Puede ser el buzón de voz o algo tuyo. Marca *#21# para ver a qué número van; si no lo conoces, marca ##21#.")
    # 4. wireless debugging nobody uses
    if adb.shell("settings get global adb_wifi_enabled").strip() == "1" and not is_network_serial(adb.serial):
        add("depuracion_inalambrica", "preguntar", None, "la depuración inalámbrica está encendida y no la estamos usando",
            "Apágala en Ajustes › Opciones de desarrollador, salvo que la uses tú.")
    # 5. how it gets in
    for pkg in p.accessibility:
        if pkg not in REMOTE and pkg not in care_apps() and not known(pkg):
            add("accesibilidad", "alto" if origin(pkg).startswith("NO") else "preguntar", pkg,
                f"puede leer la pantalla y pulsar por ti; {origin(pkg)}", "Es lo que piden los troyanos bancarios. Si no la reconoces: disarm_plan.")
    inst = packages_in(adb.shell("appops query-op REQUEST_INSTALL_PACKAGES allow 2>/dev/null"))
    names = {**BROWSERS, **MESSAGING}
    for pkg in sorted(inst & set(names)):
        add("instalar_apk", "preguntar", pkg, f"{names[pkg]} puede instalar apps de fuera de la tienda",
            "Así llegan las apps falsas por un chat o una web. Quitarlo en Ajustes › Aplicaciones › la app › Instalar apps desconocidas.")
    findings.sort(key=lambda f: (f["level"] != "alto", f["kind"]))
    high = [f for f in findings if f["level"] == "alto"]
    return {"findings": findings, "payment_app": pay or None, "not_checked": unchecked, "call_codes": CODES,
            "if_it_is_a_scam": IF_REAL if high else [],
            "summary": f"{len(high)} cosa(s) serias y {len(findings) - len(high)} para preguntar." if findings else
                       "Nada de lo que suelen dejar las estafas conocidas. No descarta un engaño por teléfono o por mensaje.",
            "note": "Preguntas con motivos, no acusaciones. Los códigos de llamadas los marca la persona, nunca droidclean."}
