"""Build data/protected.json from the source projects, reproducibly.

Never executes source-project code: Python literals are read with ast.literal_eval and JSON with json.
Run:  .venv\\Scripts\\python -I tools\\build_protected.py

Sources (docs/FUNCIONES-A-REUTILIZAR.md F-1.9, F-1.10, F-1.11):
- cleanyourphone tools/protected.py  (MIT)        -> exact, prefixes, suffixes WITH their reasons (copied)
- cleanyourdroid safety/bootloop_blacklist.json  (no license) -> package ids and glob patterns only
  (facts); reasons rewritten by us, short
- android-adb-debloat SKILL.md, android-ad-cleaner tool/run.py NEVER (no license) -> ids only, our reasons
"""
from __future__ import annotations

import ast
import fnmatch
import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT.parent
CYP = SRC / "cleanyourphone jparedesDS" / "tools" / "protected.py"
CYD = SRC / "cleanyourdroid" / "safety" / "bootloop_blacklist.json"
UAD = SRC / "universal-android-debloater" / "resources" / "assets" / "uad_lists.json"
UAD_NG = ROOT / "data" / "third_party" / "uad_ng_lists.json"     # the maintained successor (I-13, lote 10); see build_uad.py

PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")

# Our own additions (ids are facts; reasons written for droidclean).
EXTRA = {
    "com.miui.packageinstaller": ("Instalador de apps de Xiaomi: en la ROM china, sin él el móvil no arranca (aviso de UAD)", "UAD (solo el hecho)"),
    "com.miui.global.packageinstaller": ("Instalador de apps de Xiaomi: sin él no se instala nada", "droidclean"),
    "com.samsung.android.packageinstaller": ("Instalador de apps de Samsung: sin él no se instala nada", "UAD (solo el hecho)"),
    "com.samsung.android.provider.stickerprovider": ("Sin ella se cierra la cámara de Samsung (aviso de UAD)", "UAD (solo el hecho)"),
    "com.huawei.webview": ("WebView de Huawei: las webs dentro de las apps", "droidclean"),
    "com.android.ondevicepersonalization.services": ("Módulo del sistema (Android 13+)", "droidclean"),
    "com.android.federatedcompute.services": ("Módulo del sistema (Android 13+)", "droidclean"),
    "com.android.captiveportallogin": ("Inicio de sesión en Wi-Fi públicas (hoteles, aeropuertos)", "android-adb-debloat SKILL.md"),
    "com.android.packageinstaller": ("Instalador de paquetes: sin él no se pueden instalar apps", "android-adb-debloat SKILL.md"),
    "com.google.android.packageinstaller": ("Instalador de paquetes (Google)", "android-adb-debloat SKILL.md"),
    "com.google.android.webview": ("WebView del sistema: muchas apps dejan de mostrar webs y logins", "android-adb-debloat SKILL.md"),
    "com.android.webview": ("WebView del sistema (AOSP)", "android-adb-debloat SKILL.md"),
    "com.oplus.appdetail": ("OPPO/OnePlus/realme: suspenderlo bloquea instalar cualquier app", "android-ad-cleaner tool/run.py NEVER"),
    "com.android.permissioncontroller": ("Controlador de permisos", "droidclean"),
    "com.google.android.permissioncontroller": ("Controlador de permisos (módulo Google)", "droidclean"),
    "com.android.vending": ("Play Store: reinstalar y actualizar apps", "cleanyourandroid AGENTS.md"),
    "com.google.android.gsf": ("Google Services Framework: cuenta y push", "cleanyourdroid patterns"),
    "com.miui.securitycenter": ("Xiaomi: bootloop inmediato en HyperOS/MIUI", "cleanyourdroid AGENTS.md"),
    "com.xiaomi.finddevice": ("Xiaomi: bootloop al reiniciar (validado por TrustZone)", "cleanyourdroid AGENTS.md"),
    "com.miui.powerkeeper": ("Xiaomi: limita la pantalla a 60 Hz y rompe la gestión térmica", "cleanyourdroid AGENTS.md"),
    "com.xiaomi.xmsf": ("Xiaomi: push y cuenta Xiaomi", "cleanyourdroid AGENTS.md"),
    # Android 13-17 packages missing from every source list (INFORME-uad N-UAD-10)
    "com.android.devicelockcontroller": ("Device Lock: móviles financiados; tocarlo puede bloquear el móvil", "INFORME-uad N-UAD-10"),
    "com.google.android.devicelockcontroller": ("Device Lock (Google): móviles financiados", "INFORME-uad N-UAD-10"),
    "com.android.rkpdapp": ("Claves de atestación remota (RKP): apps bancarias y Play Integrity", "INFORME-uad N-UAD-10"),
    "com.google.android.rkpdapp": ("Claves de atestación remota (RKP, Google)", "INFORME-uad N-UAD-10"),
    # 2FA and password managers: losing them can lock the person out of every account (N-CYA-07; audit C, 18 dic)
    **{pkg: (f"{name}: códigos de doble factor o contraseñas; sin ella/él la persona puede quedarse fuera de sus cuentas",
             "cleanyourandroid AGENTS.md (N-CYA-07)") for pkg, name in [
        ("com.google.android.apps.authenticator2", "Google Authenticator"), ("com.azure.authenticator", "Microsoft Authenticator"),
        ("com.authy.authy", "Authy"), ("com.duosecurity.duomobile", "Duo Mobile"), ("com.beemdevelopment.aegis", "Aegis"),
        ("org.fedorahosted.freeotp", "FreeOTP"), ("com.yubico.yubioath", "Yubico Authenticator"),
        ("com.x8bit.bitwarden", "Bitwarden"), ("com.agilebits.onepassword", "1Password"), ("com.lastpass.lpandroid", "LastPass"),
        ("keepass2android.keepass2android", "Keepass2Android")]},
    # UAD «Expert» with a bootloop warning: hard-protected (N-UAD-07, INFORME-uad §4.4)
    "com.android.htmlviewer": ("Bootloop en algunos MIUI 12.5.4+ (aviso de UAD)", "INFORME-uad §4.4 (N-UAD-07)"),
    "com.android.timezone.updater": ("Familia de zona horaria: puede causar bootloop (aviso de UAD)", "INFORME-uad §4.4 (N-UAD-07)"),
    "com.coloros.weather2": ("Bootloop en algunos ColorOS (aviso de UAD)", "INFORME-uad §4.4 (N-UAD-07)"),
    "com.samsung.accessibility": ("Bootloop si hay código de bloqueo puesto (aviso de UAD)", "INFORME-uad §4.4 (N-UAD-07)"),
    # Android 13-17 Mainline modules (N-UAD-10)
    "com.google.android.ondevicepersonalization.services": ("Módulo del sistema (Mainline) de Android 14+", "INFORME-uad §4.7 (N-UAD-10)"),
    "com.google.android.federatedcompute": ("Módulo del sistema (Mainline) de Android 14+", "INFORME-uad §4.7 (N-UAD-10)"),
    "com.google.android.healthconnect.controller": ("Health Connect: datos de salud compartidos entre apps", "INFORME-uad §4.7 (N-UAD-10)"),
    "com.android.healthconnect.controller": ("Health Connect (AOSP)", "INFORME-uad §4.7 (N-UAD-10)"),
    # More brands (I-21, docs/informes/INFORME-MARCAS.md «Qué cambiar»): launchers, security, MTP, IMS, thermal
    "com.android.launcher3": ("Pantalla de inicio de AOSP (muchas marcas de gama baja): sin ella el móvil se queda sin inicio", "INFORME-MARCAS (I-21)"),
    "com.google.android.apps.nexuslauncher": ("Pantalla de inicio de Pixel", "INFORME-MARCAS (I-21)"),
    "com.motorola.launcher3": ("Pantalla de inicio de Motorola", "INFORME-MARCAS (I-21)"),
    "com.motorola.paks": ("Motorola: paquete del sistema (UAD Expert)", "INFORME-MARCAS (I-21)"),
    "com.sonymobile.devicesecurity.service": ("Sony: seguridad del dispositivo", "INFORME-MARCAS (I-21)"),
    "com.sonymobile.swiqisystemservice": ("Sony: servicio del sistema (UAD Expert)", "INFORME-MARCAS (I-21)"),
    "com.sonyericsson.mtp": ("Sony: transferir ficheros por USB (MTP)", "INFORME-MARCAS (I-21)"),
    "com.sonyericsson.mtp.extension.update": ("Sony: transferir ficheros por USB (MTP)", "INFORME-MARCAS (I-21)"),
    "com.evenwell.managedprovisioning": ("Nokia/HMD: configuración inicial y perfiles de trabajo", "INFORME-MARCAS (I-21)"),
    "com.mediatek.ims": ("MediaTek: llamadas VoLTE y Wi-Fi", "INFORME-MARCAS (I-21)"),
    "com.mediatek.ims.pco": ("MediaTek: llamadas VoLTE (operador)", "INFORME-MARCAS (I-21)"),
    "com.mediatek.nlpservice": ("MediaTek: ubicación por red", "INFORME-MARCAS (I-21)"),
    "com.mediatek.thermalmanager": ("MediaTek: control de temperatura", "INFORME-MARCAS (I-21)"),
    "com.sprd.providers.photos": ("Unisoc: proveedor de fotos del sistema (solo informar, no tocar)", "INFORME-MARCAS (I-21)"),
}
# Exceptions to BROAD rules (prefixes/suffixes/patterns/keywords) only; an exact entry or a financial
# prefix always wins. Each with its reason (N-UAD-09, docs/informes/INFORME-uad.md §4.5).
EXCEPTIONS = [
    {"glob": "android.autoinstalls.config.*", "reason": "Instalador oculto de apps del fabricante (reinstala bloatware); no es parte de Android",
     "from": "INFORME-uad N-UAD-09"},
    {"glob": "android.romstats", "reason": "Estadísticas de la ROM (telemetría)", "from": "INFORME-uad N-UAD-09"},
    {"glob": "com.samsung.android.knox.analytics.uploader", "reason": "Telemetría de Knox; no es la seguridad de Knox",
     "from": "INFORME-uad N-UAD-09"},
]

# Heuristic, to grow (SUGERENCIAS S-36): banks and wallets common in Spain/EU. Prefix match.
FINANCIAL_PREFIXES = [
    "com.bbva.", "es.bancosantander.", "com.santander.", "es.lacaixa.", "es.caixabank.", "com.imaginbank.",
    "es.openbank.", "es.ing.", "com.ingdirect.", "com.bankinter.", "es.bankinter.", "es.ibercaja.",
    "es.unicaja.", "com.unicaja.", "com.abanca.", "es.evobanco.", "com.kutxabank.", "es.cajamar.",
    "net.inverline.bancosabadell", "com.bancsabadell.", "es.cajarural.", "com.ruralvia.", "es.bancamarch.",
    "com.revolut.", "de.number26.", "com.n26.", "com.paypal.", "com.wise.", "com.transferwise.",
    "com.google.android.apps.walletnfcrel", "com.samsung.android.spay", "com.samsung.android.samsungpay",
    "com.bizum.", "es.bizum.", "com.myinvestor.", "com.trade_republic.", "com.binance.", "com.coinbase.",
]
KEYWORDS = {
    "bank": "posible app bancaria", "banco": "posible app bancaria", "pay": "posible app de pagos",
    "wallet": "posible cartera / pagos", "upi": "pagos UPI", "finance": "posible app financiera",
}


def literals(path: Path) -> dict:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out = {}
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0] if isinstance(node, ast.Assign) else None
        if target is not None and isinstance(target, ast.Name) and node.value is not None:
            try:
                out[target.id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return out


def main() -> int:
    cyp = literals(CYP)
    exact: dict[str, dict] = {}
    for pkg, why in cyp["EXACT"].items():
        exact[pkg] = {"reason": why, "from": "cleanyourphone tools/protected.py (MIT)"}

    cyd = json.loads(CYD.read_text(encoding="utf-8"))
    for category, rows in cyd["categories"].items():
        for row in rows:
            pkg = row["package"]
            if pkg not in exact:
                level = "bootloop" if row.get("risk_level") == "BOOTLOOP" else "rotura crítica"
                exact[pkg] = {"reason": f"Riesgo de {level} ({category})", "from": "cleanyourdroid safety/bootloop_blacklist.json"}

    # UAD (GPL-3.0): only the FACT "this id is rated Unsafe" is used, never its text (D-05, N-UAD-07).
    uad_added = 0
    for row in json.loads(UAD.read_text(encoding="utf-8")):
        if row.get("removal") == "Unsafe" and row["id"] not in exact:
            exact[row["id"]] = {"reason": "Marcado «Unsafe» (no quitar) en la lista de Universal Android Debloater",
                                "from": "UAD resources/assets/uad_lists.json (solo el nivel, GPL-3.0)"}
            uad_added += 1
    for pid, row in json.loads(UAD_NG.read_text(encoding="utf-8")).items():
        pid = pid.strip()
        if row.get("removal") == "Unsafe" and pid not in exact and PACKAGE_RE.match(pid):
            exact[pid] = {"reason": "Marcado «Unsafe» (no quitar) en la lista de Universal Android Debloater NG",
                          "from": "UAD-NG resources/assets/uad_lists.json (solo el nivel, GPL-3.0)"}
            uad_added += 1
    print(f"UAD Unsafe added: {uad_added}")

    for pkg, (why, origin) in EXTRA.items():
        exact.setdefault(pkg, {"reason": why, "from": origin})

    patterns = []
    for row in cyd.get("patterns", []):
        level = "bootloop" if row.get("risk_level") == "BOOTLOOP" else "rotura crítica"
        patterns.append({"glob": row["pattern"], "reason": f"Familia de paquetes con riesgo de {level}",
                         "from": "cleanyourdroid safety/bootloop_blacklist.json"})

    patterns.append({"glob": "com.google.android.trichromelibrary*",
                     "reason": "Librería compartida de Chrome y WebView (Trichrome): sin ella fallan las webs dentro de las apps",
                     "from": "INFORME-android-adb-debloat (2.ª pasada)"})
    for glob, why in [("*auto_generated_rro*", "Overlay RRO autogenerado del sistema"),
                      ("com.android.internal.*", "Componente interno de Android"),
                      ("com.google.android.overlay.*", "Overlay de Google para el sistema")]:
        patterns.append({"glob": glob, "reason": why, "from": "INFORME-cleanyourdroid N-CYD-14 (2.ª pasada)"})
    for glob in ("com.evenwell.*overlay*", "com.tct.*overlay*", "com.tcl.*overlay*", "com.android.launcher3*", "*PriLauncher*"):
        patterns.append({"glob": glob, "reason": "Tema/overlay del sistema o pantalla de inicio de gama baja: pantalla rota o sin inicio",
                         "from": "INFORME-MARCAS (I-21)"})
    patterns.append({"glob": "com.android.chrome", "reason": "Chrome puede ser parte del WebView: comprobar dumpsys webviewupdate antes (F-2.11)",
                     "from": "android-adb-debloat SKILL.md"})

    data = {
        "version": 1,
        "generated": date.today().isoformat(),
        "note": "Generado por tools/build_protected.py. No editar a mano: editar el script y regenerar.",
        "exact": dict(sorted(exact.items())),
        "prefixes": {p: {"reason": w, "from": "cleanyourphone tools/protected.py (MIT)"} for p, w in sorted(cyp["PREFIXES"].items())},
        "suffixes": {s: {"reason": w, "from": "cleanyourphone tools/protected.py (MIT)"} for s, w in sorted(cyp["SUFFIXES"].items())},
        "patterns": patterns,
        "keywords": KEYWORDS,
        "financial_prefixes": FINANCIAL_PREFIXES,
        "exceptions": EXCEPTIONS,
    }
    for e in EXCEPTIONS:  # an exception must never hide an exact protected package
        clash = [p for p in exact if fnmatch.fnmatchcase(p, e["glob"])]
        if clash:
            raise SystemExit(f"exception {e['glob']} clashes with exact protected {clash}")
    out = ROOT / "data" / "protected.json"
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{out}: {len(data['exact'])} exact, {len(data['prefixes'])} prefixes, "
          f"{len(data['suffixes'])} suffixes, {len(patterns)} patterns, {len(KEYWORDS)} keywords")
    return 0


if __name__ == "__main__":
    sys.exit(main())
