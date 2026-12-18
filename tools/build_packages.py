"""Build data/packages.json from the MIT catalogs, reproducibly (F-1.1, F-1.2, F-1.4).

Reads JSON only (never executes source-project code).
Run:  .venv\\Scripts\\python -I tools\\build_packages.py

Sources:
- cleanyourphone catalog/packages.json (MIT): bloat/preloads, risk low|care|expert, en/es
- cleanyourphone catalog/ads.json      (MIT): ad surfaces, default disable|silence, en/es
- NoBS-Android rules/*.json            (MIT): Chinese ROM ad tiers (zh text + our Spanish, data/translations/nobs_es.json)
- FACTS from projects without a licence (F-1.6, F-1.7, F-1.8; D-05): only the package name, its type, brand and the
  source are taken; every text is droidclean's own; they never default to DISABLE (ask first):
    android-ad-cleaner tool/run.py AD_PKGS / QUICKAPP / QUICKAPP_KEEP / NEVER (read with ast.literal_eval, not run)
    cleanyourdroid safety/known_bloatware.json (categories)
    cleanyourandroid PACKAGES.md (groups ALL-1, ALL-2 and per brand; the «feature lost» label as the name)
Entries whose package is protected (data/protected.json) are DROPPED and reported: protection wins.
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT.parent
sys.path.insert(0, str(ROOT / "src"))
from droidclean.guards import protection_reason  # noqa: E402

CYP = SRC / "cleanyourphone jparedesDS" / "catalog"
NOBS = SRC / "NoBS-Android-main" / "rules"
ADC = SRC / "android-ad-cleaner-main" / "tool" / "run.py"
CYD = SRC / "cleanyourdroid" / "safety" / "known_bloatware.json"
CYA = SRC / "cleanyourandroid-main LINUX-PILOT" / "PACKAGES.md"
TRANSLATIONS = ROOT / "data" / "translations" / "nobs_es.json"
CYD_KIND = {"ads_and_telemetry": ("ads", "Anuncios o telemetría del fabricante"),
            "hidden_installers": ("ads", "Instalador oculto que descarga apps en segundo plano"),
            "oem_bloat": ("bloat", "App preinstalada del fabricante"),
            "ru_region_preloads": ("bloat", "App preinstalada por obligación legal en Rusia"),
            "google_pixel": ("bloat", "App preinstalada en los Pixel")}
CYD_BRAND = {"xiaomi_hyperos": "xiaomi", "samsung_oneui": "samsung", "bbk_coloros": "oppo", "global": "any",
             "ru_region_law": "any", "google_pixel": "google"}
CYA_BRAND = {"ALL-1": "any", "ALL-2": "any", "SAMSUNG": "samsung", "XIAOMI": "xiaomi", "REALME-OPPO": "oppo",
             "VIVO": "vivo", "MOTOROLA": "motorola"}


def assigned_literals(path: Path, names: set[str]) -> dict:
    """Values of top-level `NAME = <literal>` in a Python file, WITHOUT running it (ast.literal_eval)."""
    import ast
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and getattr(node.targets[0], "id", "") in names:
            v = node.value
            if isinstance(v, ast.Call) and getattr(v.func, "id", "") == "frozenset" and v.args:
                v = v.args[0]
            out[node.targets[0].id] = ast.literal_eval(v)
    return out
RISK_DEFAULT = {"low": "disable", "care": "ask", "expert": "ask"}


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main() -> int:
    out: dict[str, dict] = {}
    dropped: list[tuple[str, str, str]] = []

    def add(entry: dict, origin: str) -> None:
        pkg = entry["package"]
        why = protection_reason(pkg)
        if why:
            dropped.append((pkg, origin, why))
            return
        if pkg in out:
            out[pkg]["sources"].append({"from": origin})
            for key in ("kind", "default"):
                if entry.get(key) and out[pkg].get(key) in (None, "bloat", "ask"):
                    out[pkg][key] = entry[key]
            return
        entry["sources"] = [{"from": origin}] + [{"ref": s} for s in entry.get("sources", [])]
        out[pkg] = entry

    for e in load(CYP / "packages.json")["entries"]:
        add({
            "package": e["package"], "brands": e.get("brands", ["any"]), "kind": "bloat",
            "risk": e.get("risk", "care"), "default": RISK_DEFAULT.get(e.get("risk"), "ask"),
            "name": e.get("name", {}), "what": e.get("what", {}), "breaks": e.get("breaks", {}),
            "depends_on": e.get("depends_on", []), "needed_by": e.get("needed_by", []),
            "alternative": e.get("alternative"), "min_sdk": e.get("min_sdk"), "sources": e.get("sources", []),
        }, "cleanyourphone catalog/packages.json (MIT)")

    for e in load(CYP / "ads.json")["entries"]:
        add({
            "package": e["package"], "brands": e.get("brands", ["any"]), "kind": e.get("kind", "ads"),
            "risk": "low", "default": e.get("default", "disable"),
            "silence_unless_enabled": e.get("silence_unless_enabled"),
            "name": e.get("name", {}), "what": e.get("what", {}), "breaks": e.get("breaks", {}),
            "depends_on": [], "needed_by": [], "alternative": None, "min_sdk": None, "sources": e.get("sources", []),
        }, "cleanyourphone catalog/ads.json (MIT)")

    nobs_count = 0
    for rule in sorted(NOBS.glob("*.json")):
        data = load(rule)
        for tier_id, tier in data.get("tiers", {}).items():
            for p in tier.get("packages", []):
                nobs_count += 1
                add({
                    "package": p["package"], "brands": [data.get("brand", "any")], "kind": "ads",
                    "risk": "low" if p.get("risk") in (None, "none", "low") else "care",
                    "default": "disable" if p.get("action", "disable-user") == "disable-user" else "ask",
                    "name": {"zh": p.get("name", "")}, "what": {"zh": p.get("reason", "")}, "breaks": {},
                    "needs_translation": True, "depends_on": [], "needed_by": [], "alternative": None,
                    "min_sdk": None, "sources": [],
                }, f"NoBS-Android rules/{rule.name}#{tier_id} (MIT)")

    tr = load(TRANSLATIONS)["entries"] if TRANSLATIONS.is_file() else {}
    for pkg, t in tr.items():
        if pkg in out:
            for field in ("name", "what", "breaks"):
                if t.get(field):
                    out[pkg].setdefault(field, {})["es"] = t[field]
            out[pkg]["needs_translation"] = False

    def fact(pkg: str, kind: str, brand: str, name_es: str, what_es: str, origin: str, breaks_es: str = "",
             default: str = "ask") -> None:
        """A package from a project WITHOUT a licence: our own texts, never DISABLE by default (D-05)."""
        if pkg in out:
            out[pkg]["sources"].append({"from": origin})
            if breaks_es and "es" not in out[pkg].get("breaks", {}):
                out[pkg].setdefault("breaks", {})["es"] = breaks_es
            if default == "keep" and out[pkg].get("default") == "disable":
                out[pkg]["default"] = "ask"
            return
        add({"package": pkg, "brands": [brand], "kind": kind, "risk": "care", "default": default,
             "name": {"es": name_es}, "what": {"es": what_es}, "breaks": {"es": breaks_es} if breaks_es else {},
             "depends_on": [], "needed_by": [], "alternative": None, "min_sdk": None, "sources": [],
             "unlicensed_source": True}, origin)

    extra = {"adc": 0, "cyd": 0, "cya": 0}
    if ADC.is_file():
        lit = assigned_literals(ADC, {"AD_PKGS", "QUICKAPP", "QUICKAPP_KEEP", "NEVER"})
        for brand, pkgs in lit.get("AD_PKGS", {}).items():
            for pkg in pkgs:
                extra["adc"] += 1
                fact(pkg, "ads", brand, pkg, "Componente de anuncios del sistema del fabricante",
                     "android-ad-cleaner tool/run.py AD_PKGS (sin licencia: solo el dato)")
        for pkg, _name, brand, _tested in lit.get("QUICKAPP", []):
            extra["adc"] += 1
            keep = pkg in lit.get("QUICKAPP_KEEP", {})
            b = brand.split(" / ")[0].lower()
            fact(pkg, "recommendations", {"荣耀": "honor", "华为": "huawei"}.get(b, b), pkg,
                 "Quick apps: «apps sin instalar» que los anuncios abren con enlaces hap://",
                 "android-ad-cleaner tool/run.py QUICKAPP (sin licencia: solo el dato)",
                 "Las tarjetas del sistema que dependen de las quick apps (panel de la izquierda, paquetes) dejan de "
                 "abrir sus detalles" if keep else "Dejan de abrirse las quick apps", "keep" if keep else "ask")
        for pkg in sorted(lit.get("NEVER", set())):
            extra["adc"] += 1
            fact(pkg, "bloat", "any", pkg, "Pieza del sistema que no conviene desactivar",
                 "android-ad-cleaner tool/run.py NEVER (sin licencia: solo el dato)",
                 "Suspenderla rompe funciones del sistema (búsqueda, inicio, tienda o instalaciones)", "keep")
    if CYD.is_file():
        for cat, rows in load(CYD)["categories"].items():
            kind, what = CYD_KIND.get(cat, ("bloat", "App preinstalada"))
            for r in rows:
                extra["cyd"] += 1
                fact(r["package"], kind, CYD_BRAND.get(r.get("oem"), "any"), r.get("name") or r["package"],
                     what + (" (opcional: depende de si la usas)" if r.get("recommendation") != "safe_removal" else ""),
                     f"cleanyourdroid safety/known_bloatware.json#{cat} (sin licencia: solo el dato)")
    if CYA.is_file():
        import re as _re
        group = "ALL-1"
        for line in CYA.read_text(encoding="utf-8").splitlines():
            g = _re.match(r"^## Group ([A-Z0-9-]+)", line)
            if g:
                group = g.group(1)
                continue
            m = _re.match(r"^\| `([\w.]+)` \| ([^|]+)\|", line)
            if m and group in CYA_BRAND:
                extra["cya"] += 1
                label = m.group(2).strip()
                fact(m.group(1), "bloat", CYA_BRAND[group], label, "App preinstalada opcional",
                     f"cleanyourandroid PACKAGES.md#{group} (sin licencia: solo el dato)", f"Se pierde: {label}")

    # I-21 (docs/informes/INFORME-MARCAS.md, 18 dic): packages found by web research, each with its source URL.
    # Facts only, our own texts; never protected ones (protection wins below). DISABLE only for firmware adware
    # documented by a security report; updaters (Adups) KEEP like UAD «Expert»; everything else ASK (the person decides).
    research = 0
    I21 = "INFORME-MARCAS (I-21): "
    for pkg, kind, brand, name, what, default, url in [
        ("com.google.eMediaService", "ads", "any", "Cosiloon (eMediaService)", "Adware de firmware que se hace pasar por un servicio de Google", "disable", "https://informationsecuritybuzz.com/?p=105417 (Avast, Cosiloon)"),
        ("com.google.eMusic1Service", "ads", "any", "Cosiloon (eMusic1Service)", "Adware de firmware que se hace pasar por un servicio de Google", "disable", "https://informationsecuritybuzz.com/?p=105417 (Avast, Cosiloon)"),
        ("com.google.ePlay3Service", "ads", "any", "Cosiloon (ePlay3Service)", "Adware de firmware que se hace pasar por un servicio de Google", "disable", "https://informationsecuritybuzz.com/?p=105417 (Avast, Cosiloon)"),
        ("com.google.eVideo2Service", "ads", "any", "Cosiloon (eVideo2Service)", "Adware de firmware que se hace pasar por un servicio de Google", "disable", "https://informationsecuritybuzz.com/?p=105417 (Avast, Cosiloon)"),
        ("com.pri.screenoff.killer", "bloat", "lowcost", "Screen Off Killer", "Proceso oculto de Ulefone/RugOne que cierra apps con la pantalla apagada (alarmas y mensajes llegan tarde)", "ask", "https://dontkillmyapp.com/ulefone"),
        ("com.mediatek.duraspeed", "bloat", "lowcost", "DuraSpeed", "Acelerador de MediaTek que frena las apps en segundo plano (nombre exacto: verificar)", "ask", "https://dontkillmyapp.com/blackview"),
        ("com.motorola.batterycare", "bloat", "motorola", "Cuidado de la batería", "Gestión de carga de Motorola; quitarla puede perder la protección de la batería", "ask", "https://dontkillmyapp.com/motorola"),
        ("com.evenwell.powersaving.g3", "bloat", "nokia", "Ahorro de batería de Evenwell", "Gestor de ahorro de Nokia/HMD que cierra apps en segundo plano", "ask", "https://dontkillmyapp.com/nokia"),
        ("com.evenwell.emm", "bloat", "nokia", "Evenwell EMM", "Gestor de energía de Nokia 1 que cierra apps en segundo plano", "ask", "https://dontkillmyapp.com/nokia"),
        ("com.amazon.phoenix", "bloat", "any", "Amazon (variante de fábrica)", "App de Amazon preinstalada en variantes de operador (función: verificar)", "ask", "INFORME-MARCAS §1 y §13 (verificar)"),
        ("com.transsion.stasticalsales", "bloat", "transsion", "Estadísticas de ventas (Transsion)", "Telemetría postventa (IMEI, IMSI, ubicación); grafía sin «i» que usa UAD", "ask", "https://arxiv.org/abs/2509.18800 + UAD (dato)"),
        ("com.transsion.hamal", "bloat", "transsion", "Registro postventa (Transsion)", "Registro de «experiencia postventa»", "ask", "UAD (dato)"),
        ("com.transsion.trancare", "bloat", "transsion", "TranCare (Transsion)", "Telemetría de Transsion", "ask", "UAD (dato)"),
        ("com.transsion.magazineservice.hios", "ads", "transsion", "Revista de la pantalla de bloqueo (HiOS)", "Noticias, juegos y fondos en la pantalla de bloqueo", "ask", "UAD (dato)"),
        ("com.transsion.agingfunction", "bloat", "transsion", "Prueba de fábrica (Transsion)", "App de pruebas de calidad de la fábrica", "ask", "UAD (dato)"),
        ("com.sonymobile.anondata", "bloat", "sony", "Datos anónimos (Sony)", "Envío de datos de uso a Sony", "ask", "UAD (dato)"),
        ("com.sonyericsson.idd.agent", "bloat", "sony", "Agente IDD (Sony)", "Telemetría de Sony", "ask", "UAD (dato)"),
        ("com.sonymobile.googleanalyticsproxy", "bloat", "sony", "Proxy de Google Analytics (Sony)", "Envía analítica de las apps de Sony", "ask", "UAD (dato)"),
        ("com.hmdglobal.datago", "bloat", "nokia", "DataGo (HMD)", "Telemetría de HMD", "ask", "UAD (dato)"),
        ("com.evenwell.autoregistration", "bloat", "nokia", "Registro automático (Evenwell)", "Registro de garantía que envía datos del móvil (caso Nokia 7 Plus, 2019)", "ask", "https://9to5google.com (Nokia 7 Plus, 2019) + UAD (dato)"),
        ("com.evenwell.nps", "bloat", "nokia", "Encuestas NPS (Evenwell)", "Encuestas de satisfacción", "ask", "UAD (dato)"),
        ("com.lenovo.ue.device", "bloat", "lenovo", "Experiencia de usuario (Lenovo)", "Telemetría de Lenovo", "ask", "UAD (dato)"),
        ("com.motorola.ccc.notification", "notification_spam", "motorola", "Avisos de Motorola", "Notificaciones promocionales de Motorola", "ask", "UAD (dato)"),
        ("com.adups.fota", "bloat", "lowcost", "Adups FOTA", "Actualizador de Adups: en 2016 envió SMS, llamadas y ubicación a China (BLU R1 HD); quitarlo deja sin actualizaciones", "keep", "https://techcrunch.com/2016/11/15/budget-us-android-smartphones-found-secretly-sending-personal-data-to-china/"),
        ("com.adups.fota.sysoper", "bloat", "lowcost", "Adups FOTA (sysoper)", "Parte del actualizador de Adups", "keep", "https://9to5google.com/2016/11/15/budget-android-backdoor-data-china/"),
        ("com.google.android.safetycore", "bloat", "google", "Android System SafetyCore", "Clasifica en el móvil imágenes delicadas para avisos de Mensajes de Google", "ask", "INFORME-uad §4.7 (N-UAD-10)"),
    ]:
        research += 1
        if pkg in out:
            out[pkg]["sources"].append({"from": I21 + url})
            continue
        add({"package": pkg, "brands": [brand], "kind": kind, "risk": "care", "default": default,
             "name": {"es": name}, "what": {"es": what}, "breaks": {}, "depends_on": [], "needed_by": [],
             "alternative": None, "min_sdk": None, "sources": [], "research_source": url}, I21 + url)
    # Privacy Sandbox: restrict/ask, not a low-risk disable (N-NOBS-01, N-UAD-10; audit C, 18 dic)
    for pkg in ("com.android.adservices.api", "com.android.ext.adservices.api", "com.google.android.adservices.api"):
        if pkg not in out:
            add({"package": pkg, "brands": ["any"], "kind": "ads", "risk": "care", "default": "ask",
                 "name": {"es": "AdServices (Privacy Sandbox)"}, "what": {"es": "Privacy Sandbox de Android: anuncios por intereses entre apps"},
                 "breaks": {}, "depends_on": [], "needed_by": [], "alternative": None, "min_sdk": 33, "sources": []},
                "INFORME-uad §4.7 (N-UAD-10)")
        if pkg not in out:
            continue
        out[pkg]["risk"], out[pkg]["default"] = "care", "ask"
        out[pkg].setdefault("breaks", {})["es"] = "Módulo del sistema (Mainline) en 13+: verificar en cada versión antes de desactivar"

    data = {
        "version": 1,
        "generated": date.today().isoformat(),
        "note": "Generado por tools/build_packages.py. No editar a mano.",
        "schema": "docs/ARQUITECTURA.md §4",
        "entries": [out[k] for k in sorted(out)],
    }
    (ROOT / "data" / "packages.json").write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    kinds: dict[str, int] = {}
    for e in out.values():
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
    print(f"research rows (I-21): {research}")
    print(f"data/packages.json: {len(out)} entries; kinds {kinds}; NoBS rows read {nobs_count}; "
          f"needs_translation {sum(1 for e in out.values() if e.get('needs_translation'))}; "
          f"facts from unlicensed projects read: {extra}; new from them: "
          f"{sum(1 for e in out.values() if e.get('unlicensed_source'))}")
    report = ROOT / "data" / "packages_dropped.json"
    report.write_text(json.dumps([{"package": p, "from": o, "protected_because": w} for p, o, w in dropped],
                                 ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"dropped as protected: {len(dropped)} (see {report.name})")
    for p, o, w in dropped[:15]:
        print(f"   {p}  <- {o}  [{w}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
