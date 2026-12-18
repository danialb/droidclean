"""Cleaning profiles (S-19, lote 10): one choice for the person instead of forty rows.

Each profile only NARROWS the deterministic plan (plan.py): it can turn DISABLE/ASK into KEEP, never the other way, so
no profile can offer something the normal plan would not. Plus a tweak plan and the steps a person does by hand. The
person still approves row by row (D-04). «Sin cuenta de Google» is not a profile: GMS stays protected (D-35).
"""
from __future__ import annotations

from datetime import datetime

from .adb import Adb, InvalidArgument
from .plan import create_plan

PROFILES = {
    "suave": {"title": "Suave: solo anuncios", "goal": "ads", "ask": False, "keep_used_days": 0, "tweaks": ["ads_xiaomi"],
              "what": "Quita publicidad y recomendaciones de bajo riesgo. No toca ninguna función.", "by_hand": []},
    "normal": {"title": "Normal: anuncios y apps de relleno", "goal": "all", "ask": True, "keep_used_days": 0,
               "tweaks": ["ads_xiaomi", "speed_undo"],
               "what": "Lo anterior más las apps de fábrica que no se usan; las dudosas se preguntan una a una.",
               "by_hand": ["web_notifications_guide si los avisos molestos vienen de páginas web"]},
    "privacidad": {"title": "Máxima privacidad", "goal": "all", "ask": True, "keep_used_days": 0,
                   "tweaks": ["ads_xiaomi", "private_dns", "captive_portal"],
                   "what": "Lo normal, más un DNS que bloquea rastreadores y la revisión de permisos de cada app.",
                   "by_hand": ["permissions_review y permissions_plan, app por app",
                               "apagar la personalización de anuncios de Google (ui_plan con la receta google_ads_personalization)",
                               "el DNS necesita `dns_host` (p. ej. dns.adguard-dns.com); si falla una web o una app, se deshace"]},
    "padres": {"title": "Móvil de los padres", "goal": "all", "ask": False, "keep_used_days": 90, "tweaks": ["ads_xiaomi", "speed_undo"],
               "what": "Lo más prudente: solo bajo riesgo y nada que se haya abierto en los últimos 3 meses. Todo queda donde estaba.",
               "by_hand": ["preguntar qué apps usa y cuáles no reconoce",
                           "scan_adware y scan_spyware: las estafas a personas mayores suelen llegar por una app instalada «de fuera»",
                           "permissions_review: sobre todo SMS, contactos y accesibilidad",
                           "web_notifications_guide: cerrar el grifo de avisos falsos de «virus»",
                           "letra grande y contactos de emergencia: se ponen a mano en Ajustes, con la persona delante",
                           "dejar anotado cómo deshacerlo (history_list, emergency_guide)"]},
}


def profile_plan(adb: Adb, profile: str, user: int = 0, dns_host: str = "") -> dict:
    from .scan.optimize import parse_usage
    from .tweaks import create_tweak_plan
    if profile not in PROFILES:
        raise InvalidArgument(f"perfil desconocido {profile!r}; existen: {sorted(PROFILES)}")
    meta = PROFILES[profile]
    usage = parse_usage(adb.shell("dumpsys usagestats", timeout=120)) if meta["keep_used_days"] else {}
    now = datetime.now()

    def narrow(row: dict) -> None:
        if row["status"] == "ASK" and not meta["ask"]:
            row["status"], row["reason"] = "KEEP", f"El perfil «{profile}» no toca nada que sea una función para alguien."
        elif row["status"] in ("DISABLE", "ASK") and row["package"] in usage:
            days = (now - usage[row["package"]]["last_used"]).days
            if days < meta["keep_used_days"]:
                row["status"], row["reason"] = "KEEP", f"Se abrió hace {days} día(s): el perfil «{profile}» la deja como está."

    plan = create_plan(adb, meta["goal"], user, adjust=narrow)
    tweaks = create_tweak_plan(adb, meta["tweaks"], user=user, dns_host=dns_host or None)
    shown = [r for r in plan["rows"] if r["status"] in ("DISABLE", "ASK")]
    out = {"profile": profile, "title": meta["title"], "what": meta["what"],
           "apps": {"plan_id": plan["plan_id"], "counts": plan["counts"], "rows": shown},
           "tweaks": {"plan_id": tweaks["plan_id"], "counts": tweaks["counts"],
                      "rows": [r for r in tweaks["rows"] if r["status"] in ("APPLY", "ASK", "UNSUPPORTED")]},
           "by_hand": meta["by_hand"],
           "note": "Los planes solo proponen: enseña las filas y aplica (plan_apply) las que la persona apruebe. Antes, backup_create."}
    if meta["keep_used_days"] and not usage:
        out["warning"] = ("No se pudo leer el uso de las apps: no se sabe cuáles se abren. Pregunta a la persona por cada app "
                          "antes de aplicar.")
    return out


def profiles_list() -> list[dict]:
    return [{"profile": k, "title": v["title"], "what": v["what"]} for k, v in PROFILES.items()]
