"""Tweak bundles P-1…P-5 (lote 8, D-34; docs/informes/INFORME-OPTIMIZACION.md §4). Only PLANS of reversible pieces:
measure (bench_snapshot) -> preset_plan -> the person approves row by row -> plan_apply -> measure again ->
bench_compare; whatever did not beat the noise is undone with `restore`. Tweaks that do not apply to this phone
(Android version, 60 Hz screen, brand) come back as UNSUPPORTED/SKIP rows by themselves.
"""
from __future__ import annotations

from .adb import Adb, InvalidArgument
from .device import probe

PRESETS = {
    "movil_viejo": {"title": "Móvil viejo (p. ej. Redmi 9C, Android 10, 2–3 GB)", "id": "P-1",
                    "tweaks": ["animations", "scans", "speed_undo", "battery_defaults", "data_saver", "device_config_undo"],
                    "unused_apps": True, "steps_by_hand": ["storage_cleanup what=caches (con confirmación)",
                                                           "si queda < 15 % libre: scan_storage y que la persona borre a mano"]},
    "bateria": {"title": "Batería al máximo", "id": "P-2",
                "tweaks": ["scans", "speed_undo", "battery_defaults", "battery_saver_auto", "refresh_60", "data_saver"],
                "unused_apps": True, "steps_by_hand": ["modo oscuro solo si la pantalla es OLED (en LCD no ahorra)"]},
    "fluido": {"title": "Fluido", "id": "P-3", "tweaks": ["speed_undo", "device_config_undo", "cached_freezer"], "art_apps": True,
               "steps_by_hand": ["medir arranque y tirones antes y después (bench_snapshot con apps)"]},
    "mantenimiento": {"title": "Mantenimiento mensual", "id": "P-4", "tweaks": [],
                      "steps_by_hand": ["storage_cleanup what=caches y what=art (con confirmación)",
                                        "storage_cleanup what=flash solo si bench_snapshot da latencia alta y está cargando",
                                        "upkeep_check", "device_insights sections=[updates]", "scan_battery (salud)",
                                        "scan_storage (restos de apps desinstaladas, se borran a mano)",
                                        "optimize_audit (apps sin uso)"]},
    "privacidad_red": {"title": "Privacidad de red", "id": "P-5", "tweaks": ["private_dns", "data_saver", "captive_portal"],
                       "steps_by_hand": ["el DNS privado necesita `dns_host` (p. ej. dns.adguard-dns.com)"]},
}


def preset_plan(adb: Adb, preset: str, packages: list[str] | None = None, dns_host: str = "", user: int = 0) -> dict:
    """Build the plans of a bundle. `packages`: for «fluido», the apps to recompile (O-06); for the others, overrides
    the unused-app list from the audit. Returns one tweak plan per kind of row plus the steps done by hand."""
    from .scan.optimize import unused_apps
    from .tweaks import create_tweak_plan
    if preset not in PRESETS:
        raise InvalidArgument(f"paquete desconocido {preset!r}; existen: {sorted(PRESETS)}")
    meta = PRESETS[preset]
    p = probe(adb)
    plans = []
    if meta["tweaks"]:
        plans.append(create_tweak_plan(adb, meta["tweaks"], user=user, dns_host=dns_host or None))
    if meta.get("unused_apps"):
        pkgs = packages if packages is not None else [r["package"] for r in unused_apps(adb, 60, user)["unused"]
                                                      if not r["notify_risk"]]
        if pkgs:
            plans.append(create_tweak_plan(adb, ["hibernate" if p.sdk >= 31 else "no_background"], packages=pkgs, user=user))
    if meta.get("art_apps"):
        if packages:
            plans.append(create_tweak_plan(adb, ["art_profile"], packages=packages, user=user))
    return {"preset": preset, "id": meta["id"], "title": meta["title"],
            "plans": [{"plan_id": x["plan_id"], "counts": x["counts"], "rows": x["rows"]} for x in plans],
            "steps_by_hand": meta["steps_by_hand"] + ([] if packages or not meta.get("art_apps") else
                                                      ["di qué apps se abren lentas para recompilarlas (packages)"]),
            "measure": "bench_snapshot label=antes ANTES de aplicar; después bench_snapshot label=despues y bench_compare"}
