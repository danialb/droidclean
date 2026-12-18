"""Three small reads that explain «strange» apps (lote 10): another operator's apps (N-AAD-06), apps another tool left
suspended (N-ADC-38) and the Chinese makers' quick apps, which ads jump into (N-ADC-22/23). Sections of
device_insights; nothing is changed here. Package ids and the vivo setting are facts from android-ad-cleaner
tool/run.py (no licence: reimplemented); operator prefixes are the makers' own namespaces (**verificar**, I-27)."""
from __future__ import annotations

import re

from ..adb import Adb

# operator -> (package pattern, words that name it in gsm.sim.operator.alpha / gsm.operator.alpha)
OPERATORS = [(n, re.compile(rx, re.I), re.compile(al, re.I)) for n, rx, al in (
    ("Movistar / O2", r"^(es\.movistar|com\.movistar|com\.telefonica|com\.dti\.telefonica)\b", r"movistar|telef[oó]nica|\bo2\b"),
    ("Vodafone", r"^(com|es)\.vodafone\b", r"vodafone|lowi"),
    ("Orange", r"^(com|es|fr)\.orange\b", r"orange|jazztel|simyo|amena|sosh"),
    ("MásMóvil / Yoigo", r"^(com|es)\.(masmovil|yoigo)\b", r"m[aá]sm[oó]vil|yoigo|pepephone|lebara|llamaya"),
    ("Digi", r"^com\.digimobil\b", r"digi"),
    ("TIM", r"^(com|it)\.tim\b", r"\btim\b"),
    ("WindTre", r"^(com\.wind|it\.windtre)\b", r"wind|\btre\b"),
    ("Telekom / T-Mobile", r"^(de|com)\.telekom\b|^com\.tmobile\b", r"telekom|t-?mobile"),
    ("Bouygues", r"^fr\.bouyguestelecom\b", r"bouygues"),
    ("SFR", r"^(fr|com)\.sfr\b", r"\bsfr\b"),
    ("NOS", r"^pt\.nos\b", r"\bnos\b"),
    ("MEO", r"^pt\.meo\b", r"\bmeo\b"),
    ("AT&T", r"^com\.att\b|^com\.dti\.att\b", r"at&?t"),
    ("Verizon", r"^com\.(verizon|vzw)\b", r"verizon"),
    ("Sprint", r"^com\.sprint\b|\.sprint\b", r"sprint"),
)]
# package -> (name, what breaks). None = switch it off with plan_create; a text = keep it, and why
QUICK_APPS = {
    "com.nearme.instant.platform": ("OPPO/OnePlus/realme", "la usan tarjetas del sistema (paquetería…): sin ella no abren"),
    "com.oppo.instant.local.service": ("OPPO/OnePlus/realme", None),
    "com.nearme.instant.card": ("OPPO/OnePlus/realme", None),
    "com.hihonor.quickengine": ("Honor", None), "com.hihonor.quickgame": ("Honor", None),
    "com.honor.quickgamecenter": ("Honor", None), "com.huawei.fastapp": ("Huawei", None),
    "com.miui.hybrid": ("Xiaomi/Redmi/POCO", None), "com.miui.hybrid.accessory": ("Xiaomi/Redmi/POCO", None),
    "com.vivo.hybrid": ("vivo/iQOO", None),
}
VIVO_SWITCH = "switch_quick_app_service"


def _packages(adb: Adb, flags: str = "") -> set[str]:
    return {l[8:].strip() for l in adb.pm(f"pm list packages {flags}--user 0").splitlines() if l.startswith("package:")}


def foreign_operator(adb: Adb) -> dict:
    """Apps of operators the SIM does not belong to. Without a SIM name nothing is called foreign."""
    from ..guards import live_protection, protection_reason
    from ..device import probe
    names = " ".join(adb.getprop(k) for k in ("gsm.sim.operator.alpha", "gsm.operator.alpha", "ro.carrier")).strip(" ,")
    off = _packages(adb, "-d ")
    found = [(pkg, name, al) for pkg in sorted(_packages(adb) - off) for name, rx, al in OPERATORS if rx.search(pkg)]
    if not found:
        return {"sim": names or None, "foreign": [], "own": [], "note": "No hay apps de operadoras."}
    own = [{"package": p, "operator": n} for p, n, al in found if al.search(names)]
    rest = [(p, n) for p, n, al in found if not al.search(names)]
    if not re.sub(r"\b(unknown|null|default)\b", "", names, flags=re.I).strip(" ,"):
        return {"sim": None, "foreign": [], "own": [], "undecided": [{"package": p, "operator": n} for p, n in rest],
                "note": "No se lee la operadora (¿sin SIM?): preguntar a la persona con quién está antes de llamar «ajena» a ninguna."}
    live = live_protection(probe(adb))
    rows = [{"package": p, "operator": n, "protected": protection_reason(p, live)} for p, n in rest]
    todo = [r["package"] for r in rows if not r["protected"]]
    return {"sim": names, "foreign": rows, "own": own, "plan_create": {"packages": todo} if todo else None,
            "note": ("Móvil comprado a otra operadora o de segunda mano. Preguntar antes: las marcas pequeñas usan la red de una "
                     "grande, y la app de facturas de otra línea de la familia también sale aquí.") if rows else
                    "Las apps de operadora son de la suya."}


def suspended_elsewhere(adb: Adb) -> dict:
    """Suspended apps that droidclean did not suspend: they look broken («esta app no está disponible»)."""
    from ..backup import user_state
    from ..device import probe
    from ..guards import live_protection, protection_reason
    from ..journal import Journal
    p = probe(adb)
    ours = {e["package"] for e in Journal(p.device_key).entries(states={"applied"}) if e["action"] in ("suspend", "quarantine_flag")}
    live, rows = live_protection(p), []
    for pkg in user_state(adb, 0)["suspended"]:
        if pkg in ours:
            continue
        m = re.search(r"suspendingPackage=(?:<\d+>)?([\w.]+)|suspendingPackages?:?\s*\[?([\w.]+)", adb.shell(f"dumpsys package {pkg}"))
        by = next((g for g in m.groups() if g), None) if m else None
        rows.append({"package": pkg, "by": by, "important": bool(protection_reason(pkg, live)),
                     "fix": ("una herramienta por ADB (otro ordenador o programa): se quita con esa herramienta, o a mano con "
                             f"`adb shell pm unsuspend --user 0 {pkg}`") if by == "com.android.shell" else
                            f"abrir «{by}» y reactivarla desde ahí" if by else "Android no dice quién la suspendió: ¿control parental, "
                            "Bienestar digital, modo concentración u otra app de congelar?"})
    rows.sort(key=lambda r: not r["important"])
    return {"suspended": rows, "note": "Suspendidas por otro. Explican fallos raros; droidclean no las toca." if rows else
            "Ninguna app suspendida por otra herramienta."}


def quick_apps(adb: Adb) -> dict:
    """Quick-app platforms present, whether they run, and who opens `hap://` links (an ad's way in)."""
    here, off = _packages(adb) & set(QUICK_APPS), _packages(adb, "-d ")
    if not here:
        return {"quick_apps": [], "note": "Este móvil no tiene miniapps («quick apps»)."}
    switch = adb.shell(f"settings get secure {VIVO_SWITCH}").strip() if "com.vivo.hybrid" in here else ""
    rows = []
    for pkg in sorted(here):
        brand, keep = QUICK_APPS[pkg]
        closed = pkg in off or (pkg == "com.vivo.hybrid" and switch == "0")
        rows.append({"package": pkg, "brand": brand, "off": closed, "running": bool(adb.shell(f"pidof {pkg}").strip()), "keep": keep,
                     "how": None if closed or keep else {"tweak_plan": ["quick_apps_vivo"]} if pkg == "com.vivo.hybrid" else
                            {"plan_create": {"packages": [pkg]}}})
    out = adb.shell("cmd package query-activities --brief --user 0 -a android.intent.action.VIEW -d hap://app/x")
    handlers = sorted({l.strip().split("/")[0] for l in out.splitlines() if re.fullmatch(r"\s*[\w.]+/[\w.$]+\s*", l)})
    return {"quick_apps": rows, "opens_hap_links": handlers,
            "note": "Las miniapps se abren desde anuncios con enlaces hap://. Quitarlas no afecta a las apps normales."}
