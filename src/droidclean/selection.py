"""Portable selection: «do the same on my mother's phone» (N-CYP-15, N-CYP-14, N-CYP-12).
Format and rules from cleanyourphone tools/upkeep.py `selection`/`read_selection`/`cmd_import` (MIT):

- export: what droidclean applied on THIS phone (apps switched off, reversible settings and per-app restrictions,
  notification channels, screen recipes), with brand / model / Android only — NO serial, fingerprint, device key,
  uid or IP (checked before writing, report.guard; a uid-bound change is exported without its uid);
- import: bounded read (1 MB, utf-8-sig, format tag, every row validated) and it ONLY PLANS: packages go through the
  normal plan (the catalog and the guards decide again on the new phone), settings through a tweak plan with the
  new phone's own prior values, channels and recipes through ui_plan. Nothing is applied without the person.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from .adb import Adb, InvalidArgument, check_package
from .device import probe
from .journal import Journal, NAMESPACES, KEY_RE, OP_RE, PERM_RE
from .state import root

FORMAT = "droidclean-selection/1"
MAX_BYTES = 1_000_000
PORTABLE = {"setting", "appop", "revoke", "standby", "netblock", "permflags", "hibernate", "battery_exempt",
            "distracting", "bg_data", "warning", "listener"}


def export(adb: Adb) -> dict:
    from .report import guard
    p = probe(adb)
    j = Journal(p.device_key)
    applied = j.entries(states={"applied"})
    packages = sorted({e["package"] for e in applied if e["action"] in ("disable", "suspend") and e["user"] == 0})
    changes, seen = [], set()
    for e in applied:
        if e["action"] not in PORTABLE or e["user"] != 0:
            continue
        c = {"action": e["action"], "package": e.get("package"), "new": e.get("new")}
        if e["action"] != "bg_data":                  # its target is the uid of THIS phone
            c["target"] = e.get("target")
        key = json.dumps(c, sort_keys=True)
        if key not in seen:
            seen.add(key)
            changes.append(c)
    channels = sorted({f"{e['package']}:{e['target'][len('channel:'):]}" for e in applied
                       if e["action"] == "ui_toggle" and e["target"].startswith("channel:")})
    recipes = sorted({e["prior"].get("recipe") for e in applied if e["action"] == "ui_toggle" and e["prior"].get("recipe")})
    data = {"format": FORMAT, "created": datetime.now().isoformat(timespec="seconds"),
            "from": {"brand": p.brand, "model": p.model, "android": p.android},
            "packages": packages, "changes": changes, "channels": channels, "recipes": recipes}
    text = json.dumps(data, ensure_ascii=False, indent=1)
    secrets_ = [adb.getprop("ro.serialno"), p.props.get("fingerprint", ""), adb.serial, p.device_key, p.device_key[3:]]
    guard(text, secrets_)                              # N-CYP-12: refuses if an identifier slipped in
    out_dir = root() / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"seleccion-{re.sub(r'[^A-Za-z0-9]+', '-', p.model)[:30]}-{datetime.now():%Y%m%d-%H%M%S}.json"
    path.write_text(text, encoding="utf-8")
    return {"path": str(path), "packages": len(packages), "changes": len(changes), "channels": len(channels),
            "recipes": recipes, "note": "Sin identificadores del móvil. Para usarla en otro: selection_import (solo planifica)."}


def read(path: str) -> dict:
    """Bounded, strict read of a selection file the person brings (N-CYP-14)."""
    f = Path(path)
    if not f.is_file() or f.suffix.lower() != ".json":
        raise InvalidArgument("tiene que ser un fichero .json que exista")
    if f.stat().st_size > MAX_BYTES:
        raise InvalidArgument("el fichero pasa de 1 MB: no es una selección de droidclean")
    try:
        data = json.loads(f.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise InvalidArgument(f"no es JSON válido: {str(exc)[:80]}") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise InvalidArgument(f"no es una selección de droidclean (falta format={FORMAT})")
    pk = data.get("packages", [])
    if not isinstance(pk, list) or len(pk) > 2000:
        raise InvalidArgument("lista de paquetes no válida")
    packages = [check_package(x) for x in pk]
    changes = []
    for c in data.get("changes", []) or []:
        if not isinstance(c, dict) or c.get("action") not in PORTABLE:
            continue
        if c.get("package") is not None:
            check_package(c["package"])
        t, a = c.get("target"), c["action"]
        if a == "setting" and not (isinstance(t, str) and t.partition("/")[0] in NAMESPACES and KEY_RE.match(t.partition("/")[2])):
            continue
        if a == "appop" and not (isinstance(t, str) and OP_RE.match(t)):
            continue
        if a in ("revoke", "permflags") and not (isinstance(t, str) and PERM_RE.match(t)):
            continue
        if not isinstance(c.get("new"), (str, type(None))) or len(str(c.get("new") or "")) > 300:
            continue
        changes.append({"action": a, "package": c.get("package"), "target": t, "new": c.get("new")})
    channels = [x for x in data.get("channels", []) or [] if isinstance(x, str) and ":" in x and len(x) < 300]
    recipes = [x for x in data.get("recipes", []) or [] if isinstance(x, str) and x.replace("_", "").isalnum()]
    return {"from": data.get("from", {}), "packages": packages, "changes": changes, "channels": channels, "recipes": recipes}


def import_plans(adb: Adb, path: str) -> dict:
    """Read a selection and make PLANS on this phone (never applies)."""
    from .plan import create_plan
    from .tweaks import change_rows_plan
    sel = read(path)
    p = probe(adb)
    out = {"from": sel["from"], "to": {"brand": p.brand, "model": p.model, "android": p.android}, "plans": []}
    if sel["packages"]:
        plan = create_plan(adb, "all", 0, sel["packages"])
        out["plans"].append({"kind": "packages", "plan_id": plan["plan_id"], "counts": plan["counts"]})
    if sel["changes"]:
        plan = change_rows_plan(adb, sel["changes"], "import", "traído de otro móvil")
        out["plans"].append({"kind": "settings", "plan_id": plan["plan_id"], "counts": plan["counts"]})
    if sel["channels"] or sel["recipes"]:
        from .uiplan import create_ui_plan
        plan = create_ui_plan(adb, sel["channels"], sel["recipes"])
        out["plans"].append({"kind": "screen", "plan_id": plan["plan_id"], "counts": plan["counts"]})
    out["note"] = ("Son planes para ESTE móvil: el catálogo y las protecciones han vuelto a decidir. Enséñaselos a la "
                   "persona y aplica con plan_apply solo lo que apruebe.")
    if sel["from"].get("brand", "").lower() != p.brand.lower():
        out["warning"] = "La selección viene de otra marca: muchas filas saldrán como «no instalada» o «preguntar»."
    return out
