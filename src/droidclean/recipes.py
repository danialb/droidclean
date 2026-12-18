"""Declarative screen recipes (F-5.9, S-33): data only, a closed list of steps, validated before use. Nothing in a
recipe is code (CLAUDE.md «nunca código ejecutable junto a los datos»; android-ad-cleaner exec'd its recipe .py
files: AUDITORIA rule 4). A recipe only runs inside an approved ui plan (uiplan.py).

Steps:
  {"op": "open", "entry": <id in settings_entries.json>}
  {"op": "wait_text", "any": [texts], "timeout": s ≤ 15}
  {"op": "tap_text", "any": [texts]}           enter a sub-page by its row title (forbidden labels refused)
  {"op": "switches", "targets": [[spellings], …], "want": "auto"|"on"|"off", "tap": "switch"|"title",
   "page_wide": false}                          all targets present or nothing is touched (N-ADC-30)
  {"op": "back"}
"""
from __future__ import annotations

import json
from functools import lru_cache

from .guards import DATA

OPS = {"open", "wait_text", "tap_text", "switches", "back"}
RECIPE_KEYS = {"id", "title", "pieces", "source", "families", "requires_package", "verified", "steps", "after"}


class RecipeError(ValueError):
    pass


def _texts(v, where: str) -> list[str]:
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and 0 < len(x) <= 120 for x in v):
        raise RecipeError(f"{where}: lista de textos no válida")
    return v


def validate(r: dict) -> dict:
    from .entries import data as entries_data
    if not isinstance(r, dict) or set(r) - RECIPE_KEYS or not {"id", "title", "steps", "families"} <= set(r):
        raise RecipeError(f"receta con claves no válidas: {sorted(set(r) - RECIPE_KEYS) if isinstance(r, dict) else r}")
    rid = r["id"]
    if not isinstance(rid, str) or not rid.replace("_", "").isalnum():
        raise RecipeError("id de receta no válido")
    known_entries = set(entries_data()["generic"]) | {k for fam in entries_data()["brand"].values() for k in fam}
    opened = False
    for i, st in enumerate(r["steps"]):
        where = f"{rid} paso {i + 1}"
        op = st.get("op") if isinstance(st, dict) else None
        if op not in OPS:
            raise RecipeError(f"{where}: operación desconocida {op!r} (permitidas: {sorted(OPS)})")
        if op == "open":
            if st.get("entry") not in known_entries:
                raise RecipeError(f"{where}: entrada {st.get('entry')!r} no existe en settings_entries.json")
            opened = True
        elif not opened:
            raise RecipeError(f"{where}: la receta tiene que empezar abriendo una página (open)")
        if op in ("wait_text", "tap_text"):
            _texts(st.get("any"), where)
            if op == "wait_text" and not (0 < float(st.get("timeout", 8)) <= 15):
                raise RecipeError(f"{where}: timeout entre 0 y 15 s")
        if op == "switches":
            t = st.get("targets")
            if not isinstance(t, list) or not t:
                raise RecipeError(f"{where}: faltan los interruptores (targets)")
            for v in t:
                _texts(v, where)
            if st.get("want", "auto") not in ("auto", "on", "off") or st.get("tap", "switch") not in ("switch", "title"):
                raise RecipeError(f"{where}: want o tap no válidos")
            if st.get("page_wide"):
                raise RecipeError(f"{where}: apagar una página entera no está permitido (N-ADC-30)")
    return r


@lru_cache(maxsize=1)
def all_recipes() -> dict[str, dict]:
    out = {}
    for path in sorted((DATA / "recipes").glob("*.json")):
        r = validate(json.loads(path.read_text(encoding="utf-8")))
        if r["id"] != path.stem:
            raise RecipeError(f"{path.name}: el id tiene que coincidir con el nombre del fichero")
        out[r["id"]] = r
    return out


def for_brand(brand: str) -> list[dict]:
    from .entries import family
    fam = family(brand)
    return [r for r in all_recipes().values() if "*" in r["families"] or fam in r["families"]]


def public(r: dict) -> dict:
    return {"id": r["id"], "title": r["title"], "families": r["families"], "verified": r.get("verified", False),
            "requires_package": r.get("requires_package"), "after": r.get("after", ""),
            "switches": [t[0] for st in r["steps"] if st["op"] == "switches" for t in st["targets"]]}
