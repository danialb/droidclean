"""Device profiles (F-1.13): the profile of THIS phone from data/profiles.json (cleanyourphone, MIT).

Matching: the build fingerprint regex first; failing that, the exact model id (only as «parecido», never to act).
A profile is a starting point, never permission (cleanyourphone profiles/README): `never` keeps a package out of
the plan (KEEP with the profile's reason), `ask` turns a catalog DISABLE into ASK with the profile's «what breaks»,
`disable` lists only exist in profiles tested on a phone (`verification: device`) and still go to the person (ASK).
"""
from __future__ import annotations

import json
import re
from functools import lru_cache

from .guards import DATA


@lru_cache(maxsize=1)
def profiles() -> list[dict]:
    path = DATA / "profiles.json"
    return json.loads(path.read_text(encoding="utf-8"))["profiles"] if path.is_file() else []


def match(fingerprint: str, model: str = "") -> dict | None:
    """{profile…, "match": "fingerprint"|"model"} or None. The generic profile never matches here."""
    fp = fingerprint or ""
    for pr in profiles():
        if pr["generic"] or not pr["fingerprint_regex"]:
            continue
        try:
            if fp and re.search(pr["fingerprint_regex"], fp):
                return {**pr, "match": "fingerprint"}
        except re.error:
            continue
    m = (model or "").strip().lower()
    for pr in profiles():
        if not pr["generic"] and m and pr["model"].lower() == m:
            return {**pr, "match": "model"}
    return None


def summary(pr: dict | None) -> dict | None:
    if not pr:
        return None
    return {"id": pr["id"], "name": pr["marketing_name"] or pr["model"], "verification": pr["verification"],
            "match": pr["match"], "tested_builds": len(pr["tested"]), "never": len(pr["never"]), "ask": len(pr["ask"]),
            "disable": len(pr["disable"]), "notes": pr["notes"],
            "warning": ("" if pr["match"] == "fingerprint" else
                        "El modelo coincide pero la versión del sistema no: el perfil es orientativo.")}


def advice_for(pr: dict | None) -> dict[str, dict]:
    """package -> {"list": never|ask|disable, "why", "breaks"} from the matched profile."""
    out: dict[str, dict] = {}
    if not pr:
        return out
    for lst in ("disable", "ask", "never"):
        for r in pr[lst]:
            out[r["package"]] = {"list": lst, "why": r.get("why", ""), "breaks": r.get("breaks", "")}
    return out
