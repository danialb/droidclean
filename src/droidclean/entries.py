"""Settings pages droidclean can open for the person or for a recipe (F-5.6, F-5.7; data/settings_entries.json).

Only entries from the data file: there is no free deep link or URL (INFORME-adb-mcp §6: `open_deeplink` libre).
Every value that reaches the phone shell is validated and quoted (shq). Brand entries come from android-ad-cleaner
tool/entries.py (rewritten as facts, no licence); Samsung routines from android-cleanup SKILL.md step 3 (MIT).
"""
from __future__ import annotations

import json
import re
from functools import lru_cache

from .adb import check_package, shq
from .guards import DATA

COMPONENT_RE = re.compile(r"^[A-Za-z][\w]*(?:\.[\w]+)+/[\w.$]+$")
ACTION_RE = re.compile(r"^[A-Za-z][\w]*(?:\.[\w]+)+$")
EXTRA_KEY_RE = re.compile(r"^[A-Za-z][\w.]+$")
CLEAR_TASK = "0x10008000"
START_ERRORS = re.compile(r"Error:|unable to resolve|Permission Denial|does not exist|not found|SecurityException|"
                          r"Activity class \{.*\} does not exist", re.I)


class EntryError(ValueError):
    pass


@lru_cache(maxsize=1)
def data() -> dict:
    return json.loads((DATA / "settings_entries.json").read_text(encoding="utf-8"))


def family(brand: str) -> str:
    b = (brand or "").strip().lower()
    return next((f for f, brands in data()["families"].items() if b in brands), "")


def check_channel(channel: str) -> str:
    """Channel ids are app-defined text (web channels look like `web:https://site;1338…`). Refused when Samsung
    showed them cut with «…» (N-ADC-15) or when they hold control characters."""
    if not channel or len(channel) > 200 or re.search(r"[\x00-\x1f\x7f]", channel):
        raise EntryError("identificador de canal no válido")
    if channel.endswith(("…", "...")):
        raise EntryError("el identificador del canal sale recortado («…»): hay que ir por la página de la app")
    return channel


def entries_for(brand: str, sdk: int) -> list[dict]:
    """Entries that make sense on this phone: generic ones (by SDK) + those of its brand family."""
    fam = family(brand)
    out = []
    for eid, e in data()["generic"].items():
        if sdk and e.get("min_sdk") and sdk < e["min_sdk"]:
            continue
        if eid == "samsung_routines" and fam != "samsung":
            continue
        out.append(_public(eid, e, "generic"))
    for eid, e in data()["brand"].get(fam, {}).items():
        out.append(_public(eid, e, fam))
    return out


def _public(eid: str, e: dict, scope: str) -> dict:
    kind = "direct" if (e.get("component") or e.get("action") or e.get("same_as")) else "search" if e.get("search") else "menu"
    return {"id": eid, "scope": scope, "title": e["title"], "kind": kind, "menu": e.get("menu", ""),
            "needs": e.get("needs", []), "verified": e.get("verified", False)}


def resolve(brand: str, entry_id: str) -> dict:
    fam = family(brand)
    e = data()["brand"].get(fam, {}).get(entry_id) or data()["generic"].get(entry_id)
    if e is None:
        raise EntryError(f"entrada desconocida {entry_id!r} para esta marca")
    if e.get("same_as"):
        e = {**data()["generic"][e["same_as"]], "title": e["title"], "menu": e.get("menu", "")}
    return e


def _fill(value: str, package: str | None, channel: str | None) -> str:
    if "{package}" in value:
        if not package:
            raise EntryError("esta página necesita el paquete (package)")
        value = value.replace("{package}", check_package(package))
    if "{channel}" in value:
        if not channel:
            raise EntryError("esta página necesita el canal (channel)")
        value = value.replace("{channel}", check_channel(channel))
    return value


def start_commands(e: dict, package: str | None = None, channel: str | None = None) -> list[list[str]]:
    """adb shell argument lists to try in order (component first, then the public action). Empty = menu only."""
    cmds = []
    comp, action = e.get("component"), e.get("action")
    flags = [] if e.get("keep_task") else ["-f", CLEAR_TASK]
    if comp and not (action and e.get("package")):
        if not COMPONENT_RE.match(comp):
            raise EntryError("componente mal formado en los datos")
        cmds.append(["am", "start", *flags, "-n", shq(comp)])
    for act in [a for a in (action, e.get("alt_action")) if a]:
        if not ACTION_RE.match(act):
            raise EntryError("acción mal formada en los datos")
        cmd = ["am", "start", "-f", CLEAR_TASK, "-a", act]
        if e.get("package"):
            cmd += ["-p", check_package(e["package"])]
        if e.get("data"):
            cmd += ["-d", shq(_fill(e["data"], package, channel))]
        for k, v in (e.get("extras") or {}).items():
            if not EXTRA_KEY_RE.match(k):
                raise EntryError("extra mal formado en los datos")
            cmd += ["--es", k, shq(_fill(v, package, channel))]
        cmds.append(cmd)
    if comp and action and e.get("package"):       # OPPO: public intent first, then the page itself (keep_task)
        cmds.append(["am", "start", *flags, "-n", shq(comp)])
    for need in e.get("needs", []):
        if need == "package" and not package:
            raise EntryError("esta página necesita el paquete (package)")
        if need == "channel" and not channel:
            raise EntryError("esta página necesita el canal (channel)")
    return cmds


def expected_package(e: dict) -> str | None:
    if e.get("expect_package"):
        return e["expect_package"]
    if e.get("component"):
        return e["component"].split("/", 1)[0]
    return None


def browser_menu(package: str) -> dict | None:
    return data()["browsers"].get(package)
