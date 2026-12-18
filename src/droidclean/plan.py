"""Deterministic plan with a plan_id (F-3.1, F-3.2, F-3.6, F-3.7; D-03, D-10; device profile F-1.13).

The agent never invents packages: candidates come only from data/packages.json crossed with what is
installed, or from packages the person names AND that exist on the phone. Every row gets a status:
  DISABLE  proposed (low risk, default disable)        ASK      a feature to someone: ask first
  BLOCKED  protected (list, role, keyboard, finance)   SKIP     already disabled/suspended before
  MISSING  not installed for this user                 KEEP     catalog says keep / risky without expert
Plans are stored on the PC and expire after PLAN_TTL_MIN or if the build fingerprint changes.
"""
from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from functools import lru_cache

from .adb import Adb, AdbError, DeviceLost, InvalidArgument, check_package
from .backup import fingerprint_id, user_state
from .device import probe
from .guards import DATA, care_apps, live_protection, protection_reason
from .profiles import advice_for, match, summary as profile_summary
from .state import device_dir, read_json, write_json

PLAN_TTL_MIN = 30
GOALS = {"ads": {"ads", "notification_spam", "recommendations", "store", "preload_stub"},
         "bloat": {"bloat"}, "all": None}


@lru_cache(maxsize=1)
def catalog() -> dict[str, dict]:
    data = json.loads((DATA / "packages.json").read_text(encoding="utf-8"))
    return {e["package"]: e for e in data["entries"]}


@lru_cache(maxsize=1)
def uad() -> dict[str, dict]:
    """Universal Android Debloater list (data/third_party/uad.json, GPL-3.0, local use, D-27): SECONDARY source."""
    path = DATA / "third_party" / "uad.json"
    if not path.is_file():
        return {}
    return {e["package"]: e for e in json.loads(path.read_text(encoding="utf-8"))["entries"]}


UAD_CAUTION = {"Recommended": 0, "Advanced": 1, "Expert": 2, "Unsafe": 3}


def _text(entry: dict, field: str) -> str:
    v = entry.get(field) or {}
    return v.get("es") or v.get("en") or v.get("zh") or ""


def plan_rows(adb: Adb, goal: str = "ads", user: int = 0, packages: list[str] | None = None,
              expert: bool = False):
    """(probe, rows) of the deterministic cross catalog ∩ installed (+ named), with a status per row.
    Shared by create_plan and the read-only scan_bloat (T-1.9)."""
    if goal not in GOALS:
        raise InvalidArgument(f"goal must be one of {sorted(GOALS)}")
    p = probe(adb)
    st = user_state(adb, user)
    installed, disabled, suspended = set(st["installed"]), set(st["disabled"]), set(st["suspended"])
    live = live_protection(p)
    cat = catalog()
    ud = uad()
    kinds = GOALS[goal]
    prof = match(p.props.get("fingerprint", ""), p.model)            # F-1.13
    padv = advice_for(prof)
    p.profile = prof
    named = [check_package(x) for x in (packages or [])]
    from_uad = {k for k in ud if k in installed} if goal in ("bloat", "all") else set()     # D-27
    from .tweaks import alarm_apps
    alarms = alarm_apps(adb, user) & installed
    tested = {k for k, a in padv.items() if a["list"] == "disable" and prof and prof["verification"] == "device"
              and k in installed}
    candidates = sorted(set(named) | from_uad | tested |
                        {k for k, e in cat.items() if k in installed and (kinds is None or e["kind"] in kinds)})
    rows = []
    for pkg in candidates:
        e = cat.get(pkg, {})
        u = ud.get(pkg)
        why_protected = protection_reason(pkg, live)
        what = _text(e, "what") or (u["description"].split("\n")[0][:200] + " (UAD, en inglés)" if u else "")
        row = {"package": pkg, "name": _text(e, "name") or pkg, "what": what, "breaks": _text(e, "breaks"),
               "kind": e.get("kind", "uad" if u and pkg not in named else "named"), "risk": e.get("risk", "unknown"),
               "from_catalog": bool(e), "source": "catálogo" if e else "UAD" if u else "nombrada"}
        if u:
            row["uad"] = {"removal": u["removal"], "list": u["list"], "description": u["description"],
                          "needed_by": u["needed_by"], "dependencies": u["dependencies"]}
            users_of = [x for x in u["needed_by"] if x in installed and x not in disabled]
            if users_of:
                row["breaks"] = (row["breaks"] + " " if row["breaks"] else "") + "La usan: " + ", ".join(users_of) + "."
        if pkg not in installed:
            row["status"], row["reason"] = "MISSING", "No está instalado para este usuario."
        elif why_protected:
            row["status"], row["reason"] = "BLOCKED", why_protected
        elif pkg in disabled or pkg in suspended:
            row["status"], row["reason"] = "SKIP", "Ya estaba desactivado antes: no se toca y no se reactivará al deshacer."
        elif not e and u and pkg not in named:
            level = u["removal"]
            if level in ("Unsafe",) or (level == "Expert" and not expert):
                row["status"], row["reason"] = "KEEP", f"Solo en UAD, que lo marca «{level}»: no se propone sin modo experto."
            else:
                row["status"], row["reason"] = "ASK", (f"Solo en UAD («{level}»), no en nuestro catálogo: confirmar con la "
                                                       "persona qué es antes de quitarlo.")
        elif not e:
            row["status"], row["reason"] = "ASK", "No está en el catálogo: confirmar qué es antes (lo pidió la persona)."
        elif e.get("default") == "keep" or (e["risk"] in ("expert", "unsafe") and not expert):
            row["status"], row["reason"] = "KEEP", "Riesgo alto: solo en modo experto."
        elif e["risk"] == "low" and e.get("default") == "disable":
            row["status"], row["reason"] = "DISABLE", "Bajo riesgo según el catálogo."
        else:
            row["status"], row["reason"] = "ASK", "Es una función para alguien: preguntar."
        if row["status"] == "DISABLE" and u and UAD_CAUTION[u["removal"]] >= 2:
            row["status"], row["reason"] = "ASK", (f"Nuestro catálogo lo da por bajo riesgo, pero UAD lo marca «{u['removal']}»: "
                                                   "preguntar.")
        need = e.get("silence_unless_enabled")       # N-CYP-08 (lote 9): the only app store stays, it is only silenced
        if need and row["status"] in ("DISABLE", "ASK") and (need not in installed or need in disabled):
            row["status"], row["reason"] = "KEEP", (f"Es la única tienda de apps del móvil ({need} no está o está "
                                                     "desactivada): sin ella no se actualiza nada. Silenciar sus avisos con "
                                                     "tweak_plan silence.")
        a = padv.get(pkg)
        if a and row["status"] in ("DISABLE", "ASK", "KEEP"):
            row["profile"] = {"id": prof["id"], "list": a["list"], "why": a["why"], "breaks": a["breaks"]}
            if a["list"] == "never":
                row["status"], row["reason"] = "KEEP", f"El perfil de este modelo dice no tocarlo: {a['why'] or 'lo necesita'}."
            elif a["list"] == "ask" and row["status"] == "DISABLE":
                row["status"], row["reason"] = "ASK", f"El perfil de este modelo avisa: {a['breaks'] or a['why']}."
            elif a["list"] == "disable" and row["status"] in ("ASK", "KEEP") and not e:
                row["status"], row["reason"] = "ASK", "Probado en este modelo (perfil de cleanyourphone): confirmar con la persona."
            if a.get("breaks") and a["breaks"] not in row["breaks"]:
                row["breaks"] = (row["breaks"] + " " if row["breaks"] else "") + f"(perfil) {a['breaks']}"
        if row["status"] in ("DISABLE", "ASK") and u:
            users_of = [x for x in u["needed_by"] if x in installed and x not in disabled]
            if users_of:
                row["status"], row["reason"] = "ASK", row["reason"] + " Otras apps instaladas lo necesitan: " + ", ".join(users_of) + "."
        care = care_apps().get(pkg)                   # N-UAD-11 (lote 10): screen readers, find-my-phone, SOS
        if care and row["status"] in ("DISABLE", "ASK", "KEEP"):
            row["care"], row["breaks"] = care["kind"], care["loses"]
            row["status"], row["reason"] = (("ASK", f"Lo pidió la persona, pero antes hay que decírselo: {care['loses']}")
                                            if pkg in named else
                                            ("KEEP", f"{care['name']}: no se propone nunca. {care['loses']}"))
        elif pkg in alarms and row["status"] in ("DISABLE", "ASK"):           # P59: somebody wakes up with this
            only = not (alarms - disabled - {pkg})
            row["status"], row["reason"] = (("KEEP", "Es el único despertador del móvil: sin él no suena ninguna alarma.") if only else
                                            ("ASK", "Pone alarmas: preguntar con qué app se despierta la persona."))
        elif row["status"] == "DISABLE" and pkg in p.accessibility:
            row["status"], row["reason"] = "ASK", ("Tiene un servicio de accesibilidad encendido: preguntar si la persona "
                                                    "lo usa antes de quitarla.")
        rows.append(row)
    return p, rows


def _readable(adb: Adb, user: int) -> bool:
    try:
        return bool(user_state(adb, user)["installed"])
    except DeviceLost:
        raise
    except AdbError:                       # a closed user answers with an error, not with an empty list (UA-02)
        return False


def reachable_users(adb: Adb, p) -> tuple[list[int], list[dict]]:
    """Users a plan may act on at once (N-UAD-02) and the ones left out with the reason: work profiles belong to a
    company, guests are erased, and a locked private space or folder answers nothing."""
    ok, out = [], []
    for u in p.users:
        why = ("perfil de trabajo: es de la empresa" if u.kind == "work" else "invitado: se borra solo" if u.kind == "guest" else
               "" if _readable(adb, u.id) else "bloqueado o apagado: hay que abrirlo en el móvil")
        if why:
            out.append({"user": u.id, "kind": u.kind, "why": why})
        else:
            ok.append(u.id)
    return ok or [0], out


def merge_users(per_user: dict[int, list[dict]]) -> list[dict]:
    """One row per package, matched by NAME (UAD matches by position, which is wrong when the lists differ). `users` =
    where it would be switched off. Blocked for one user = blocked for all; any doubt = ASK."""
    merged: dict[str, dict] = {}
    for user, rows in per_user.items():
        for r in rows:
            m = merged.setdefault(r["package"], {**r, "users": [], "_seen": []})
            m["_seen"].append(r["status"])
            if r["status"] in ("DISABLE", "ASK"):
                m["users"].append(user)
                if m["status"] not in ("DISABLE", "ASK") or r["status"] == "ASK":
                    m.update({k: r[k] for k in ("status", "reason", "what", "breaks")})
            elif r["status"] == "BLOCKED":
                m["reason"] = r["reason"]
    for m in merged.values():
        for s in ("BLOCKED", "KEEP"):
            if s in m["_seen"]:
                m["status"], m["users"] = s, []
                break
        del m["_seen"]
    return sorted(merged.values(), key=lambda r: r["package"])


def create_plan(adb: Adb, goal: str = "ads", user: int = 0, packages: list[str] | None = None,
                expert: bool = False, adjust=None, all_users: bool = False) -> dict:
    """`adjust(row)`: a cleaning profile (S-19) may turn DISABLE/ASK rows into KEEP, never the other way."""
    p, rows = plan_rows(adb, goal, user, packages, expert)
    extra = {}
    if all_users:
        ids, left_out = reachable_users(adb, p)
        per = {u: rows if u == user else plan_rows(adb, goal, u, packages, expert)[1] for u in ids}
        rows, extra = merge_users(per), {"users": ids, "users_left_out": left_out}
    for r in rows if adjust else []:
        before = r["status"]
        adjust(r)
        if r["status"] != before and r["status"] != "KEEP":
            raise ValueError("a profile can only narrow the plan")
    plan_id = "p-" + secrets.token_hex(4)
    now = datetime.now()
    plan = {"plan_id": plan_id, "created": now.isoformat(timespec="seconds"),
            "expires": (now + timedelta(minutes=PLAN_TTL_MIN)).isoformat(timespec="seconds"),
            "device_key": p.device_key, "serial": adb.serial, "fingerprint_id": fingerprint_id(p.props.get("fingerprint", "")),
            "user": user, **extra, "goal": goal, "expert": expert, "rows": rows,
            "profile": profile_summary(getattr(p, "profile", None)),
            "counts": {s: sum(1 for r in rows if r["status"] == s) for s in ("DISABLE", "ASK", "BLOCKED", "SKIP", "MISSING", "KEEP")}}
    write_json(device_dir(p.device_key) / "plans" / f"{plan_id}.json", plan)
    return plan


def load_plan(device_key: str, plan_id: str) -> dict:
    if not (plan_id.startswith("p-") and plan_id[2:].isalnum()):
        raise InvalidArgument(f"bad plan_id {plan_id!r}")
    plan = read_json(device_dir(device_key) / "plans" / f"{plan_id}.json")
    if not plan:
        raise InvalidArgument(f"plan {plan_id} not found for this phone")
    return plan
