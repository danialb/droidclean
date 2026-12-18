"""Bisect: «something broke after the cleaning; which app was it?» (F-4.9). Rules from cleanyourphone
tools/bisect_search.py (MIT), reimplemented on droidclean's journal:

- suspects = apps droidclean disabled or suspended (journal «applied»), main user only;
- each step turns ON half of the remaining candidates and asks the person «¿ya funciona?»; the answer halves them;
- the step is saved BEFORE touching the phone (resumable after a crash or a lost cable);
- before each step every candidate is re-read: if one changed by itself the search stops as «unsure» and never
  names a culprit;
- the end is checked: culprit on, everything else off -> «¿funciona?». Yes = found (it stays on); no = the problem
  was not caused by these changes (not_caused);
- every enable/disable goes through the journal (the original entry becomes «reverted»; re-disabling makes a new
  «applied» entry with plan_id `bisect-…`), so restore keeps working;
- abort puts every candidate back to disabled.
State: devices/<key>/bisect.json.
"""
from __future__ import annotations

import secrets
from datetime import datetime

from .adb import Adb, check_package
from .device import probe
from .guards import Refused, check_writable, live_protection, protection_reason
from .journal import Journal
from .state import device_dir, read_json, write_json


def _path(device_key: str):
    return device_dir(device_key) / "bisect.json"


def status(adb: Adb) -> dict:
    p = probe(adb)
    st = read_json(_path(p.device_key), None)
    if not st:
        return {"active": False}
    return {"active": st["status"] in ("testing", "verify"), **{k: st[k] for k in ("status", "step", "candidates", "on_now", "history")},
            "culprit": st.get("culprit"), "question": _question(st)}


def _question(st: dict) -> str:
    if st["status"] == "testing":
        return (f"Paso {st['step']}: se han vuelto a encender {len(st['on_now'])} apps. Que la persona pruebe lo que "
                "fallaba y diga si ya funciona (bisect_answer works=true/false).")
    if st["status"] == "verify":
        return f"Comprobación final: solo {st['culprit']} está encendida. ¿Funciona ya lo que fallaba?"
    return ""


def _state_of(adb: Adb, pkg: str, user: int) -> bool:
    """True = enabled (not disabled and not suspended)."""
    from .actions import is_disabled, is_suspended
    return not is_disabled(adb, pkg, user) and not is_suspended(adb, pkg, user)


def _set(adb: Adb, journal: Journal, st: dict, pkg: str, on: bool) -> None:
    from .actions import _disable, _undo
    if on:
        e = next((e for e in reversed(journal.entries(states={"applied"}))
                  if e.get("package") == pkg and e["action"] in ("disable", "suspend") and e["user"] == st["user"]), None)
        if e:
            _undo(adb, journal, e)
    else:
        _disable(adb, journal, st["plan_id"], pkg, st["user"])


def _move_to(adb: Adb, journal: Journal, st: dict, on: list[str]) -> None:
    """Make exactly `on` enabled among all suspects (others disabled). Saved before touching."""
    st["target_on"] = sorted(on)
    write_json(_path(journal.path.parent.name), st)
    for pkg in st["suspects"]:
        want = pkg in on
        if _state_of(adb, pkg, st["user"]) != want:
            _set(adb, journal, st, pkg, want)
    st["on_now"] = sorted(on)
    st.pop("target_on", None)
    write_json(_path(journal.path.parent.name), st)


def _changed_by_itself(adb: Adb, st: dict) -> list[str]:
    return [p for p in st["suspects"] if _state_of(adb, p, st["user"]) != (p in st["on_now"])]


def start(adb: Adb, packages: list[str] | None = None, confirm: bool = False) -> dict:
    if not confirm:
        raise Refused("El bisect enciende y apaga apps: la persona tiene que aprobarlo (confirm=true).")
    p = probe(adb)
    check_writable(p)
    old = read_json(_path(p.device_key), None)
    if old and old["status"] in ("testing", "verify"):
        raise Refused("Ya hay un bisect a medias: contesta (bisect_answer) o cancélalo (bisect_abort).")
    journal = Journal(p.device_key)
    live = live_protection(p)
    applied = [e for e in journal.entries(states={"applied"}) if e["action"] in ("disable", "suspend") and e["user"] == 0]
    suspects = sorted({e["package"] for e in applied if not protection_reason(e["package"], live)})
    if packages:
        wanted = {check_package(x) for x in packages}
        suspects = [x for x in suspects if x in wanted]
    if not suspects:
        raise Refused("No hay apps desactivadas por droidclean que sospechar (o ninguna de las indicadas).")
    st = {"plan_id": "bisect-" + secrets.token_hex(3), "started": datetime.now().isoformat(timespec="seconds"),
          "user": 0, "suspects": suspects, "candidates": suspects, "on_now": [], "step": 0, "status": "testing",
          "history": []}
    if len(suspects) == 1:
        st["status"], st["culprit"] = "verify", suspects[0]
        _move_to(adb, journal, st, suspects)
    else:
        st["step"] = 1
        _move_to(adb, journal, st, suspects[: len(suspects) // 2])
    return status(adb)


def answer(adb: Adb, works: bool, confirm: bool = False) -> dict:
    if not confirm:
        raise Refused("Cada paso cambia apps: hace falta confirm=true (la persona contestó).")
    p = probe(adb)
    check_writable(p)
    st = read_json(_path(p.device_key), None)
    if not st or st["status"] not in ("testing", "verify"):
        raise Refused("No hay ningún bisect en marcha (bisect_start).")
    journal = Journal(p.device_key)
    moved = _changed_by_itself(adb, st)
    if moved:
        st["status"] = "unsure"
        st["history"].append({"step": st["step"], "changed_by_itself": moved})
        write_json(_path(p.device_key), st)
        return {**status(adb), "advice": "Algunas apps cambiaron solas durante la búsqueda: no se puede saber cuál era. "
                                         "Nada se acusa; restore deja todo como antes."}
    st["history"].append({"step": st["step"], "on": st["on_now"], "works": bool(works)})
    if st["status"] == "verify":
        st["status"] = "found" if works else "not_caused"
        if not works:
            _move_to(adb, journal, st, [])                 # back to everything off, as before the search
        write_json(_path(p.device_key), st)
        out = status(adb)
        out["advice"] = (f"La culpable es {st['culprit']}: se queda encendida (no se vuelve a proponer sin preguntar)."
                         if works else "Lo que falla no lo causaron estas apps: se han vuelto a apagar todas.")
        return out
    half = [c for c in st["candidates"] if c in st["on_now"]]
    st["candidates"] = half if works else [c for c in st["candidates"] if c not in st["on_now"]]
    st["step"] += 1
    if len(st["candidates"]) == 1:
        st["status"], st["culprit"] = "verify", st["candidates"][0]
        _move_to(adb, journal, st, st["candidates"])
    else:
        _move_to(adb, journal, st, st["candidates"][: len(st["candidates"]) // 2])
    return status(adb)


def abort(adb: Adb, confirm: bool = False) -> dict:
    if not confirm:
        raise Refused("Cancelar vuelve a apagar las apps encendidas por el bisect: hace falta confirm=true.")
    p = probe(adb)
    check_writable(p)
    st = read_json(_path(p.device_key), None)
    if not st or st["status"] not in ("testing", "verify", "unsure"):
        return {"aborted": False, "reason": "no hay ningún bisect en marcha"}
    _move_to(adb, Journal(p.device_key), st, [])
    st["status"] = "aborted"
    write_json(_path(p.device_key), st)
    return {"aborted": True, "note": "Todas las apps sospechosas vuelven a estar desactivadas, como antes del bisect."}
