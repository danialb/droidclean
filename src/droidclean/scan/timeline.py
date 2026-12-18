"""Pop-up timeline and automatic attribution (F-2.5, N-ACU-09).

Events from `dumpsys usagestats` (android-cleanup scripts/usage_events.py, MIT). Every time a browser
comes to the front, look at what happened in the few seconds before:
- a NOTIFICATION_INTERRUPTION from com.android.systemui and no app in between -> a notification or a
  Samsung Routine opened it (check web notifications and Routines);
- an ad screen (ad SDK activity) just before -> an ad inside an app/game was tapped (usually benign);
- a FOREGROUND_SERVICE_START of another non-browser app -> that app launched it (suspect);
- otherwise -> no clear cause (the person may have opened it).
Read-only. Phone text is cleaned before it reaches the agent.
"""
from __future__ import annotations

import datetime as dt
import re

from ..adb import Adb, clean_text
from .adware import BROWSERS

AD_HINTS = re.compile(r"ads?\b|Ad(Activity|View)|Interstitial|Fullscreen|applovin|inmobi|bigo|fyber|"
                      r"mbridge|vungle|unity3d\.ads|ironsource|pangle|bytedance|chartboost|admob|"
                      r"tencentadnet|adroi|mintegral", re.I)
TYPES = {"ACTIVITY_RESUMED", "NOTIFICATION_INTERRUPTION", "FOREGROUND_SERVICE_START"}
_EVENT = re.compile(r'time="(\S+ \S+)" type=(\w+) package=(\S+)(?: class=(\S+))?')
WINDOW_S = 10


def events(usage: str, dates: list[str]) -> list[tuple[str, str, str, str]]:
    seen, out = set(), []
    for line in usage.splitlines():
        m = _EVENT.search(line)
        if not m or m.group(2) not in TYPES or m.group(1)[:10] not in dates:
            continue
        key = (m.group(1)[:19], m.group(2), m.group(3), m.group(4) or "")
        if key not in seen:
            seen.add(key)
            out.append(key)
    return sorted(out)


def _t(s: str) -> dt.datetime:
    return dt.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")


def attribute(evts: list[tuple[str, str, str, str]]) -> list[dict]:
    """One row per browser launch, with the likely cause and the evidence."""
    rows = []
    for i, (when, kind, pkg, cls) in enumerate(evts):
        if kind != "ACTIVITY_RESUMED" or pkg not in BROWSERS:
            continue
        if i and evts[i - 1][2] == pkg:  # browser was already in front: navigation, not a launch
            continue
        t = _t(when)
        before = [e for e in evts[max(0, i - 15):i] if 0 <= (t - _t(e[0])).total_seconds() <= WINDOW_S]
        cause, evidence = "sin causa clara (quizá la abrió la persona)", None
        for e in reversed(before):
            if e[1] == "ACTIVITY_RESUMED" and AD_HINTS.search(e[3] or ""):
                cause, evidence = "anuncio dentro de una app o juego (normalmente benigno)", e
                break
            if e[1] == "FOREGROUND_SERVICE_START" and e[2] not in BROWSERS and not e[2].startswith("com.android."):
                cause, evidence = f"la lanzó la app {e[2]} (sospechosa)", e
                break
            if e[1] == "NOTIFICATION_INTERRUPTION" and e[2] == "com.android.systemui":
                apps_between = [x for x in before if x[1] == "ACTIVITY_RESUMED" and _t(x[0]) > _t(e[0])
                                and x[2] not in ("com.android.systemui",) and x[2] != pkg]
                if not apps_between:
                    cause, evidence = ("una notificación o una Rutina de Samsung (revisar notificaciones web "
                                       "y Rutinas)"), e
                    break
        rows.append({"time": when, "browser": BROWSERS[pkg], "browser_package": pkg, "cause": cause,
                     "evidence": None if not evidence else {"time": evidence[0], "type": evidence[1],
                                                            "package": evidence[2],
                                                            "class": clean_text(evidence[3], 200)}})
    return rows


def timeline(adb: Adb, days: int = 2, date: str = "", around: str = "") -> dict:
    """Browser launches of the last `days` (or of `date`), each with its likely cause. `around`=HH:MM
    also returns every event within 3 minutes of that time, to look at by hand."""
    phone_date = adb.shell("date +%F").strip()
    today = dt.date.fromisoformat(phone_date) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", phone_date) else dt.date.today()
    if date and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("date must be YYYY-MM-DD")
    if around and not re.fullmatch(r"\d{1,2}:\d{2}", around):
        raise ValueError("around must be HH:MM")
    dates = [date] if date else [str(today - dt.timedelta(d)) for d in range(max(1, min(days, 7)))]
    evts = events(adb.shell("dumpsys usagestats", timeout=90), dates)
    out = {"dates": dates, "launches": attribute(evts)}
    if around:
        center = dt.datetime.strptime(f"{dates[0]} {around}", "%Y-%m-%d %H:%M")
        out["around"] = [{"time": e[0], "type": e[1], "package": e[2], "class": clean_text(e[3], 200)}
                         for e in evts if abs((_t(e[0]) - center).total_seconds()) <= 180]
    return out
