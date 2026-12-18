"""Switches on screen: find them, decide which way they should go, flip them and re-read (F-5.8, N-ADC-01, 02, 09,
10, 30, 32). Reimplemented from ideas in android-ad-cleaner tool/phone/toggler.py, tool/row.py and tool/polarity.py
(no licence: nothing copied). Word lists are data (data/polarity.json, data/ui_words.json).

- norm_key: zero-width out -> NFKC -> no spaces (incl. U+3000) -> no punctuation -> lower case (N-ADC-09).
- switch_rows: rows with a switch from the uiautomator tree; the tap point is the switch itself, greyed if it or an
  ancestor (up to 6) is disabled, title from the row, state suffixes («, On», «，开启») stripped (N-ADC-10).
- want_state: polarity — «Limitar seguimiento de anuncios» goes ON, «Anuncios personalizados» goes OFF, «No molestar»
  is not touched (N-ADC-32).
- readback: REACHED / VANISHED / GREYED / MISSED (N-ADC-02).
- flip_targets: all named targets must be on screen or nothing is touched (N-ADC-30); bottom-up; confirm dialog;
  re-read after each tap, one retry; the other switches must stay as they were (N-ADC-01). Only called from an
  approved ui plan (uiplan.py): generic screen taps refuse switches (touch.tap_guard).
"""
from __future__ import annotations

import json
import re
import time
import unicodedata
from functools import lru_cache
from typing import Callable

from .guards import DATA

ZERO_WIDTH = re.compile("[​-‏⁠﻿‪-‮]")
SWITCH_CLASS = re.compile(r"Switch(?!er)|ToggleButton|CheckBox")


@lru_cache(maxsize=1)
def ui_words() -> dict:
    return json.loads((DATA / "ui_words.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def polarity() -> dict:
    d = json.loads((DATA / "polarity.json").read_text(encoding="utf-8"))
    return {"imp": re.compile(d["imperative_prefix"], re.I),
            "neg": [re.compile(v, re.I) for v in d["neg_prefix"].values()],
            "ad": [re.compile(v, re.I) for v in d["ad_words"].values()]}


def all_words(group: str) -> list[str]:
    g = ui_words()[group]
    return [w for lang in g.values() for w in lang] if isinstance(g, dict) else list(g)


def norm_key(text: str | None) -> str:
    t = ZERO_WIDTH.sub("", text or "")
    t = unicodedata.normalize("NFKC", t)
    t = re.sub(r"[\s　]+", "", t)
    t = "".join(c for c in t if not unicodedata.category(c).startswith(("P", "S")))
    return t.lower()


def strip_state(title: str) -> str:
    for suf in ui_words()["state_suffixes"]:
        if title.endswith(suf):
            return title[: -len(suf)]
    return title


def match_rank(title: str, variant: str) -> int:
    """2 = exact, 1 = fragment (the variant is inside the title), 0 = no."""
    a, b = norm_key(title), norm_key(variant)
    if not a or not b:
        return 0
    if a == b:
        return 2
    return 1 if b in a else 0


def in_words(label: str, group: str) -> bool:
    k = norm_key(label)
    return bool(k) and any(k == norm_key(w) for w in all_words(group))


def want_state(title: str | None) -> str | None:
    """"on" (protective switch), "off" (ad switch) or None (negation without an ad word: do not touch)."""
    pol = polarity()
    t = pol["imp"].sub("", (title or "").strip().lower())
    if any(rx.search(t) for rx in pol["neg"]):
        return "on" if any(rx.search(t) for rx in pol["ad"]) else None
    return "off"


def _children(nodes: list[dict]) -> dict[int, list[int]]:
    kids: dict[int, list[int]] = {}
    for i, n in enumerate(nodes):
        if n["parent"] is not None:
            kids.setdefault(n["parent"], []).append(i)
    return kids


def _descendants(kids: dict[int, list[int]], i: int) -> list[int]:
    out, todo = [], list(kids.get(i, []))
    while todo:
        j = todo.pop()
        out.append(j)
        todo.extend(kids.get(j, []))
    return out


def switch_rows(nodes: list[dict], screen_h: int = 0) -> list[dict]:
    """Visible rows that carry a switch, top to bottom."""
    from .ui import ancestors
    kids = _children(nodes)
    found = []
    for i, n in enumerate(nodes):
        if not (n["checkable"] and n["visible"] and SWITCH_CLASS.search(n.get("full_class") or n["class"])
                and "RadioButton" not in n["class"]):
            continue
        if screen_h and not (0 <= n["center"][1] <= screen_h):
            continue
        anc = list(ancestors(nodes, i))
        row = next((a for a in anc if nodes[a]["clickable"]), anc[0] if anc else i)
        texts = [j for j in _descendants(kids, row) if j != i and nodes[j]["text"] and nodes[j]["visible"]
                 and not nodes[j]["checkable"]]
        if not texts and n["text"]:
            texts = [i]
        rb = nodes[row]["bounds"]
        if texts:
            if rb[3] - rb[1] < 300:
                t = min(texts, key=lambda j: (nodes[j]["bounds"][1], nodes[j]["bounds"][0]))
            else:
                t = min(texts, key=lambda j: abs(nodes[j]["center"][1] - n["center"][1]))
            title, tcenter = strip_state(nodes[t]["text"]), nodes[t]["center"]
        else:
            title, tcenter = n["desc"] or "", nodes[row]["center"]
        grey = (not n["enabled"]) or any(not nodes[a]["enabled"] for a in anc[:6])
        found.append({"title": title, "key": norm_key(title), "checked": n["checked"], "greyed": grey,
                      "switch": n["center"], "title_at": tcenter, "row": rb, "node": i})
    found.sort(key=lambda r: (r["switch"][1], -r["switch"][0]))
    out: list[dict] = []
    for r in found:                       # same row reported twice (nested switches): keep the right-most
        if out and abs(out[-1]["switch"][1] - r["switch"][1]) <= 30 and out[-1]["key"] == r["key"]:
            if r["switch"][0] > out[-1]["switch"][0]:
                out[-1] = r
            continue
        out.append(r)
    return out


def plan_switches(rows: list[dict], targets: list[list[str]], want: str = "auto",
                  min_rank: int = 1) -> tuple[list[dict], list[str]]:
    """Match every target (a list of spellings) to the rows; best rank wins. (plan, missing targets).
    min_rank=2 = exact titles only (channel names: «Notificaciones» must not hit «Mostrar notificaciones»)."""
    plan, missing = [], []
    for variants in targets:
        best, rank = [], 0
        for r in rows:
            k = max(match_rank(r["title"], v) for v in variants)
            if k < min_rank:
                continue
            if k > rank:
                best, rank = [r], k
            elif k and k == rank:
                best.append(r)
        if not best:
            missing.append(variants[0])
            continue
        for r in best:
            desired = want if want in ("on", "off") else want_state(r["title"])
            plan.append({**r, "want": desired, "target": variants[0], "rank": rank})
    return plan, missing


def readback(rows_after: list[dict], key: str, want: str, same_activity: bool) -> str:
    same = [r for r in rows_after if r["key"] == key]
    if same:
        if all(r["greyed"] for r in same) and not all(r["checked"] == (want == "on") for r in same):
            return "GREYED"
        return "REACHED" if all(r["checked"] == (want == "on") for r in same) else "MISSED"
    return "VANISHED" if same_activity and rows_after else "MISSED"


LEGAL = re.compile(r"t[eé]rminos|condiciones de|pol[ií]tica de privacidad|acuerdo de|consentimiento|privacy policy|terms of|"
                   r"user agreement|consent\b|协议|協議|条款|條款|隐私政策|隱私", re.I)


def foreign_dialog(before: list[dict], after: list[dict]) -> str | None:
    """Why what appeared after our tap is not ours to answer, or None."""
    seen = {(n["text"], tuple(n["bounds"])) for n in before}
    new = [n for n in after if n["visible"] and (n["text"] or n["desc"]) and (n["text"], tuple(n["bounds"])) not in seen]
    own = {n.get("package") for n in before if n.get("package")}
    others = sorted({n["package"] for n in new if n["clickable"] and n.get("package") and own and n["package"] not in own
                     and n["package"] != "com.android.systemui"})
    if others:
        return f"apareció un diálogo de otra app ({', '.join(others)}): lo decide la persona"
    # Spanish «Aceptar» is both «OK» and «I accept»: alone it confirms, next to terms or a privacy policy it consents.
    legal = any(LEGAL.search(n["text"] or n["desc"]) for n in new)
    consent = next((n for n in new if n["clickable"] and in_words(n["text"] or n["desc"], "consent_abort")
                    and (legal or not in_words(n["text"] or n["desc"], "confirm"))), None)
    return f"apareció un diálogo de consentimiento («{consent['text'] or consent['desc']}»): lo decide la persona" if consent else None


def _confirm_node(before: list[dict], after: list[dict]) -> dict | None:
    """A confirm button that appeared after our tap (strict: exact word, clickable, not on the page before). Never in a
    dialog of ANOTHER app (permission prompts, an overlay of some adware) nor in a consent dialog (rule 7, lote 10)."""
    if foreign_dialog(before, after):
        return None
    seen = {(n["text"], tuple(n["bounds"])) for n in before}
    new = [n for n in after if n["clickable"] and n["visible"] and (n["text"] or n["desc"])
           and (n["text"], tuple(n["bounds"])) not in seen and in_words(n["text"] or n["desc"], "confirm")]
    new.sort(key=lambda n: "Button" not in n["class"])               # real buttons first
    return new[0] if new else None


def flip_targets(dump: Callable[[], list[dict]], tap: Callable[[int, int], None], fg: Callable[[], dict],
                 targets: list[list[str]], want: str = "auto", tap_on: str = "switch",
                 before_tap: Callable[[dict], object] | None = None,
                 after_tap: Callable[[dict, str, object], None] | None = None,
                 sleep: Callable[[float], None] | None = None, screen_h: int = 0, min_rank: int = 1) -> dict:
    """The switch loop of an approved plan. `before_tap(item)` journals BEFORE the tap and returns a handle;
    `after_tap(item, verdict, handle)` completes it. Never taps if a target is missing (N-ADC-30)."""
    start = fg()
    nodes = dump()
    rows = switch_rows(nodes, screen_h)
    plan, missing = plan_switches(rows, targets, want, min_rank)
    if missing:
        return {"result": "missing", "missing": missing, "seen": [r["title"] for r in rows][:30], "changed": 0,
                "items": []}
    snapshot = {r["key"]: r["checked"] for r in rows}
    items, changed = [], 0
    for item in sorted(plan, key=lambda r: -r["switch"][1]):          # bottom-up: rows above do not move
        rec = {"title": item["title"], "target": item["target"], "want": item["want"],
               "before": "on" if item["checked"] else "off"}
        if item["want"] is None:
            rec["verdict"] = "UNTOUCHED"
            rec["why"] = "negación sin palabra de anuncio: no se sabe hacia dónde va (polaridad)"
            items.append(rec)
            continue
        if item["checked"] == (item["want"] == "on"):
            rec["verdict"] = "ALREADY"
            items.append(rec)
            continue
        if item["greyed"]:
            rec["verdict"] = "GREYED"
            items.append(rec)
            continue
        now = fg()
        if now.get("package") != start.get("package"):
            rec["verdict"] = "ABORTED"
            rec["why"] = f"cambió la app en primer plano ({now.get('package')}): no se toca nada más"
            items.append(rec)
            break
        handle = before_tap(item) if before_tap else None
        verdict = "MISSED"
        for attempt in range(2):
            cur = switch_rows(dump(), screen_h) if attempt else rows
            here = next((r for r in cur if r["key"] == item["key"]), None)
            if here is None:
                break
            if attempt and here["checked"] == (item["want"] == "on"):
                verdict = "REACHED"
                break
            pre = dump() if attempt else nodes
            x, y = here["title_at"] if tap_on == "title" else here["switch"]
            tap(x, y)
            (sleep or time.sleep)(0.4)
            post = dump()
            conf = _confirm_node(pre, post)
            if conf is None and foreign_dialog(pre, post) is None and readback(
                    switch_rows(post, screen_h), item["key"], item["want"], True) == "MISSED":
                (sleep or time.sleep)(0.8)                             # N-ADC-01: some dialogs open slowly
                post = dump()
                conf = _confirm_node(pre, post)
            alien = foreign_dialog(pre, post)
            if alien:
                rec["why"], verdict = alien, "ABORTED"
                break
            if conf:
                tap(*conf["center"])
                (sleep or time.sleep)(0.4)
                post = dump()
            same_activity = fg().get("package") == start.get("package")
            verdict = readback(switch_rows(post, screen_h), item["key"], item["want"], same_activity)
            if verdict in ("REACHED", "VANISHED", "GREYED"):
                break
            (sleep or time.sleep)(0.8)
            post = dump()
            verdict = readback(switch_rows(post, screen_h), item["key"], item["want"], same_activity)
            if verdict != "MISSED":
                break
        rec["verdict"] = verdict
        if after_tap:
            after_tap(item, verdict, handle)
        if verdict in ("REACHED", "VANISHED"):
            changed += 1
        items.append(rec)
        if verdict == "ABORTED":                                       # something we must not answer is on screen: stop
            break
    final = switch_rows(dump(), screen_h)
    targeted = {i["key"] for i in plan}
    side = [{"title": r["title"], "was": "on" if snapshot[r["key"]] else "off", "now": "on" if r["checked"] else "off"}
            for r in final if r["key"] in snapshot and r["key"] not in targeted and r["checked"] != snapshot[r["key"]]]
    return {"result": "side_effects" if side else "done", "items": items, "changed": changed, "side_effects": side,
            "missing": []}
