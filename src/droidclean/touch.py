"""Moving the phone screen (W-ui): tap, scroll, keys, text, open Settings pages, close pop-ups (F-5.5, F-5.6,
N-ADC-03, 04, 08, 11, 24, 25, 33; N-MCP-07, 08, 11; S-41). Every guard lives here, not in the prompt:

- the screen must be unlocked BY THE PERSON (never unlocks, CLAUDE.md rule 7);
- never taps permission, install, Play, account, payment or device-admin screens, nor banking apps (N-MCP-07);
- never taps a label like «Permitir», «Aceptar», «Instalar», «Comprar», «Desinstalar» (data/ui_words.json);
- never flips a switch with a generic tap: switches change only through an approved ui plan (uiplan.py, rule 4);
- never types into a password field; keys from a whitelist only (N-MCP-08); no raw key codes;
- coordinates re-checked against the current screen size before every tap (N-ADC-25, N-MCP-11);
- taps sent as a zero-length swipe (some apps swallow `input tap`) and INJECT_EVENTS detected (N-ADC-08: Xiaomi
  needs «Depuración USB (ajustes de seguridad)»).
Reimplemented from ideas in android-ad-cleaner (no licence) and Android-Debug-Bridge-MCP (MIT, ideas only).
"""
from __future__ import annotations

import re
import time
from datetime import datetime

from .adb import Adb, AdbError, InvalidArgument, check_package, shq
from .guards import Refused, protected_data
from .switches import all_words, in_words, norm_key, ui_words
from . import ui

KEYS = {"back": 4, "home": 3, "recents": 187, "enter": 66, "tab": 61, "escape": 111, "dpad_up": 19, "dpad_down": 20,
        "dpad_left": 21, "dpad_right": 22, "dpad_center": 23, "page_up": 92, "page_down": 93, "move_home": 122,
        "move_end": 123, "delete": 67, "wakeup": 224, "notifications": 83}
INJECT_MARK = "INJECT_EVENTS"
XIAOMI_HINT = ("El móvil rechaza los toques por ADB: en Xiaomi/Redmi/POCO activa también «Depuración USB (ajustes de "
               "seguridad)» en Opciones de desarrollador (pide la cuenta Mi y la SIM).")
STORE_OR_BROWSER = re.compile(r"vending|market|store|appgallery|browser|chrome|firefox|opera|sbrowser|emmx|brave")


def _check_inject(res) -> None:
    if INJECT_MARK in (res.stdout + res.stderr):
        raise AdbError("el sistema rechaza los toques inyectados (INJECT_EVENTS)", hint=XIAOMI_HINT)


def input_ok(adb: Adb) -> dict:
    """Cheap probe before any screen work (N-ADC-08): KEYCODE_UNKNOWN does nothing on the phone."""
    res = adb.run("shell", "input", "keyevent", "0")
    blocked = INJECT_MARK in (res.stdout + res.stderr)
    return {"input_ok": not blocked, "hint": XIAOMI_HINT if blocked else ""}


def financial(package: str | None) -> bool:
    return bool(package) and any(package.startswith(p) for p in protected_data().get("financial_prefixes", []))


def foreground_refusal(fg: dict) -> str | None:
    """Screens droidclean never acts on (N-MCP-07, CLAUDE.md rule 7)."""
    if fg.get("locked"):
        return "La pantalla está bloqueada: que la persona la desbloquee (droidclean nunca la desbloquea)."
    pkg, act = fg.get("package") or "", fg.get("activity") or ""
    w = ui_words()
    if pkg in w["forbidden_packages"]:
        return f"En primer plano está {pkg} (permisos, instalación, Play o cuentas): aquí no se toca nada."
    if any(a in act for a in w["forbidden_activities"]):
        return "La pantalla es de administrador del dispositivo, cuentas, bloqueo, borrado o pago: no se toca."
    if financial(pkg):
        return "En primer plano hay una app bancaria o de pagos: no se toca ni se lee."
    return None


def node_at(nodes: list[dict], x: int, y: int) -> int | None:
    hits = [i for i, n in enumerate(nodes) if n["visible"]
            and n["bounds"][0] <= x <= n["bounds"][2] and n["bounds"][1] <= y <= n["bounds"][3]]
    if not hits:
        return None
    return min(hits, key=lambda i: ((nodes[i]["bounds"][2] - nodes[i]["bounds"][0]) *
                                    (nodes[i]["bounds"][3] - nodes[i]["bounds"][1]), -nodes[i]["depth"]))


def uncovered_point(nodes: list[dict], i: int) -> tuple[tuple[int, int] | None, str | None]:
    """A point inside element `i` that no LATER clickable element covers (the tree has no z-order: what comes after
    is drawn on top; `occludersAt` of adb-mcp, `assert_no_other_window` of ad-cleaner; lote 9). Tries the centre,
    then four inner points. (None, «label of the blocker») when every point is covered."""
    from .switches import _children, _descendants
    kids = _children(nodes)
    family = {i, *_descendants(kids, i), *ui.ancestors(nodes, i, 50)}
    x1, y1, x2, y2 = nodes[i]["bounds"]
    blocker = None
    for fx, fy in ((0.5, 0.5), (0.25, 0.5), (0.75, 0.5), (0.5, 0.25), (0.5, 0.75)):
        x, y = int(x1 + (x2 - x1) * fx), int(y1 + (y2 - y1) * fy)
        cover = next((j for j in range(i + 1, len(nodes)) if j not in family and nodes[j]["visible"]
                      and nodes[j]["clickable"] and nodes[j]["bounds"][0] <= x <= nodes[j]["bounds"][2]
                      and nodes[j]["bounds"][1] <= y <= nodes[j]["bounds"][3]), None)
        if cover is None:
            return (x, y), None
        n = nodes[cover]
        blocker = blocker or (n["text"] or n["desc"] or n["id"].rsplit("/", 1)[-1] or n["class"]) + (
            f" (de {n['package']})" if n.get("package") and n["package"] != nodes[i].get("package") else "")
    return None, blocker


def _labels(nodes: list[dict], i: int) -> list[str]:
    """Labels a tap on node i would act on: its own text/desc, those of its clickable ancestor and that
    ancestor's text children (a Button's text often sits in a child TextView)."""
    from .switches import _children, _descendants
    chain = [i] + list(ui.ancestors(nodes, i, 4))
    target = next((j for j in chain if nodes[j]["clickable"]), i)
    out = [nodes[j]["text"] or nodes[j]["desc"] for j in {i, target}]
    kids = _children(nodes)
    out += [nodes[j]["text"] for j in _descendants(kids, target) if nodes[j]["text"]]
    return [x for x in out if x]


def tap_guard(nodes: list[dict], x: int, y: int, fg: dict) -> str | None:
    why = foreground_refusal(fg)
    if why:
        return why
    i = node_at(nodes, x, y)
    if i is None:
        return None
    chain = [i] + list(ui.ancestors(nodes, i, 6))
    from .switches import _children, _descendants
    kids = _children(nodes)
    target = next((j for j in chain if nodes[j]["clickable"]), i)
    if any(nodes[j]["checkable"] for j in [*chain[:3], *_descendants(kids, target)]):
        return ("Eso es un interruptor: los interruptores solo se cambian con un plan aprobado (ui_plan → plan_apply), "
                "para poder apuntarlo y deshacerlo.")
    if any(nodes[j]["password"] for j in chain[:2]):
        return "Es un campo de contraseña: no se toca."
    forbidden = [norm_key(w) for w in all_words("forbidden_tap")]
    for label in _labels(nodes, i):
        k = norm_key(label)
        if in_words(label, "consent_abort") or any(k == f or (len(f) >= 4 and k.startswith(f)) for f in forbidden):
            return f"El botón «{label}» acepta, instala, paga o borra algo: lo pulsa la persona, no droidclean."
    return None


def _geom_same(a: dict, b: dict) -> bool:
    return (a["width"], a["height"], a["rotation"]) == (b["width"], b["height"], b["rotation"])


def tap(adb: Adb, x: int, y: int, expect: dict | None = None) -> dict:
    """Raw tap after the guards (N-ADC-25): stale coordinates refused if the screen size or rotation changed."""
    geom = ui.geometry(adb)
    if expect and not _geom_same(expect, geom):
        raise Refused("La pantalla cambió de tamaño o giró desde que se leyó: vuelve a leerla antes de tocar.")
    if not (0 <= x <= geom["width"] and 0 <= y <= geom["height"]) and geom["width"]:
        raise InvalidArgument(f"el punto ({x},{y}) cae fuera de la pantalla {geom['width']}x{geom['height']}")
    res = adb.run("shell", "input", "swipe", str(int(x)), str(int(y)), str(int(x)), str(int(y)), "80")
    _check_inject(res)
    return geom


def resolve_point(x: float, y: float, mode: str, geom: dict) -> tuple[int, int]:
    """`mode` is mandatory (N-MCP-11): normalized 0..1 or pixels."""
    if mode == "normalized":
        if not (0 <= x <= 1 and 0 <= y <= 1):
            raise InvalidArgument("con mode=normalized, x e y van de 0 a 1")
        return int(x * geom["width"]), int(y * geom["height"])
    if mode == "pixels":
        return int(x), int(y)
    raise InvalidArgument("mode debe ser normalized o pixels")


def guarded_tap(adb: Adb, x: float, y: float, mode: str = "pixels") -> dict:
    fg = ui.foreground(adb)
    geom = ui.geometry(adb)
    px, py = resolve_point(x, y, mode, geom)
    nodes = ui.dump(adb)
    why = tap_guard(nodes, px, py, fg)
    if why:
        raise Refused(why)
    tap(adb, px, py, geom)
    return {"tapped": [px, py], "foreground_before": fg.get("package")}


def tap_element(adb: Adb, query: str, index: int = 0, clickable_only: bool = True) -> dict:
    nodes = ui.dump(adb)
    hits = ui.find(nodes, query, clickable_only=clickable_only)
    if not hits:
        hits = ui.find(nodes, query, clickable_only=False)
    if not hits or index >= len(hits):
        raise Refused(f"No hay ningún elemento que encaje con «{query}» en la pantalla.")
    n = hits[index]
    idx = next(i for i, x in enumerate(nodes) if x is n)
    point, blocker = uncovered_point(nodes, idx)
    if point is None:
        raise Refused(f"«{n['text'] or n['desc'] or n['id']}» está tapado por «{blocker}»: cierra eso primero "
                      "(popup_dismiss) o desplaza la pantalla.")
    fg = ui.foreground(adb)
    why = tap_guard(nodes, *point, fg)
    if why:
        raise Refused(why)
    tap(adb, *point, ui.geometry(adb))
    return {"tapped": list(point), "element": n["text"] or n["desc"] or n["id"],
            "moved_off_centre": list(point) != list(n["center"])}


def scroll(adb: Adb, direction: str = "down", amount: float = 0.5) -> dict:
    """Drag without inertia inside the first scrollable area (N-ADC-11). If nothing scrolls, it does not swipe:
    a swipe on a non-scrolling page can close a panel or trigger a gesture."""
    if direction not in ("up", "down", "left", "right"):
        raise InvalidArgument("direction: up | down | left | right")
    amount = min(max(float(amount), 0.05), 0.9)
    nodes = ui.dump(adb)
    fg = ui.foreground(adb)
    why = foreground_refusal(fg)
    if why:
        raise Refused(why)
    area = next((n for n in nodes if n["scrollable"] and n["visible"]), None)
    if not area:
        raise Refused("No hay nada desplazable en la pantalla: no se desliza (podría cerrar un panel).")
    x1, y1, x2, y2 = area["bounds"]
    geom = ui.geometry(adb)
    cx = int(x1 + (x2 - x1) * (0.7 if geom.get("tablet_wide") else 0.5))
    cy = (y1 + y2) // 2
    span_y, span_x = int((y2 - y1) * amount / 2), int((x2 - x1) * amount / 2)
    sx, sy, ex, ey = {"down": (cx, cy + span_y, cx, cy - span_y), "up": (cx, cy - span_y, cx, cy + span_y),
                      "left": (cx + span_x, cy, cx - span_x, cy), "right": (cx - span_x, cy, cx + span_x, cy)}[direction]
    steps = [f"input motionevent DOWN {sx} {sy}"]
    for k in range(1, 7):
        steps.append(f"input motionevent MOVE {sx + (ex - sx) * k // 6} {sy + (ey - sy) * k // 6}")
    steps += ["sleep 0.12", f"input motionevent UP {ex} {ey}"]
    res = adb.run("shell", "; ".join(steps))
    _check_inject(res)
    if re.search(r"Error|Unknown|usage:", res.stdout + res.stderr, re.I):          # old `input` without motionevent
        res = adb.run("shell", "input", "swipe", str(sx), str(sy), str(ex), str(ey), "600")
        _check_inject(res)
    after = ui.dump(adb)
    new = {n["text"] for n in after if n["text"]} - {n["text"] for n in nodes if n["text"]}
    return {"scrolled": direction, "end_of_list": not new, "new_texts": len(new)}


def key(adb: Adb, name: str) -> dict:
    if name not in KEYS:
        raise InvalidArgument(f"tecla no permitida {name!r}; permitidas: {sorted(KEYS)} (nunca códigos numéricos)")
    fg = ui.foreground(adb)
    if name not in ("wakeup", "back", "home"):
        why = foreground_refusal(fg)
        if why:
            raise Refused(why)
    res = adb.run("shell", "input", "keyevent", str(KEYS[name]))
    _check_inject(res)
    return {"key": name}


def type_text(adb: Adb, text: str, submit: bool = False) -> dict:
    """ASCII only, ≤ 200 characters (CJK needs the clipboard, N-ADC-26: not done). Never into a password field."""
    if not text or len(text) > 200 or not all(32 <= ord(c) < 127 for c in text):
        raise InvalidArgument("solo texto ASCII imprimible, hasta 200 caracteres")
    nodes = ui.dump(adb)
    fg = ui.foreground(adb)
    why = foreground_refusal(fg)
    if why:
        raise Refused(why)
    focused = next((n for n in nodes if n["focused"]), None)
    if focused is None or focused["class"] != "EditText":
        raise Refused("No hay ningún campo de texto seleccionado: toca antes el campo.")
    if focused["password"]:
        raise Refused("El campo seleccionado es de contraseña: no se escribe en él.")
    res = adb.run("shell", "input", "text", shq(text.replace(" ", "%s")))
    _check_inject(res)
    if submit:
        adb.run("shell", "input", "keyevent", "66")
    return {"typed": len(text), "submitted": submit}


def wake(adb: Adb) -> dict:
    adb.run("shell", "input", "keyevent", "224")
    return {"woken": True, "locked": ui.foreground(adb)["locked"]}


def _installed(adb: Adb, pkg: str) -> bool:
    return f"package:{pkg}" in {l.strip() for l in adb.shell(f"pm list packages {check_package(pkg)}").splitlines()}


def open_entry(adb: Adb, brand: str, sdk: int, entry_id: str, package: str | None = None,
               channel: str | None = None, sleep=None) -> dict:
    """Open one Settings page of data/settings_entries.json for the person or a recipe (F-5.6)."""
    from . import entries as en
    try:
        e = en.resolve(brand, entry_id)
        cmds = en.start_commands(e, package, channel)
    except en.EntryError as exc:
        raise InvalidArgument(str(exc)) from exc
    if e.get("min_sdk") and sdk and sdk < e["min_sdk"]:
        raise Refused(f"Esa página necesita Android con SDK {e['min_sdk']} o más.")
    fg = ui.foreground(adb)
    if fg.get("locked"):
        raise Refused("La pantalla está bloqueada: que la persona la desbloquee primero.")
    if e.get("requires_package") and not _installed(adb, e["requires_package"]):
        return {"opened": False, "entry": entry_id, "reason": f"no está instalado {e['requires_package']}",
                "menu": e.get("menu", "")}
    if package and not _installed(adb, package):
        return {"opened": False, "entry": entry_id, "reason": f"no está instalada {package}"}
    if not cmds:
        return {"opened": False, "entry": entry_id, "menu": e.get("menu", ""),
                "reason": "esta página no tiene entrada directa: hay que ir a mano por el menú"}
    errors = []
    for cmd in cmds:
        res = adb.run("shell", *cmd)
        out = res.stdout + res.stderr
        if en.START_ERRORS.search(out):
            errors.append(out.strip().splitlines()[-1][:160] if out.strip() else "error")
            continue
        (sleep or time.sleep)(0.8)
        now = ui.foreground(adb)
        want = en.expected_package(e)
        if want and now.get("package") != want:
            errors.append(f"se abrió {now.get('package')} en vez de {want}")
            continue
        return {"opened": True, "entry": entry_id, "title": e["title"], "foreground": now,
                "verified_entry": e.get("verified", False), "menu": e.get("menu", "")}
    return {"opened": False, "entry": entry_id, "errors": errors, "menu": e.get("menu", ""),
            "reason": "el móvil no abrió la página: ir a mano por el menú"}


def launch(adb: Adb, package: str) -> dict:
    """Open an app to identify it with the person (N-ADC-24): its launcher activity, no `monkey`."""
    check_package(package)
    if not _installed(adb, package):
        return {"opened": False, "reason": "no está instalada (o está en otro usuario)"}
    if financial(package):
        raise Refused("Es una app bancaria o de pagos: no se abre desde droidclean.")
    comp = adb.shell(f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {package}").strip()
    comp = comp.splitlines()[-1].strip() if comp else ""
    from .entries import COMPONENT_RE
    if not COMPONENT_RE.match(comp):
        return {"opened": False, "reason": "no tiene icono que abrir (app sin pantalla de inicio)"}
    adb.run("shell", "am", "start", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
            "-f", "0x10200000", "-n", shq(comp))
    return {"opened": True, "component": comp}


# ---- pop-ups: only ever say no (N-ADC-03), and catch the fake ✕ (N-ADC-04, S-41) --------------------------------

def dismiss_decision(nodes: list[dict], fg: dict, geom: dict) -> dict:
    """What to tap to close the pop-up on screen: {"action": "tap"|"abort"|"none", "node", "why"}."""
    w = ui_words()
    vis = [n for n in nodes if n["visible"]]
    label = lambda n: n["text"] or n["desc"]                         # noqa: E731
    if fg.get("package") in w["permission_controllers"]:
        for n in vis:
            if n["clickable"] and in_words(label(n), "deny_permission") and not in_words(label(n), "never_tap_on_permission_page"):
                return {"action": "tap", "node": n, "why": "permiso: solo «Denegar / No permitir», nunca «no volver a preguntar»"}
        return {"action": "none", "why": "página de permisos sin botón de denegar reconocible: que decida la persona"}
    update = re.compile(w["update_title_re"], re.I)
    is_update = any(update.search(n["text"]) for n in vis if n["text"])
    for n in vis:
        if n["clickable"] and in_words(label(n), "consent_abort"):
            if is_update and norm_key(label(n)) in (norm_key("Update"), norm_key("Actualizar"), norm_key("Install"), norm_key("Instalar")):
                continue
            if not any(in_words(label(m), "dismiss") for m in vis if m["clickable"]):
                return {"action": "abort", "why": f"diálogo de consentimiento («{label(n)}»): lo decide la persona"}
    close = re.compile(w["close_icon_re"], re.I)
    back = {norm_key(b) for b in w["back_labels"]}
    W, H = geom.get("width") or 1080, geom.get("height") or 2400
    from .ui import ancestors
    for i, n in enumerate(nodes):
        if not (n["visible"] and n["clickable"] and not n["text"] and not n["checkable"]):
            continue
        if not (close.search(n["desc"]) or close.search(n["id"])) or norm_key(n["desc"]) in back:
            continue
        if any(nodes[a]["scrollable"] for a in ancestors(nodes, i)):
            continue
        bw, bh = n["bounds"][2] - n["bounds"][0], n["bounds"][3] - n["bounds"][1]
        if bw < 0.3 * W and bh < 0.12 * H:
            return {"action": "tap", "node": n, "why": "icono ✕ de cerrar"}
    texts = [n for n in vis if n["text"]]
    if len(texts) <= 16 and (is_update or not any(n["checkable"] or n["scrollable"] for n in vis)):
        for n in vis:
            if n["clickable"] and in_words(label(n), "dismiss"):
                return {"action": "tap", "node": n, "why": f"botón de rechazo «{label(n)}»"}
    return {"action": "none", "why": "no se ve un botón de rechazo claro: que lo cierre la persona"}


def _traps_path(device_key: str):
    from .state import device_dir
    return device_dir(device_key) / "ad_traps.json"


def recorded_traps(device_key: str) -> dict:
    from .state import read_json
    return read_json(_traps_path(device_key), {})


def _remember_trap(device_key: str, owner: str, opened: str, key_: str) -> None:
    from .state import write_json
    data = recorded_traps(device_key)
    row = data.setdefault(owner, {"count": 0, "opened": [], "keys": []})
    row["count"] += 1
    row["last"] = datetime.now().isoformat(timespec="seconds")
    if opened not in row["opened"]:
        row["opened"].append(opened)
    if key_ and key_ not in row["keys"]:
        row["keys"].append(key_)
    write_json(_traps_path(device_key), data)


def _home_package(adb: Adb) -> str:
    out = adb.shell("cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.HOME")
    line = out.strip().splitlines()[-1] if out.strip() else ""
    return line.split("/")[0] if "/" in line else ""


def dismiss_popup(adb: Adb, device_key: str, sleep=None) -> dict:
    """Close the pop-up on screen saying no; if the ✕ was a disguised ad (the store or a browser comes to the front),
    go back (up to 2 times), remember it and flag the app as possible adware (N-ADC-04, S-41)."""
    fg = ui.foreground(adb)
    if fg.get("locked"):
        raise Refused("La pantalla está bloqueada: que la persona la desbloquee primero.")
    nodes = ui.dump(adb)
    geom = ui.geometry(adb)
    if fg.get("package") not in ui_words()["permission_controllers"]:
        why = foreground_refusal(fg)
        if why:
            raise Refused(why)
    d = dismiss_decision(nodes, fg, geom)
    if d["action"] != "tap":
        return {"result": "not_dismissed" if d["action"] == "none" else "aborted", "why": d["why"],
                "screen": ui.summary(nodes)}
    n = d["node"]
    key_ = n["desc"] or n["id"] or n["text"]
    tap(adb, *n["center"], geom)
    (sleep or time.sleep)(0.6)
    after = ui.foreground(adb)
    owner, now = fg.get("package") or "", after.get("package") or ""
    home = _home_package(adb)
    if owner and now and now != owner and now not in (home, "com.android.systemui") and STORE_OR_BROWSER.search(now):
        back = 0
        while back < 2 and ui.foreground(adb).get("package") != owner:
            adb.run("shell", "input", "keyevent", "4")
            back += 1
            (sleep or time.sleep)(0.5)
        returned = ui.foreground(adb).get("package") == owner
        _remember_trap(device_key, owner, now, key_)
        return {"result": "trap", "why": d["why"], "owner": owner, "opened": now, "returned": returned,
                "advice": (f"La «✕» de {owner} era un anuncio disfrazado: abrió {now}. Queda apuntada como posible "
                           "adware (scan_adware la muestra). " + ("" if returned else
                           "No se pudo volver atrás: que la persona cierre esa app a mano."))}
    return {"result": "dismissed", "why": d["why"], "foreground": now}


# ---- launch-time measurement (lote 8, O-01): opens the app the person chose, then goes Home -----------------------

AM_START_RE = {k: re.compile(rf"^{k}:\s*(\S+)", re.M) for k in ("Status", "LaunchState", "TotalTime", "WaitTime", "ThisTime")}


def parse_am_start(text: str) -> dict:
    """`am start -W` output -> {"status", "launch_state", "total_ms", "wait_ms"} (ThisTime/TotalTime/WaitTime, O-01)."""
    got = {k: (m.group(1) if (m := rx.search(text or "")) else None) for k, rx in AM_START_RE.items()}
    num = lambda v: int(v) if v and v.isdigit() else None          # noqa: E731
    return {"status": got["Status"], "launch_state": got["LaunchState"], "total_ms": num(got["TotalTime"]),
            "wait_ms": num(got["WaitTime"]), "this_ms": num(got["ThisTime"])}


def _has_accessibility(adb: Adb, package: str) -> bool:
    """Android takes the accessibility service away from an app that is force-stopped (real Android 13, I-30)."""
    on = adb.shell("settings get secure enabled_accessibility_services").strip()
    return any(c.split("/")[0] == package for c in on.split(":"))


def measure_launch(adb: Adb, package: str, cold: bool = True) -> dict:
    """One launch with `am start -W` (O-01). Cold = `-S` (force-stop first: only apps the person chose; never
    protected, banking or role apps; never with the screen locked). Returns the parsed times."""
    from .guards import protection_reason
    check_package(package)
    if financial(package) or protection_reason(package):
        raise Refused("Esa app está protegida (o es de banco/pagos): no se mide abriéndola.")
    fg = ui.foreground(adb)
    if fg.get("locked"):
        raise Refused("La pantalla está bloqueada: desbloquéala tú para medir.")
    comp = adb.shell(f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {package}").strip()
    comp = comp.splitlines()[-1].strip() if comp else ""
    from .entries import COMPONENT_RE
    if not COMPONENT_RE.match(comp):
        return {"package": package, "ok": False, "reason": "no tiene icono que abrir"}
    if cold and _has_accessibility(adb, package):
        raise Refused("Esa app tiene un servicio de accesibilidad encendido y cerrarla se lo quitaría: mídela con cold=false.")
    args = ["shell", "am", "start", "-W"] + (["-S"] if cold else []) + ["-n", shq(comp)]
    res = adb.run(*args, timeout=60)
    out = parse_am_start(res.stdout + res.stderr)
    out.update(package=package, cold=cold, ok=out["status"] == "ok" and out["total_ms"] is not None)
    return out


# ---- lote 9: more W-ui from Android-Debug-Bridge-MCP (ideas only): close an app, swipe, long press -----------------

def app_stop(adb: Adb, package: str) -> dict:
    """Close one app now (`am force-stop`): nothing persistent, it opens again normally. Never protected, role,
    keyboard or banking apps (the dialer could drop a call, the SMS app lose a draft)."""
    from .device import probe
    from .guards import live_protection, protection_reason
    check_package(package)
    if financial(package):
        raise Refused("Es una app bancaria o de pagos: no se cierra desde droidclean.")
    why = protection_reason(package, live_protection(probe(adb)))
    if why:
        raise Refused(f"No se cierra: {why}")
    loses = _has_accessibility(adb, package)
    adb.run("shell", "am", "force-stop", package)
    return {"stopped": package, "note": "Solo se cerró; vuelve a funcionar al abrirla." + (
        " Android le ha quitado además su servicio de accesibilidad: si la persona lo usaba, se vuelve a encender en "
        "Ajustes › Accesibilidad." if loses else "")}


def swipe(adb: Adb, x1: float, y1: float, x2: float, y2: float, mode: str, ms: int = 300) -> dict:
    """A swipe from (x1,y1) to (x2,y2) (pixels or normalized). The START point goes through the same guard as a tap
    (no switches, no permission/payment screens, no password fields)."""
    fg = ui.foreground(adb)
    geom = ui.geometry(adb)
    sx, sy = resolve_point(x1, y1, mode, geom)
    ex, ey = resolve_point(x2, y2, mode, geom)
    for px, py in ((sx, sy), (ex, ey)):
        if geom["width"] and not (0 <= px <= geom["width"] and 0 <= py <= geom["height"]):
            raise InvalidArgument(f"el punto ({px},{py}) cae fuera de la pantalla")
    why = tap_guard(ui.dump(adb), sx, sy, fg)
    if why:
        raise Refused(why)
    res = adb.run("shell", "input", "swipe", str(sx), str(sy), str(ex), str(ey), str(min(max(int(ms), 50), 2000)))
    _check_inject(res)
    return {"swiped": [sx, sy, ex, ey]}


def long_press(adb: Adb, x: float, y: float, mode: str, ms: int = 800) -> dict:
    """A long press (a swipe that does not move) after the tap guard: opens menus of icons and list items."""
    fg = ui.foreground(adb)
    geom = ui.geometry(adb)
    px, py = resolve_point(x, y, mode, geom)
    why = tap_guard(ui.dump(adb), px, py, fg)
    if why:
        raise Refused(why)
    res = adb.run("shell", "input", "swipe", str(px), str(py), str(px), str(py), str(min(max(int(ms), 500), 3000)))
    _check_inject(res)
    return {"long_pressed": [px, py]}
