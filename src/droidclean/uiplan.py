"""Screen plans (kind "ui"): switch off marketing notification channels and run declarative recipes, ON SCREEN,
after the person approved each row (F-4.12, F-5.9, S-18, S-42; N-ADC-01, 13, 14, 19, 21, 28, 30).

Why by screen: there is no ADB command to switch off ONE channel of another app (I-06, INFORME-android-ad-cleaner §1).

Guards, in the core:
- same plan rules as every other plan (plan_id, 30 min, fingerprint, backup, confirm) via actions.apply_plan;
- the phone must accept injected taps (N-ADC-08) and be unlocked by the person;
- one screen session per phone at a time, CLI and MCP included (N-ADC-28: lock file per phone);
- screen kept on while plugged in during the session and given back afterwards, journaled (N-ADC-19);
- each switch is journaled BEFORE the tap (`ui_toggle`, N-ADC-21) and re-read after (N-ADC-02);
- channels: the WHOLE channel table of the app is compared before and after each tap (in memory, never the
  notification texts: rule 13). If anything else changed (the app's master switch, another channel) the tap is
  undone, re-read, and the batch STOPS; if it cannot be re-read it never says «restaurado» (N-ADC-13);
- visiting the notification page can turn the app's POST_NOTIFICATION op from default to allow: given back only in
  that exact case (N-ADC-14);
- recipes: all named switches on screen or none is touched; switches that changed by themselves are put back
  (N-ADC-30, N-ADC-01).
"""
from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta

from .adb import Adb, AdbError, InvalidArgument, check_package
from .backup import fingerprint_id
from .device import probe
from .guards import Refused, live_protection, protection_reason
from .journal import Journal
from .state import device_dir, write_json
from . import switches as sw
from . import touch, ui

STAY_KEY = "global/stay_on_while_plugged_in"


# ---- one session per phone (N-ADC-28) ----------------------------------------------------------------------------

def screen_lock(adb, wait: float = 20.0):
    """The same per-phone lock as ui plans, for every W-ui tool (N-ADC-28; coverage audit A, lote 9): two sessions
    (CLI and MCP, or two MCP clients) never move the same screen at once. Keyed like probe() (serial hash)."""
    from .device import device_key
    key = device_key(adb.getprop("ro.serialno"), adb.serial, adb.getprop("ro.boot.serialno"))
    return device_lock(key, wait)


@contextmanager
def device_lock(device_key: str, wait: float = 20.0):
    path = os.path.join(tempfile.gettempdir(), f"droidclean-{hashlib.sha256(device_key.encode()).hexdigest()[:16]}.lock")
    fh = open(path, "a+")
    end, got = time.monotonic() + wait, False
    try:
        while not got:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
            except OSError:
                if time.monotonic() > end:
                    raise Refused("Otra sesión de droidclean está usando la pantalla de este móvil: espera a que acabe.")
                time.sleep(0.5)
        yield
    finally:
        if got:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh, fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()                                     # the file itself is never deleted (no race on re-create)


# ---- screen on during the session (N-ADC-19) ---------------------------------------------------------------------

def _stay_awake(adb: Adb, journal: Journal, plan_id: str) -> dict | None:
    from .tweaks import read_setting
    cur = read_setting(adb, "global", "stay_on_while_plugged_in")
    try:
        if cur is not None and int(cur) & 7 == 7:      # Android 14 can write 15 (dock bit)
            return None
    except ValueError:
        return None                                    # unreadable: not touched
    e = journal.add(plan_id, "setting", None, 0, {"value": cur}, target=STAY_KEY, new="7")
    adb.run("shell", "settings", "put", "global", "stay_on_while_plugged_in", "7")
    if read_setting(adb, "global", "stay_on_while_plugged_in") == "7":
        journal.set(e, "applied", "pantalla encendida mientras dure la sesión (N-ADC-19)")
        return e
    journal.set(e, "failed", "el móvil ignoró el cambio (N-ADC-20)")
    return None


# ---- channels ------------------------------------------------------------------------------------------------------

def _channel_table(adb: Adb, pkg: str, user: int) -> dict | None:
    from .scan.channels import parse
    app = next((a for a in parse(adb.shell("dumpsys notification", timeout=60))
                if a["package"] == pkg and a["user"] == user), None)
    if app is None:
        return None
    return {"app": app["app_importance"], "channels": {c["id"]: c["importance"] for c in app["channels"]},
            "names": {c["id"]: c["name"] for c in app["channels"]}}


def _whole_name(nodes: list[dict], name: str) -> str | None:
    """The channel's name as the page shows it. Android may give only its first letters («Ofe...», channels.cut_name): then
    the ONE text that starts like that; none or several = None."""
    from .scan.channels import cut_name
    start = cut_name(name)
    texts = {sw.norm_key(t): t for n in nodes for t in (n.get("desc"), n["text"]) if t}      # Android 16: only in the title bar's description
    if start is None:
        return texts.get(sw.norm_key(name))
    hits = [t for t in texts.values() if t.casefold().startswith(start.casefold())]
    return hits[0] if len(hits) == 1 else None


def _flip_channel(adb: Adb, p, pkg: str, cid: str, name: str, want: str, hooks: dict, sleep=None, seen: dict | None = None) -> dict:
    """Open the channel page and flip its switch towards `want`. Returns flip_targets' result + route. `seen["name"]` gets the
    whole name read on screen; a name that turns out to be a useful channel (orders, messages…) is never switched off."""
    from .scan.channels import classify
    res = touch.open_entry(adb, p.brand, p.sdk, "channel", pkg, cid, sleep=sleep)
    route = "channel"
    if not res.get("opened"):
        res = touch.open_entry(adb, p.brand, p.sdk, "app_notifications", pkg, sleep=sleep)
        route = "app_notifications"
        if not res.get("opened"):
            return {"result": "not_opened", "items": [], "why": res.get("reason") or res.get("errors"), "route": route}
    geom = ui.geometry(adb)
    for _ in range(4):                       # the first time, Settings is in front before its page is drawn (I-30)
        nodes = ui.dump(adb)
        whole = _whole_name(nodes, name)
        if whole and sw.switch_rows(nodes, geom["height"]):
            break
        (sleep or time.sleep)(1)
    if whole and whole != name:
        if want == "off" and classify(pkg, {"id": cid, "name": whole})[0] == "other":
            return {"result": "missing", "items": [], "route": route, "why": f"en pantalla se llama «{whole}»: es un aviso útil, no se toca"}
        name = whole
        if seen is not None:
            seen["name"] = whole
    common = dict(dump=lambda: ui.dump(adb), tap=lambda x, y: touch.tap(adb, x, y), fg=lambda: ui.foreground(adb),
                  want=want, sleep=sleep, screen_h=geom["height"], min_rank=2, **hooks)
    out = sw.flip_targets(targets=[[name]], **common)
    if out["result"] == "missing" and route == "channel":
        # On the channel page itself the switch is often titled «Mostrar notificaciones»: allowed ONLY there, and only
        # if the page shows the channel name and has exactly one such switch (never the app's master on its page).
        nodes = ui.dump(adb)
        rows = sw.switch_rows(nodes, geom["height"])
        masters = [r for r in rows if sw.in_words(r["title"], "allow_master")]
        shows_name = any(sw.norm_key(name) in (sw.norm_key(n["text"]), sw.norm_key(n.get("desc"))) for n in nodes)
        if shows_name and len(masters) == 1:
            out = sw.flip_targets(targets=[[masters[0]["title"]]], **common)
    out["route"] = route
    return out


def _apply_channel(adb: Adb, p, journal: Journal, plan_id: str, row: dict, sleep=None) -> dict:
    from .scan.channels import appop_mode
    pkg, cid, user = row["package"], row["channel"], int(row.get("user", 0))
    before = _channel_table(adb, pkg, user)
    if not before or cid not in before["channels"]:
        return {"row": row["row"], "result": "failed", "reason": "el canal ya no existe"}
    if before["channels"][cid] == 0:
        return {"row": row["row"], "result": "already"}
    op_before = appop_mode(adb, pkg, user)
    name = before["names"][cid]
    handle, seen = {}, {}

    def before_tap(item):
        handle["e"] = journal.add(plan_id, "ui_toggle", pkg, user,
                                  {"on": True, "importance": before["channels"][cid], "title": seen.get("name", name),
                                   "menu": f"Ajustes > Notificaciones > {pkg} > {seen.get('name', name)}"},
                                  target=f"channel:{cid}", new="off")
        return handle["e"]

    flip = _flip_channel(adb, p, pkg, cid, name, "off", {"before_tap": before_tap}, sleep, seen)
    after = _channel_table(adb, pkg, user)
    e = handle.get("e")
    out = {"row": row["row"], "route": flip.get("route"), "screen": [i.get("verdict") for i in flip.get("items", [])]}
    if flip["result"] in ("missing", "not_opened") or e is None:
        out.update(result="not_found", reason=flip.get("why") if flip["result"] == "missing" and flip.get("why") else
                   "no se encontró el interruptor del canal en pantalla: nada se tocó")
        return out
    if after is None:
        journal.set(e, "failed", "no se pudo releer el estado de notificaciones")
        out.update(result="unknown", reason="no se pudo releer: no se afirma nada (N-ADC-13)")
        return out
    other = {k: v for k, v in after["channels"].items() if k != cid and before["channels"].get(k) != v}
    master_changed = after["app"] != before["app"]
    if other or master_changed:                      # N-ADC-13: undo our tap and stop the batch
        _flip_channel(adb, p, pkg, cid, name, "on", {}, sleep)
        again = _channel_table(adb, pkg, user)
        restored = again is not None and again["app"] == before["app"] and again["channels"] == before["channels"]
        journal.set(e, "reverted" if restored else "revert_failed",
                    "cambió algo más que el canal: deshecho" if restored else "cambió algo más y no se pudo dejar como estaba")
        out.update(result="side_effect", stop=True, changed=sorted(other) + (["interruptor general"] if master_changed else []),
                   restored=restored,
                   reason=("Al tocar el canal cambió también otra cosa: se ha deshecho y se para el lote." if restored else
                           "Al tocar el canal cambió otra cosa y no se pudo dejar igual: que la persona lo revise a mano."))
        return out
    if after["channels"][cid] == 0:
        journal.set(e, "applied", "releído en el sistema: canal apagado")
        out["result"] = "applied"
    elif any(i.get("verdict") == "REACHED" for i in flip.get("items", [])) and p.brand.lower() in ("vivo", "iqoo"):
        journal.set(e, "applied", "confirmado en pantalla (vivo no actualiza dumpsys tras tocar la UI)")
        out["result"] = "applied_screen_only"
    else:
        journal.set(e, "failed", "el sistema sigue con el canal encendido")
        out.update(result="failed", reason="el canal sigue encendido")
    if op_before == "default" and appop_mode(adb, pkg, user) == "allow":        # N-ADC-14
        adb.run("shell", "cmd", "appops", "set", "--user", str(user), pkg, "POST_NOTIFICATION", "default")
        out["appop_restored"] = appop_mode(adb, pkg, user) == "default"
    return out


# ---- recipes ------------------------------------------------------------------------------------------------------

def _run_recipe(adb: Adb, p, journal: Journal, plan_id: str, recipe: dict, sleep=None) -> dict:
    from .entries import resolve
    from .wait import GiveUp, until
    rid, entry_id, menu, log = recipe["id"], None, "", []
    for st in recipe["steps"]:
        op = st["op"]
        if op == "open":
            r = touch.open_entry(adb, p.brand, p.sdk, st["entry"], sleep=sleep)
            if not r.get("opened"):
                return {"row": f"recipe:{rid}", "result": "not_opened", "menu": r.get("menu", ""),
                        "reason": r.get("reason") or "no se abrió la página", "log": log}
            entry_id, menu = st["entry"], resolve(p.brand, st["entry"]).get("menu", "")
            log.append(f"abierta {entry_id}")
        elif op == "wait_text":
            try:
                until(lambda: any(sw.match_rank(n["text"], t) for n in ui.dump(adb) for t in st["any"] if n["text"]),
                      float(st.get("timeout", 8)), 0.5, sleep=sleep, what="la página")
            except GiveUp:
                return {"row": f"recipe:{rid}", "result": "page_not_recognised", "menu": menu, "log": log,
                        "reason": "la página abierta no es la esperada (otra versión del sistema): nada se tocó"}
        elif op == "tap_text":
            nodes = ui.dump(adb)
            hit = next((n for n in nodes if n["visible"] and n["text"] and any(sw.match_rank(n["text"], t) == 2 for t in st["any"])), None)
            if not hit:
                return {"row": f"recipe:{rid}", "result": "missing", "missing": st["any"][:1], "log": log, "menu": menu}
            why = touch.tap_guard(nodes, *hit["center"], ui.foreground(adb))
            if why:
                return {"row": f"recipe:{rid}", "result": "refused", "reason": why, "log": log}
            touch.tap(adb, *hit["center"])
            (sleep or time.sleep)(0.8)
        elif op == "back":
            touch.key(adb, "back")
        elif op == "switches":
            def before_tap(item, _entry=entry_id, _menu=menu, _tap=st.get("tap", "switch")):
                return journal.add(plan_id, "ui_toggle", ui.foreground(adb).get("package") or "com.android.settings", 0,
                                   {"on": bool(item["checked"]), "title": item["title"], "entry": _entry,
                                    "recipe": rid, "menu": _menu, "tap": _tap},
                                   target=f"recipe:{rid}:{item['key'][:80]}", new=item["want"])

            def after_tap(item, verdict, e):
                if e is not None:
                    journal.set(e, "applied" if verdict in ("REACHED", "VANISHED") else "failed",
                                f"releído en pantalla: {verdict}")
            geom = ui.geometry(adb)
            res = sw.flip_targets(lambda: ui.dump(adb), lambda x, y: touch.tap(adb, x, y), lambda: ui.foreground(adb),
                                  st["targets"], st.get("want", "auto"), st.get("tap", "switch"), before_tap, after_tap,
                                  sleep=sleep, screen_h=geom["height"])
            if res["result"] == "missing":
                return {"row": f"recipe:{rid}", "result": "missing", "missing": res["missing"], "seen": res["seen"],
                        "reason": "falta algún interruptor de la receta: no se ha tocado ninguno (N-ADC-30)", "log": log}
            log.append(res)
            if res["side_effects"]:
                for s in res["side_effects"]:
                    sw.flip_targets(lambda: ui.dump(adb), lambda x, y: touch.tap(adb, x, y), lambda: ui.foreground(adb),
                                    [[s["title"]]], s["was"], sleep=sleep, screen_h=geom["height"], min_rank=2)
                return {"row": f"recipe:{rid}", "result": "side_effect", "stop": True, "side_effects": res["side_effects"],
                        "reason": "cambiaron otros interruptores al tocar: se han devuelto y se para", "log": log}
    done = [i for x in log if isinstance(x, dict) for i in x["items"]]
    changed = sum(1 for i in done if i.get("verdict") in ("REACHED", "VANISHED"))
    failed = [i["title"] for i in done if i.get("verdict") in ("MISSED", "ABORTED")]
    return {"row": f"recipe:{rid}", "result": "applied" if changed and not failed else "already" if not failed else "partial",
            "items": done, "failed": failed, "after": recipe.get("after", "")}


# ---- plan ---------------------------------------------------------------------------------------------------------

def create_ui_plan(adb: Adb, channels: list[str] | None = None, recipes: list[str] | None = None, user: int = 0) -> dict:
    """Rows `channel:<package>:<channel id>` (from scan_channels / web_notifications_guide) and `recipe:<id>`."""
    from .recipes import all_recipes, for_brand, public
    from .scan.channels import classify, exclusion, parse
    p = probe(adb)
    if p.sdk < 26:
        raise Refused("Los canales de notificación existen desde Android 8 (SDK 26).")
    if int(user) != 0:
        raise Refused("Por pantalla solo se cambia el usuario principal (0): el espacio privado y los clones, a mano.")
    live = live_protection(p)
    rows = []
    apps = parse(adb.shell("dumpsys notification", timeout=60)) if channels else []
    for spec in channels or []:
        pkg, _, cid = spec.removeprefix("channel:").partition(":")
        check_package(pkg)
        row = {"row": f"channel:{pkg}:{cid}", "kind": "channel", "package": pkg, "channel": cid, "user": 0}
        app = next((a for a in apps if a["package"] == pkg and a["user"] == 0), None)
        ch = next((c for c in (app or {}).get("channels", []) if c["id"] == cid), None)
        if ch is None:
            row.update(status="MISSING", reason="ese canal no existe en el móvil (ver scan_channels)")
        else:
            row["name"] = ch["name"]
            ex = exclusion(app, ch, live)
            kind, why = classify(pkg, ch)
            if ex:
                row.update(status="SKIP" if "ya" in ex else "BLOCKED", reason=ex)
            elif kind in ("candidate", "web"):
                row.update(status="APPLY", reason=why or "canal de promociones")
            else:
                row.update(status="ASK", reason=why or "no parece de promociones: confirmar con la persona")
            row["title"] = f"Apagar el canal «{ch['name']}» de {pkg}"
        rows.append(row)
    available = {r["id"] for r in for_brand(p.brand)}
    for rid in recipes or []:
        r = all_recipes().get(rid)
        row = {"row": f"recipe:{rid}", "kind": "recipe", "recipe": rid, "package": None}
        if r is None:
            raise InvalidArgument(f"receta desconocida {rid!r}; existen: {sorted(all_recipes())}")
        row.update(title=r["title"], details=public(r))
        if rid not in available:
            row.update(status="UNSUPPORTED", reason="no es para la marca de este móvil")
        elif r.get("requires_package") and f"package:{r['requires_package']}" not in {
                l.strip() for l in adb.shell(f"pm list packages {r['requires_package']}").splitlines()}:
            row.update(status="UNSUPPORTED", reason=f"no está instalado {r['requires_package']}")
        else:
            row.update(status="APPLY" if r.get("verified") else "ASK",
                       reason="receta verificada" if r.get("verified") else
                       "receta sin verificar en un móvil real: si la página no coincide, no toca nada")
        rows.append(row)
    plan_id = "p-" + secrets.token_hex(4)
    now = datetime.now()
    plan = {"plan_id": plan_id, "kind": "ui", "created": now.isoformat(timespec="seconds"),
            "expires": (now + timedelta(minutes=30)).isoformat(timespec="seconds"), "device_key": p.device_key,
            "serial": adb.serial, "fingerprint_id": fingerprint_id(p.props.get("fingerprint", "")), "user": 0,
            "rows": rows, "counts": {s: sum(1 for r in rows if r["status"] == s)
                                     for s in ("APPLY", "ASK", "SKIP", "BLOCKED", "MISSING", "UNSUPPORTED")},
            "note": ("Se hace TOCANDO LA PANTALLA: el móvil tiene que estar desbloqueado, enchufado si es posible, y la persona "
                     "no debe usarlo mientras tanto. Cada interruptor queda apuntado y se puede deshacer (restore).")}
    write_json(device_dir(p.device_key) / "plans" / f"{plan_id}.json", plan)
    return plan


def apply_ui_plan(adb: Adb, p, plan: dict, approved: list[str], sleep=None) -> dict:
    from .recipes import all_recipes
    from .tweaks import undo_entry
    rows = {r["row"]: r for r in plan["rows"]}
    todo = []
    for rid in approved:
        r = rows.get(rid)
        if not r:
            raise Refused(f"{rid} no está en el plan {plan['plan_id']}.")
        if r["status"] not in ("APPLY", "ASK"):
            raise Refused(f"{rid} está como {r['status']}: no se aplica ({r['reason']}).")
        todo.append(r)
    probe_in = touch.input_ok(adb)
    if not probe_in["input_ok"]:
        raise Refused("El móvil rechaza los toques por ADB. " + probe_in["hint"])
    journal = Journal(p.device_key)
    live = live_protection(p)
    results = []
    with device_lock(p.device_key):
        awake = _stay_awake(adb, journal, plan["plan_id"])
        try:
            for r in todo:
                if r["kind"] == "channel" and protection_reason(r["package"], live) and not r["channel"].startswith("web:"):
                    results.append({"row": r["row"], "result": "refused", "reason": protection_reason(r["package"], live)})
                    continue
                try:
                    res = (_apply_channel(adb, p, journal, plan["plan_id"], r, sleep) if r["kind"] == "channel"
                           else _run_recipe(adb, p, journal, plan["plan_id"], all_recipes()[r["recipe"]], sleep))
                except (Refused, AdbError) as exc:
                    res = {"row": r["row"], "result": "stopped", "reason": str(exc), "stop": True}
                results.append(res)
                if res.get("stop"):
                    break
        finally:
            try:
                adb.run("shell", "input", "keyevent", "3")         # leave the phone on its home screen
            except AdbError:
                pass
            if awake:
                undo_entry(adb, journal, awake)
    done = sum(1 for x in results if x["result"] in ("applied", "applied_screen_only"))
    return {"plan_id": plan["plan_id"], "results": results, "done": done,
            "stopped": next((x["row"] for x in results if x.get("stop")), None),
            "note": "Cada interruptor tocado está en el journal (ui_toggle); restore lo devuelve por pantalla."}


def undo_ui_entry(adb: Adb, journal: Journal, entry: dict, sleep=None) -> bool:
    """Flip a journaled switch back by screen, then re-read (channels: in the system; recipes: on screen)."""
    p = probe(adb)
    if not touch.input_ok(adb)["input_ok"]:
        journal.set(entry, "revert_failed", "el móvil rechaza los toques por ADB: deshacer a mano")
        return False
    prior, target = entry["prior"], entry["target"]
    want = "on" if prior["on"] else "off"
    ok = False
    with device_lock(p.device_key):
        if target.startswith("channel:"):
            cid = target[len("channel:"):]
            _flip_channel(adb, p, entry["package"], cid, prior.get("title") or cid, want, {}, sleep)
            t = _channel_table(adb, entry["package"], entry["user"])
            now = None if t is None else t["channels"].get(cid)
            ok = now is not None and ((now > 0) if want == "on" else (now == 0))
        elif prior.get("entry"):
            r = touch.open_entry(adb, p.brand, p.sdk, prior["entry"], sleep=sleep)
            if r.get("opened"):
                res = sw.flip_targets(lambda: ui.dump(adb), lambda x, y: touch.tap(adb, x, y), lambda: ui.foreground(adb),
                                      [[prior["title"]]], want, prior.get("tap", "switch"), sleep=sleep, min_rank=2)
                ok = bool(res["items"]) and all(i.get("verdict") in ("REACHED", "VANISHED", "ALREADY") for i in res["items"])
        try:
            adb.run("shell", "input", "keyevent", "3")
        except AdbError:
            pass
    journal.set(entry, "reverted" if ok else "revert_failed", "releído: vuelto a dejar como estaba" if ok else
                "no se pudo devolver por pantalla: " + describe(entry))
    return ok


def describe(entry: dict) -> str:
    from .journal import describe_undo
    return describe_undo(entry)
