"""A fake phone SCREEN for the lote-5 tests (enabled with FAKE_UI=1; used by fake_adb.shell).

Pages are rendered as uiautomator XML on a 720x1600 canvas (the fake's default `wm size` override). Taps (`input swipe
x y x y 80` / `input tap`) hit the smallest node with an action; `am start` opens pages; BACK pops; HOME resets.
`dumpsys notification` is rendered from the channel table kept in the state file, so the side-effect guard (N-ADC-13)
can be tested for real.

Env knobs: FAKE_UI_PAGE (first page), FAKE_UI_SIDE_EFFECT=<pkg>/<channel> (tapping any channel also switches this one
off), FAKE_UI_XIAOMI_SIDE=1 (the ad switch also flips its neighbour), FAKE_UI_TRAP=1 (the pop-up ✕ opens the Play
Store), FAKE_UI_APPOP_FLIP=1 (visiting the app page turns POST_NOTIFICATION default -> allow), FAKE_UI_INJECT_BLOCKED=1
(Xiaomi without «USB debugging (security settings)»), FAKE_UI_LOCKED=1, FAKE_UI_CHANNEL_TITLE=1 (the channel page
titles its switch with the channel name).
"""
import os
import re
import shlex

W, H = 720, 1600
INJECT = ("java.lang.SecurityException: Injecting input events requires the caller (or the source of the "
          "instrumentation, if any) to have the INJECT_EVENTS permission.\n")

DEFAULT_NOTIF = {
    "com.game.fun": {"uid": 10500, "app": "DEFAULT", "channels": {
        "promo": ["Ofertas y promociones", 3], "orders": ["Pedidos y envíos", 4], "general": ["Notificaciones", 3],
        "fgsvc": ["Descarga en curso", 2, "fg"], "locked": ["Avisos del sistema", 3, "locked"]}},
    "com.android.chrome": {"uid": 10120, "app": "DEFAULT", "channels": {
        "web:https://spam-prizes.example;13380000000000000": ["spam-prizes.example", 3],
        "web:https://old-spam.example;13300000000000000": ["old-spam.example", 0]}},
    "com.whatsapp": {"uid": 10234, "app": "DEFAULT", "channels": {"msg": ["Mensajes", 4]}},
    "com.game.fun#clone": {"uid": 1110500, "app": "DEFAULT", "pkg": "com.game.fun", "channels": {"promo": ["Ofertas y promociones", 3]}},
}


def _ui(st):
    st.setdefault("notif", {k: {**v, "channels": {c: list(x) for c, x in v["channels"].items()}} for k, v in DEFAULT_NOTIF.items()})
    ui = st.setdefault("ui", {"stack": [{"name": os.environ.get("FAKE_UI_PAGE", "home")}]})
    st.setdefault("gms_optout", False)
    st.setdefault("xiaomi", {"personal": True, "tools": True})
    st.setdefault("flags", [])
    st.setdefault("scroll", 0)
    return ui


def N(text="", cls="android.widget.TextView", b=(0, 0, W, H), pkg="com.android.settings", tap=None, kids=(), **kw):
    return {"text": text, "class": cls, "bounds": b, "package": pkg, "tap": tap, "kids": list(kids), **kw}


def row(y, title, checked, action, pkg="com.android.settings", enabled=True, title_tap=None):
    return N("", "android.widget.LinearLayout", (0, y, W, y + 120), pkg, tap=title_tap or action, clickable=True, kids=[
        N(title, b=(40, y + 30, 540, y + 90), pkg=pkg),
        N("", "android.widget.Switch", (600, y + 30, 680, y + 90), pkg, tap=action, checkable=True, checked=checked,
          clickable=True, enabled=enabled)])


def page_nodes(page, st):
    name = page["name"]
    if name == "home":
        return "com.miui.home", ".launcher.Launcher", [N("Inicio", pkg="com.miui.home", b=(0, 100, W, 200))]
    if name == "channel":
        app = st["notif"][page["pkg"]]
        cname, imp = app["channels"][page["chan"]][:2]
        title = cname if os.environ.get("FAKE_UI_CHANNEL_TITLE") == "1" else "Mostrar notificaciones"
        return "com.android.settings", ".notification.app.ChannelNotificationSettings", [
            N(cname, b=(40, 150, 680, 220)), row(300, title, imp > 0, ("toggle_channel", page["pkg"], page["chan"]))]
    if name == "app_notif":
        app = st["notif"][page["pkg"]]
        nodes = [N(page["pkg"], b=(40, 150, 680, 220)),
                 row(300, "Mostrar notificaciones", app["app"] != "NONE", ("toggle_master", page["pkg"]))]
        y = 450
        for cid, ch in app["channels"].items():
            nodes.append(row(y, ch[0], ch[1] > 0, ("toggle_channel", page["pkg"], cid)))
            y += 130
        return "com.android.settings", ".notification.app.AppNotificationSettings", nodes
    if name == "google_ads":
        return "com.google.android.gms", ".adid.settings.AdsSettingsActivity", [
            N("Anuncios", pkg="com.google.android.gms", b=(40, 150, 680, 220)),
            row(300, "Inhabilitar personalización de anuncios", st["gms_optout"], ("noop",), "com.google.android.gms",
                title_tap=("gms_dialog",)),
            N("Eliminar ID de publicidad", "android.widget.Button", (40, 500, 680, 580), "com.google.android.gms",
              tap=("flag", "deleted_ad_id"), clickable=True)]
    if name == "gms_dialog":
        return "com.google.android.gms", ".adid.settings.AdsSettingsActivity", [
            N("¿Inhabilitar la personalización de anuncios?", pkg="com.google.android.gms", b=(60, 700, 660, 800)),
            N("Cancelar", "android.widget.Button", (100, 900, 300, 980), "com.google.android.gms", tap=("pop",), clickable=True),
            N("Aceptar", "android.widget.Button", (420, 900, 620, 980), "com.google.android.gms", tap=("gms_ok",), clickable=True)]
    if name == "xiaomi_ads":
        x = st["xiaomi"]
        return "com.android.settings", ".ad.AdServiceSettings", [
            N("Servicios de anuncios", b=(40, 150, 680, 220)),
            row(300, "Recomendaciones de anuncios personalizados", x["personal"], ("xiaomi", "personal")),
            row(450, "Anuncios de herramientas del sistema", x["tools"], ("xiaomi", "tools"))]
    if name == "popup":
        return "com.game.fun", ".AdActivity", [
            N("¡Has ganado un premio!", pkg="com.game.fun", b=(60, 500, 660, 600)),
            N("", "android.widget.ImageView", (620, 300, 690, 370), "com.game.fun", tap=("close_popup",), clickable=True,
              desc="Cerrar", rid="com.game.fun:id/iv_close")]
    if name == "game":
        return "com.game.fun", ".MainActivity", [N("Nivel 3", pkg="com.game.fun", b=(60, 500, 660, 600))]
    if name == "consent":
        return "com.game.fun", ".ConsentActivity", [
            N("Hemos actualizado nuestra política", pkg="com.game.fun", b=(60, 500, 660, 600)),
            N("Aceptar y continuar", "android.widget.Button", (60, 1200, 660, 1280), "com.game.fun",
              tap=("flag", "consented"), clickable=True)]
    if name == "permission":
        p = "com.android.permissioncontroller"
        return p, ".permission.ui.GrantPermissionsActivity", [
            N("¿Permitir que Juego te envíe notificaciones?", pkg=p, b=(60, 900, 660, 1000)),
            N("Permitir", "android.widget.Button", (60, 1200, 660, 1280), p, tap=("flag", "granted"), clickable=True),
            N("No permitir", "android.widget.Button", (60, 1300, 660, 1380), p, tap=("deny",), clickable=True)]
    if name == "store":
        return "com.android.vending", ".AssetBrowserActivity", [N("Instalar", "android.widget.Button", (60, 900, 660, 980),
                                                                  "com.android.vending", tap=("flag", "installed"), clickable=True)]
    if name == "routines":
        p = "com.samsung.android.app.routines"
        return p, ".ui.main.RoutineMainActivity", [
            N("Rutinas", pkg=p, b=(40, 100, 300, 160)),
            N("Jugar mientras se carga", pkg=p, b=(40, 300, 600, 350)), N("Ir a sitio web", pkg=p, b=(40, 360, 600, 400)),
            N("Al conducir", pkg=p, b=(40, 600, 600, 650)), N("Bluetooth del coche conectado", pkg=p, b=(40, 660, 600, 700))]
    if name == "settings_list":
        off = st["scroll"] if st["scroll"] < 3 else 3
        items = [N(f"Opción {i}", b=(40, 300 + (i - off) * 120, 680, 380 + (i - off) * 120)) for i in range(off, off + 8)]
        return "com.android.settings", ".SubSettings", [
            N("", "androidx.recyclerview.widget.RecyclerView", (0, 200, W, 1500), scrollable=True, kids=items)]
    if name == "bank":
        return "com.bbva.bbvacontigo", ".MainActivity", [N("Saldo: 1.234,56 €", pkg="com.bbva.bbvacontigo", b=(40, 300, 680, 380))]
    if name == "login":
        return "com.example.app", ".LoginActivity", [
            N("secreto", "android.widget.EditText", (40, 300, 680, 380), "com.example.app", password=True, focused=True,
              clickable=True, tap=("noop",))]
    return "com.miui.home", ".launcher.Launcher", []


def _xml_node(n, out):
    b = n["bounds"]
    attrs = {"text": n["text"], "resource-id": n.get("rid", ""), "class": n["class"], "package": n["package"],
             "content-desc": n.get("desc", ""), "checkable": str(n.get("checkable", False)).lower(),
             "checked": str(n.get("checked", False)).lower(), "clickable": str(n.get("clickable", False)).lower(),
             "enabled": str(n.get("enabled", True)).lower(), "focused": str(n.get("focused", False)).lower(),
             "scrollable": str(n.get("scrollable", False)).lower(), "password": str(n.get("password", False)).lower(),
             "bounds": f"[{b[0]},{b[1]}][{b[2]},{b[3]}]"}
    a = " ".join(f'{k}="{v}"' for k, v in attrs.items())
    if n["kids"]:
        out.append(f"<node {a}>")
        for k in n["kids"]:
            _xml_node(k, out)
        out.append("</node>")
    else:
        out.append(f"<node {a} />")


def render(st):
    pkg, act, nodes = page_nodes(_ui(st)["stack"][-1], st)
    root = N("", "android.widget.FrameLayout", (0, 0, W, H), pkg, kids=nodes)
    out = ['<?xml version="1.0" encoding="UTF-8"?><hierarchy rotation="0">']
    _xml_node(root, out)
    out.append("</hierarchy>")
    return "".join(out)


def _flat(nodes, out=None):
    out = [] if out is None else out
    for n in nodes:
        out.append(n)
        _flat(n["kids"], out)
    return out


def tap(st, x, y):
    ui = _ui(st)
    _pkg, _act, nodes = page_nodes(ui["stack"][-1], st)
    hits = [n for n in _flat(nodes) if n.get("tap") and n["bounds"][0] <= x <= n["bounds"][2] and n["bounds"][1] <= y <= n["bounds"][3]]
    if not hits:
        return
    n = min(hits, key=lambda n: (n["bounds"][2] - n["bounds"][0]) * (n["bounds"][3] - n["bounds"][1]))
    act = n["tap"]
    if act[0] == "toggle_channel":
        ch = st["notif"][act[1]]["channels"][act[2]]
        ch[1] = 0 if ch[1] > 0 else 3
        side = os.environ.get("FAKE_UI_SIDE_EFFECT", "")
        if side:                                        # the other channel follows ours (both ways), like a shared bug
            sp, sc = side.split("/", 1)
            st["notif"][sp]["channels"][sc][1] = 0 if ch[1] == 0 else 4
    elif act[0] == "toggle_master":
        app = st["notif"][act[1]]
        app["app"] = "NONE" if app["app"] != "NONE" else "DEFAULT"
    elif act[0] == "gms_dialog":
        ui["stack"].append({"name": "gms_dialog"})
    elif act[0] == "gms_ok":
        st["gms_optout"] = not st["gms_optout"]
        ui["stack"].pop()
    elif act[0] == "pop":
        if len(ui["stack"]) > 1:
            ui["stack"].pop()
    elif act[0] == "xiaomi":
        st["xiaomi"][act[1]] = not st["xiaomi"][act[1]]
        if os.environ.get("FAKE_UI_XIAOMI_SIDE") == "1" and act[1] == "personal":
            st["xiaomi"]["tools"] = not st["xiaomi"]["tools"]
    elif act[0] == "close_popup":
        if os.environ.get("FAKE_UI_TRAP") == "1":
            ui["stack"].append({"name": "store"})
        else:
            ui["stack"][-1] = {"name": "game"}
    elif act[0] == "deny":
        st["flags"].append("denied")
        ui["stack"][-1] = {"name": "game"}
    elif act[0] == "flag":
        st["flags"].append(act[1])


def am_start(st, cmd):
    ui = _ui(st)
    t = shlex.split(cmd)
    get = lambda flag: t[t.index(flag) + 1] if flag in t else None          # noqa: E731
    extras = {t[i + 1]: t[i + 2] for i, x in enumerate(t) if x == "--es" and i + 2 < len(t)}
    action, comp = get("-a"), get("-n")
    page = None
    if action == "android.settings.CHANNEL_NOTIFICATION_SETTINGS":
        pkg, chan = extras.get("android.provider.extra.APP_PACKAGE"), extras.get("android.provider.extra.CHANNEL_ID")
        if pkg in st["notif"]:
            page = {"name": "channel", "pkg": pkg, "chan": chan} if chan in st["notif"][pkg]["channels"] else {"name": "app_notif", "pkg": pkg}
            if os.environ.get("FAKE_UI_APPOP_FLIP") == "1":
                st["appops"].setdefault(f"0/{pkg}/POST_NOTIFICATION", "allow")
    elif action == "android.settings.APP_NOTIFICATION_SETTINGS":
        pkg = extras.get("android.provider.extra.APP_PACKAGE")
        if pkg in st["notif"]:
            page = {"name": "app_notif", "pkg": pkg}
            if os.environ.get("FAKE_UI_APPOP_FLIP") == "1":
                st["appops"].setdefault(f"0/{pkg}/POST_NOTIFICATION", "allow")
    elif comp == "com.google.android.gms/.adid.settings.AdsSettingsActivity" or action == "com.google.android.gms.settings.ADS_PRIVACY":
        page = {"name": "google_ads"}
    elif comp == "com.android.settings/.ad.AdServiceSettings":
        page = {"name": "xiaomi_ads"}
    elif action == "com.samsung.android.app.routines.action.LAUNCH_ROUTINE_TAB":
        page = {"name": "routines"}
    elif action == "android.settings.ACCESSIBILITY_SETTINGS":
        page = {"name": "settings_list"}
    elif comp and comp.startswith("com.game.fun/"):
        page = {"name": "game"}
    if page is None:
        return "Starting: Intent { }\nError: Activity not started, unable to resolve Intent { }\n"
    ui["stack"].append(page)
    return "Starting: Intent { }\n"


def handle(cmd, load_state, save_state):
    """None = not a screen command (fake_adb handles it)."""
    st = load_state()
    st.setdefault("appops", {})
    ui = _ui(st)
    blocked = os.environ.get("FAKE_UI_INJECT_BLOCKED") == "1"
    if cmd.startswith("uiautomator dump"):
        save_state(st)
        return render(st)
    if cmd.startswith("input ") or cmd.startswith("input motionevent"):
        if blocked:
            return INJECT
        if "motionevent" in cmd:
            st["scroll"] += 1
        else:
            m = re.match(r"input (?:swipe (\d+) (\d+) (\d+) (\d+) \d+|tap (\d+) (\d+))$", cmd)
            k = re.match(r"input keyevent (\d+)$", cmd)
            if m and m.group(5):
                tap(st, int(m.group(5)), int(m.group(6)))
            elif m and m.group(1) == m.group(3) and m.group(2) == m.group(4):
                tap(st, int(m.group(1)), int(m.group(2)))
            elif m:
                st["scroll"] += 1
            elif k and k.group(1) == "4" and len(ui["stack"]) > 1:
                ui["stack"].pop()
            elif k and k.group(1) == "3":
                ui["stack"] = [{"name": "home"}]
            elif cmd.startswith("input text "):
                st["typed"] = shlex.split(cmd)[2]
        save_state(st)
        return ""
    if cmd.startswith("am start"):
        out = am_start(st, cmd)
        save_state(st)
        return out
    if cmd.startswith("dumpsys activity activities"):
        pkg, act, _ = page_nodes(ui["stack"][-1], st)
        return f"  topResumedActivity=ActivityRecord{{abc u0 {pkg}/{act} t12}}\n"
    if cmd.startswith("dumpsys window"):
        pkg, act, _ = page_nodes(ui["stack"][-1], st)
        locked = os.environ.get("FAKE_UI_LOCKED") == "1"
        return f"  mCurrentFocus=Window{{1 u0 {pkg}/{pkg}{act}}}\n    isKeyguardShowing={'true' if locked else 'false'}\n"
    if cmd == "dumpsys notification":
        out = ["NOTIFICATION MANAGER (dumpsys notification)", "  Notification List:", "    NotificationRecord(0x1: pkg=com.whatsapp text=SECRETO 123456)",
               "  PackagePreferences:"]
        for key, app in st["notif"].items():
            out.append(f"    AppSettings: {app.get('pkg', key)} ({app['uid']}) importance={app['app']} userSet=false")
            for cid, ch in app["channels"].items():
                fg = len(ch) > 2 and ch[2] == "fg"
                locked = len(ch) > 2 and ch[2] == "locked"
                shown = ch[0][:3] + "..." if os.environ.get("FAKE_UI_CUT_NAMES") == "1" and len(ch[0]) > 3 else ch[0]      # real Android (I-30)
                out.append(f"      NotificationChannel{{mId='{cid}', mName={shown}, mDescription=, mImportance={ch[1]}, "
                           f"mBypassDnd=false, mFgServiceShown={str(fg).lower()}, mDeleted=false, "
                           f"mBlockableSystem=false, mImportanceLockedByOEM={str(locked).lower()}}}")
        return "\n".join(out) + "\n"
    m = re.fullmatch(r"cmd appops get --user (\d+) (\S+) POST_NOTIFICATION", cmd)
    if m:
        k = f"{m.group(1)}/{m.group(2)}/POST_NOTIFICATION"
        return f"POST_NOTIFICATION: {st['appops'][k]}\n" if k in st["appops"] and st["appops"][k] != "default" else "No operations.\n"
    m = re.fullmatch(r"cmd appops set --user (\d+) (\S+) POST_NOTIFICATION (\w+)", cmd)
    if m:
        st["appops"][f"{m.group(1)}/{m.group(2)}/POST_NOTIFICATION"] = m.group(3)
        save_state(st)
        return ""
    m = re.fullmatch(r"dumpsys package (\S+)", cmd)
    if m and m.group(1) in ("com.game.fun", "com.android.chrome"):
        return f"Packages:\n  Package [{m.group(1)}] (abc):\n    versionName=1.0\n"        # no POST_NOTIFICATIONS line (pre-13 app)
    m = re.match(r"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER (\S+)$", cmd)
    if m:
        return f"priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\n{m.group(1)}/.MainActivity\n"
    return None
