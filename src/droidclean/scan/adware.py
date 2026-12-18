"""Read-only adware triage (F-2.1, F-2.2, F-2.3; android-cleanup scripts/triage.py, MIT).

On modern Android pop-ups usually come from (1) a Samsung Routine, (2) browser site notifications,
(3) apps. This module covers (2) and (3); (1) needs the screen (phase 4).
Changes nothing on the phone. Returns data only; text from the phone goes through clean_text().
"""
from __future__ import annotations

import datetime as dt
import re

from ..adb import Adb, clean_text
from ..guards import protection_reason

# from android-cleanup plugins/android-cleanup/skills/adware-cleanup/scripts/triage.py (MIT)
STORES = {"com.android.vending": "Play Store", "com.sec.android.app.samsungapps": "Galaxy Store",
          "com.amazon.venezia": "Amazon Appstore", "com.huawei.appmarket": "AppGallery",
          "com.xiaomi.mipicks": "GetApps", "com.heytap.market": "App Market (OPPO)",
          "com.oppo.market": "App Market (OPPO)", "com.bbk.appstore": "V-Appstore (vivo)",
          "com.vivo.appstore": "V-Appstore (vivo)", "org.fdroid.fdroid": "F-Droid",
          "com.aurora.store": "Aurora Store"}
TRANSFER = {"com.sec.android.easyMover": "Smart Switch transfer", "com.google.android.apps.restore": "Google restore",
            "com.coloros.backuprestore": "Clone Phone (OPPO)", "com.miui.huanji": "Mi Mover"}
CARRIER = re.compile(r"^com\.(att|tmobile|verizon|vzw|sprint|uscellular|motricity)\b|"
                     # lote 9 (android-cleanup report AC-09): Spain/EU operators by their own namespaces (verificar)
                     r"^(es\.movistar|com\.telefonica|com\.movistar|com\.vodafone|com\.orange|es\.orange|com\.masmovil|"
                     r"es\.masmovil|com\.digimobil|com\.tim|it\.tim|com\.wind|it\.windtre|de\.telekom|com\.telekom|"
                     r"fr\.bouyguestelecom|fr\.sfr|pt\.nos|pt\.meo)\.")
# N-ACU-05: installers that RE-INSTALL operator/maker bloat: a trusted origin, but undesirable (tier-1 bloat)
REINSTALLER = re.compile(r"^com\.(dti|ironsrc\.aura|aura\.oobe|digitalturbine)\b|^com\.facebook\.(appmanager|system)$")
JUNK_NAME = re.compile(r"clean|boost|junk|cooler|antivirus|virus|shield|guard|battery|flashlight|torch|"
                       r"applock|qrcode|qrscan|wallpaper|weather|launcher|optimi[sz]|speed|phonemaster|"
                       r"vpn|antispy|phonecare|ramclean|cpucool", re.I)
BROWSERS = {"com.android.chrome": "Chrome", "com.sec.android.app.sbrowser": "Samsung Internet",
            "org.mozilla.firefox": "Firefox", "org.mozilla.firefox_beta": "Firefox Beta",
            "org.mozilla.focus": "Firefox Focus", "com.microsoft.emmx": "Edge", "com.brave.browser": "Brave",
            "com.opera.browser": "Opera", "com.opera.mini.native": "Opera Mini", "com.opera.gx": "Opera GX",
            "com.duckduckgo.mobile.android": "DuckDuckGo", "com.vivaldi.browser": "Vivaldi",
            "com.kiwibrowser.browser": "Kiwi", "com.UCMobile.intl": "UC Browser", "mark.via.gp": "Via",
            "com.chrome.beta": "Chrome Beta", "com.mi.globalbrowser": "Mi Browser",
            "com.heytap.browser": "Navegador OPPO", "com.vivo.browser": "Navegador vivo",
            "com.huawei.browser": "Navegador Huawei"}
# from NoBS-Android rules/apps_antispam.json (MIT): apps with «shake the phone to open an ad» (摇一摇) on their start
# screen (F-1.5, N-NOBS-10). No ADB switch stops it (the accelerometer needs no permission, I-01): the person turns
# off «shake» in the app's own settings, or keeps it closed while walking.
SHAKE_AD_APPS = {"tv.danmaku.bili": "Bilibili", "com.sankuai.meituan": "Meituan", "me.ele": "Ele.me",
                 "com.taobao.taobao": "Taobao", "com.jingdong.app.mall": "JD", "com.xunmeng.pinduoduo": "Pinduoduo",
                 "com.xingin.xhs": "Xiaohongshu", "com.netease.cloudmusic": "NetEase Cloud Music",
                 "com.tencent.qqmusic": "QQ Music", "com.autonavi.minimap": "Amap", "com.ss.android.ugc.aweme": "Douyin",
                 "com.youku.phone": "Youku", "com.zhihu.android": "Zhihu", "com.sina.weibo": "Weibo"}
PKG = r"[a-zA-Z][\w]*(?:\.[\w]+)+"
SCORE_LIST = 3  # rows below this are "weak or no red flags"


def install_source(installer: str) -> tuple[str, bool]:
    """(label, sideloaded?) for an installer package name."""
    if installer in STORES:
        return STORES[installer], False
    if installer in TRANSFER:
        return TRANSFER[installer], False
    if REINSTALLER.match(installer or ""):
        return "reinstalador de apps del operador o fabricante (no es sideload, pero es bloat)", False
    if CARRIER.match(installer or ""):
        return "operador (preinstalada)", False
    if installer in ("null", "", None):
        return "SIN TIENDA (instalada a mano)", True
    return f"SIN TIENDA (instalada desde {installer})", True


def package_details(dump: str) -> dict[str, dict]:
    """Per package: firstInstallTime, lastUpdateTime, granted permissions."""
    info: dict[str, dict] = {}
    cur = None
    for line in dump.splitlines():
        m = re.match(r"\s*Package \[([^\]]+)\]", line)
        if m:
            cur = m.group(1)
            info.setdefault(cur, {"perms": set()})
            continue
        if not cur:
            continue
        for key in ("firstInstallTime", "lastUpdateTime"):
            m = re.search(key + r"=(\S+ \S+)", line)
            if m and key not in info[cur]:
                info[cur][key] = m.group(1)
        m = re.match(r"\s*([\w.]+): granted=true", line)
        if m:
            info[cur]["perms"].add(m.group(1))
    return info


def app_usage(usage: str) -> dict[str, tuple[str, int]]:
    """Per package: (latest lastTimeUsed, highest appLaunchCount)."""
    out: dict[str, tuple[str, int]] = {}
    for m in re.finditer(r'package=(\S+) totalTimeUsed="[^"]*" lastTimeUsed="([^"]+)"(.*)', usage):
        pkg, last, rest = m.group(1), m.group(2), m.group(3)
        launches = int(re.search(r"appLaunchCount=(\d+)", rest).group(1)) if "appLaunchCount=" in rest else 0
        prev_last, prev_launch = out.get(pkg, ("", 0))
        out[pkg] = (max(prev_last, last if not last.startswith("19") else ""), max(prev_launch, launches))
    return out


def packages_in(text: str) -> set[str]:
    """Package names in components («pkg/.Class», «pkg/other.Class»). The class after the slash is never a package: real
    Android prints `com.google.android.gms/.nearby…NfcAdvertisingService` (seen on emulators 10, 13 and 16, I-29)."""
    return set(re.findall(r"(?<![\w./$])" + PKG + r"(?=/|:|\s|$)", text or ""))


def site_channels(notif: str) -> list[dict]:
    """Browser site-notification channels, newest first, with their real state (N-ACU-08):
    `mImportance=0` means the person (or the browser) blocked it; Android keeps blocked channels listed.
    Grant time: microseconds since 1601-01-01 (FILETIME), shown as a UTC date. Chrome-based browsers
    only; Firefox and Samsung Internet use other formats (verificar)."""
    rows, app = {}, ""
    for line in notif.splitlines():
        m = re.search(r"AppSettings: (\S+) \(", line)
        if m:
            app = m.group(1)
        for host, stamp, rest in re.findall(r"mId='web:https?://([^;']*);(\d+)'([^}]*)", line):
            imp = re.search(r"mImportance=(-?\d+)", rest)
            importance = int(imp.group(1)) if imp else None
            try:
                when = dt.datetime.fromtimestamp(int(stamp) / 1_000_000 - 11644473600, dt.timezone.utc).date().isoformat()
            except (OverflowError, OSError, ValueError):
                when = "?"
            key = (host, app)
            state = "desconocido" if importance is None else "bloqueado" if importance == 0 else "activo"
            if key not in rows or state == "activo":
                rows[key] = {"granted": when, "site": clean_text(host, 200), "browser_package": app or None,
                             "state": state}
    out = sorted(rows.values(), key=lambda r: r["granted"], reverse=True)   # newest first
    return sorted(out, key=lambda r: r["state"] != "activo")                  # active ones on top (stable)


def suspect_apps(dump: str, listing: str, usage: str, today: dt.date, access: dict[str, set[str]],
                 launcher_pkgs: set[str]) -> list[dict]:
    """Third-party apps scored on adware red flags, highest first."""
    details, used = package_details(dump), app_usage(usage)
    rows = []
    for line in listing.splitlines():
        m = re.match(r"package:(?:(\S+?\.apk)=)?(\S+)\s+installer=(\S+)", line.strip())
        if not m:
            continue
        path, pkg, installer = m.groups()
        source, sideloaded = install_source(installer)
        d = details.get(pkg, {"perms": set()})
        first = (d.get("firstInstallTime") or "")[:10]
        # Factory images carry 2008/2009 install stamps (set by the package manager, not the app).
        # The original also exempted names starting com.samsung./com.sec.: removed, malware can use
        # those names (N-ACU-03, docs/informes/INFORME-android-cleanup.md).
        # N-ACU-03 (lote 9): the old stamp only counts if the APK really lives on a factory partition (`pm path`)
        on_factory = bool(path) and not path.startswith(("/data/", "/mnt/"))
        if sideloaded and first and first[:4] < "2010" and (on_factory or path is None):
            source, sideloaded = "preinstalada de fábrica", False
        forged_date = sideloaded and bool(first) and first[:4] < "2010" and not on_factory and path is not None
        score, why = 0, []
        if pkg.startswith("org.chromium.webapk."):
            score += 2
            why.append("una web instalada como app (WebAPK)")
        if sideloaded:
            score += 4
            why.append("no viene de una tienda (las apps modificadas o «premium gratis» llegan así)")
        if forged_date:
            score += 2
            why.append("dice instalada antes de 2010 pero está en /data: fecha falsificada")
        for label, pkgs in access.items():
            if not label.startswith("_") and pkg in pkgs:
                score += 3 if label in ("administrador del dispositivo", "servicio de accesibilidad") else 1
                why.append(label)
        if launcher_pkgs and pkg not in launcher_pkgs:
            score += 2
            why.append("sin icono (escondida del cajón de apps)")
        last_update = (d.get("lastUpdateTime") or "")[:10]
        last_used, launches = used.get(pkg, ("", 0))
        try:
            age = (today - dt.date.fromisoformat(first)).days
        except ValueError:
            age = None
        if age is not None and age > 3 and not last_used and launches == 0:
            score += 1
            why.append("nunca abierta según el historial de uso")
        if age is not None and age <= 30:
            score += 1
            why.append(f"instalada el {first}")
        try:
            if (today - dt.date.fromisoformat(last_update)).days > 730:
                score += 1
                why.append(f"sin actualizar desde {last_update} (abandonada)")
        except ValueError:
            pass
        if JUNK_NAME.search(pkg):
            score += 1
            why.append("nombre de limpiador/acelerador/VPN (disfraz típico del adware)")
        if "android.permission.REQUEST_INSTALL_PACKAGES" in d["perms"] or pkg in access.get("_install", set()):
            score += 1
            why.append("puede instalar otras apps")
        rows.append({"score": score, "package": pkg, "source": source, "sideloaded": sideloaded,
                     "first_install": first, "flags": why, "protected": protection_reason(pkg)})
    rows.sort(key=lambda r: (-r["score"], r["package"]))
    return rows


def _look_inside(adb: Adb, rows: list[dict], user: int, limit: int = 10) -> None:
    """Name under the icon (AC-30) and, for a web installed as an app, WHICH website (N-ACU-11): read from the APK itself,
    only for apps from outside a store or WebAPKs, at most `limit` (a few ranged reads each)."""
    from ..apk_contents import package_contents
    for r in [r for r in rows if (r["sideloaded"] or r["package"].startswith("org.chromium.webapk.")) and not r["protected"]][:limit]:
        info = package_contents(adb, r["package"], user)
        if info.get("website"):
            r["website"] = clean_text(info["website"], 200)
            r["flags"].append(f"la instaló la web {r['website']}")
        lab = info.get("label") or ""
        if lab and not lab.startswith("@0x"):
            r["label"] = clean_text(lab, 80)
            if JUNK_NAME.search(lab) and not JUNK_NAME.search(r["package"]):
                r["score"] += 1
                r["flags"].append(f"se llama «{r['label']}»: nombre de limpiador/acelerador/VPN (disfraz típico del adware)")
    rows.sort(key=lambda r: (-r["score"], r["package"]))


def triage(adb: Adb, user: int = 0, include_all: bool = False) -> dict:
    """Full read-only adware triage. Returns structured findings for Claude to explain."""
    dump = adb.shell("dumpsys package packages", timeout=90)
    listing = adb.shell(f"pm list packages -3 -f -i --user {int(user)}")
    usage = adb.shell("dumpsys usagestats", timeout=90)
    notif = adb.shell("dumpsys notification", timeout=60)     # never --noredact (rule 13): channels are enough
    overlays = adb.shell("appops query-op SYSTEM_ALERT_WINDOW allow 2>/dev/null")
    installers = adb.shell("appops query-op REQUEST_INSTALL_PACKAGES allow 2>/dev/null")
    admins = sorted(set(re.findall(r"ComponentInfo\{[^}]+\}", adb.shell("dumpsys device_policy"))))
    a11y = adb.shell("settings get secure enabled_accessibility_services").strip()
    listeners = adb.shell("settings get secure enabled_notification_listeners").strip()
    launcher = packages_in(adb.shell("cmd package query-activities --brief -a android.intent.action.MAIN "
                                     "-c android.intent.category.LAUNCHER"))
    if len(launcher) < 5:  # query unsupported: skip the hidden-icon check
        launcher = set()
    phone_date = adb.shell("date +%F").strip()
    today = dt.date.fromisoformat(phone_date) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", phone_date) else dt.date.today()
    access = {"dibuja sobre otras apps": packages_in(overlays),
              "administrador del dispositivo": packages_in(" ".join(admins)),
              "servicio de accesibilidad": packages_in(a11y),
              "lee las notificaciones": packages_in(listeners),
              "_install": packages_in(installers)}
    rows = suspect_apps(dump, listing, usage, today, access, launcher)
    _look_inside(adb, rows, user)
    installed = set(re.findall(r"package:(\S+)", adb.shell("pm list packages")))
    # N-ACU-07 (lote 9): every app that opens web links counts as a browser, not only the known list
    by_intent = packages_in(adb.shell("cmd package query-activities --brief -a android.intent.action.VIEW "
                                      "-c android.intent.category.BROWSABLE -d http://example.com"))
    browsers = [{"package": p, "name": BROWSERS.get(p, "navegador no conocido: mirar sus notificaciones de webs"),
                 "known": p in BROWSERS} for p in sorted((set(BROWSERS) & installed) | (by_intent & installed))]
    shake = [{"package": p, "name": n, "advice": "Desactivar «agitar» / 摇一摇 dentro de la app (no hay interruptor por ADB)"}
             for p, n in sorted(SHAKE_AD_APPS.items()) if p in installed]
    return {
        "phone_date": today.isoformat(),
        "hidden_icon_check": bool(launcher),
        "shake_ad_apps": shake,
        "suspects": [r for r in rows if include_all or r["score"] >= SCORE_LIST],
        "sideloaded_count": sum(1 for r in rows if r["sideloaded"]),
        "weak_count": sum(1 for r in rows if r["score"] < SCORE_LIST),
        "access": {"overlays": sorted(access["dibuja sobre otras apps"]),
                   "device_admins": admins,
                   "accessibility": sorted(access["servicio de accesibilidad"]),
                   "notification_listeners": sorted(access["lee las notificaciones"]),
                   "can_install_apps": sorted(access["_install"])},
        "browsers": browsers,
        "web_notification_sites": (sites := site_channels(notif)),
        "web_notification_active": sum(1 for x in sites if x["state"] == "activo"),
        "notes": [
            "Las rutinas de Samsung no se leen por ADB: revisarlas en pantalla (fase 4).",
            "Un canal web: puede seguir listado aunque el navegador ya lo bloqueó: confirmar en el navegador.",
            "Los anuncios dentro de un juego son normales; buscar pop-ups FUERA de las apps.",
        ],
    }
