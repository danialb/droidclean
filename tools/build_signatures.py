"""Build data/signatures.json: authentic signer certificates of well-known apps, published by their own makers (I-19, S-45).

Source: `https://<official site>/.well-known/assetlinks.json` (Digital Asset Links, the public file Android itself uses to
trust an app for a site): package name + SHA-256 of its signing certificate. Nothing is guessed: an app enters only if
its maker's own site lists it, with that URL and the date. Runs by hand on this PC, never during a phone review.
A site that fails keeps what it said last time. Only HTTPS, no redirects, strict parsing, nothing is executed.

Run:  .venv\\Scripts\\python -I tools\\build_signatures.py            write
      .venv\\Scripts\\python -I tools\\build_signatures.py --check     compare only
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "signatures.json"
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
MAX_BYTES = 1_000_000
# official site -> apps we want from it (names as that file gives them)
SITES: dict[str, tuple[str, ...]] = {
    "www.whatsapp.com": ("com.whatsapp", "com.whatsapp.w4b"),
    "www.instagram.com": ("com.instagram.android", "com.instagram.lite"),
    "m.me": ("com.facebook.katana", "com.facebook.orca", "com.facebook.lite"),
    "telegram.org": ("org.telegram.messenger", "org.telegram.messenger.web", "org.thunderdog.challegram"),
    "signal.group": ("org.thoughtcrime.securesms",),
    "line.me": ("jp.naver.line.android",),
    "www.viber.com": ("com.viber.voip",),
    "discord.com": ("com.discord",),
    "www.youtube.com": ("com.google.android.youtube",),
    "www.google.com": ("com.google.android.googlequicksearchbox", "com.google.android.calendar"),
    "maps.google.com": ("com.google.android.apps.maps",),
    "photos.google.com": ("com.google.android.apps.photos",),
    "mail.google.com": ("com.google.android.gm",),
    "outlook.live.com": ("com.microsoft.office.outlook",),
    "login.microsoftonline.com": ("com.azure.authenticator", "com.microsoft.emmx"),
    "teams.microsoft.com": ("com.microsoft.teams",),
    "zoom.us": ("us.zoom.videomeetings",),
    "x.com": ("com.twitter.android",),
    "www.tiktok.com": ("com.zhiliaoapp.musically", "com.ss.android.ugc.trill"),
    "www.snapchat.com": ("com.snapchat.android",),
    "www.pinterest.es": ("com.pinterest",),
    "www.reddit.com": ("com.reddit.frontpage",),
    "www.linkedin.com": ("com.linkedin.android",),
    "www.netflix.com": ("com.netflix.mediaclient",),
    "open.spotify.com": ("com.spotify.music",),
    "www.primevideo.com": ("com.amazon.avod.thirdpartyclient",),
    "www.disneyplus.com": ("com.disney.disneyplus",),
    "www.twitch.tv": ("tv.twitch.android.app",),
    "www.shazam.com": ("com.shazam.android",),
    "www.amazon.es": ("com.amazon.mShop.android.shopping",),
    "www.aliexpress.com": ("com.alibaba.aliexpresshd",),
    "www.temu.com": ("com.einnovation.temu",),
    "www.ebay.es": ("com.ebay.mobile",),
    "es.wallapop.com": ("com.wallapop",),
    "www.vinted.es": ("fr.vinted",),
    "www.milanuncios.com": ("com.muba.anuncios",),
    "www.booking.com": ("com.booking",),
    "www.airbnb.es": ("com.airbnb.android",),
    "www.waze.com": ("com.waze",),
    "m.uber.com": ("com.ubercab", "com.ubercab.eats"),
    "cabify.com": ("com.cabify.rider",),
    "glovoapp.com": ("com.glovo",),
    "www.just-eat.es": ("com.justeat.app.es",),
    "www.paypal.com": ("com.paypal.android.p2pmobile",),
    "www.bbva.es": ("com.bbva.bbvacontigo",),
    "www.ing.es": ("www.ingdirect.nativeframe",),
    "www.bancsabadell.com": ("net.inverline.bancosabadell.officelocator.android",),
    "www.bankinter.com": ("com.bankinter.launcher",),
    "www.openbank.es": ("es.openbank.mobile",),
    "www.cajamar.es": ("com.grupocajamar.wefferent",),
    "revolut.com": ("com.revolut.revolut",),
    "wise.com": ("com.transferwise.android",),
    "www.correos.es": ("es.correos.app",),
    "www.vodafone.es": ("es.vodafone.mobile.mivodafone",),
    "www.carrefour.es": ("com.munrodev.crfmobile",),
    "www.elcorteingles.es": ("com.elcorteingles.app",),
    "www.zara.com": ("com.inditex.zara",),
    "www.lidl.es": ("com.lidl.eci.lidlplus",),
    "www.dropbox.com": ("com.dropbox.android",),
    "www.duolingo.com": ("com.duolingo",),
    "www.strava.com": ("com.strava",),
    "bitwarden.com": ("com.x8bit.bitwarden",),
    "www.truecaller.com": ("com.truecaller",),
    "www.opera.com": ("com.opera.browser",),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):      # another host could answer for the site
        return None


def url_of(site: str) -> str:
    return f"https://{site}/.well-known/assetlinks.json"


def parse(text: str, wanted: tuple[str, ...]) -> dict[str, list[str]]:
    """package -> certificates, only for the apps we asked for."""
    out: dict[str, set[str]] = {}
    for s in json.loads(text):
        t = s.get("target", {}) if isinstance(s, dict) else {}
        pkg = t.get("package_name")
        if t.get("namespace") != "android_app" or pkg not in wanted or not PACKAGE_RE.match(pkg):
            continue
        for h in t.get("sha256_cert_fingerprints", []):
            h = str(h).replace(":", "").upper()
            if re.fullmatch(r"[0-9A-F]{64}", h):
                out.setdefault(pkg, set()).add(h)
    return {k: sorted(v) for k, v in out.items()}


def fetch(site: str) -> tuple[str, dict[str, list[str]] | str]:
    op = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url_of(site), headers={"User-Agent": "Mozilla/5.0 (compatible; signature-check)",
                                                        "Accept": "application/json"})
    err = ""
    for wait in (0, 1, 2, 3):                 # some networks cut part of the connections (D-36)
        time.sleep(wait)
        try:
            with op.open(req, timeout=12) as r:
                return site, parse(r.read(MAX_BYTES).decode("utf-8-sig"), SITES[site])
        except (OSError, ValueError, AttributeError) as exc:
            err = f"{type(exc).__name__}: {exc}"[:90]
            if isinstance(exc, urllib.error.HTTPError):
                break
    return site, err


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    old = json.loads(OUT.read_text(encoding="utf-8"))
    kept = {(e["package"], e["cert_sha256"]): e for e in old["entries"]}
    entries, missing = {}, []
    with cf.ThreadPoolExecutor(8) as ex:
        for site, res in ex.map(fetch, SITES):
            src = url_of(site)
            if isinstance(res, str) or not res:
                missing.append(f"{site}: {res or 'no menciona esas apps'}")
                entries |= {k: e for k, e in kept.items() if e.get("source") == src}
                continue
            for pkg in SITES[site]:
                if pkg not in res:
                    missing.append(f"{site}: no menciona {pkg}")
                for h in res.get(pkg, []):
                    was = kept.get((pkg, h))
                    entries[pkg, h] = {"package": pkg, "cert_sha256": h, "source": src,
                                       "date": was["date"] if was else date.today().isoformat()}
    entries |= {k: e for k, e in kept.items() if not str(e.get("source", "")).endswith("assetlinks.json")}   # hand-made ones
    new, gone = set(entries) - set(kept), set(kept) - set(entries)
    print(f"{len({p for p, _ in entries})} apps, {len(entries)} certificados (+{len(new)} / -{len(gone)})")
    print("\n".join("  sin datos: " + m for m in missing))
    if "--check" not in argv:
        old["note"] = ("Base local de firmas auténticas (S-45, I-19). Huella SHA-256 del certificado que firma cada app, publicada por su "
                       "propio fabricante en su web (Digital Asset Links). Generado por tools/build_signatures.py; también admite entradas "
                       "a mano con `source` y `date`. NO se inventan huellas. Nada se descarga durante una revisión.")
        old["entries"] = [entries[k] for k in sorted(entries)]
        OUT.write_text(json.dumps(old, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
