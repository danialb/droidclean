"""Keep the malware/stalkerware indicators fresh: checked by itself before a phone review (D-36, asked by the user
on 2026-12-18). THE ONLY MODULE ALLOWED TO USE THE NETWORK (a test enforces it); D-07 still holds for the rest.

What goes out: a plain HTTPS GET to two fixed GitHub addresses with a generic client name. Nothing about the phone,
the person or the findings is ever sent. What comes in: ECHAP (ioc.yaml 95 KB + watchware.yaml 7 KB, CC BY 4.0) and
MVT (ZIP of 189 KB, MIT); when nothing changed GitHub answers 304 and 0 bytes are downloaded.

Rules:
- at most one check per hour; after a failure, not again for 10 minutes (1 if the connection was cut); a review NEVER fails or waits long
  because of this: without Internet it goes on with the last good copy and says how old it is;
- downloads are read as data (iocdata.py strict parsers), with size caps, no redirects, and only wanted names
  from the ZIP; nothing is executed, nothing is written outside <state root>/ioc/;
- a suspicious copy is refused as a whole (guard): it would lose many indicators, grow absurdly, or accuse an
  essential system app or a very common one (someone tampering with the list to make droidclean accuse WhatsApp);
- the previous copy is kept in <state root>/ioc/anterior/; the copy shipped with droidclean is always the floor;
- DROIDCLEAN_IOC_UPDATE=0 switches it off.
data/ioc/firmware.json (vendor blogs, no open licence) has no feed: it is extended by hand.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from datetime import date, datetime
from pathlib import PurePosixPath

from . import iocdata
from .state import write_json

UA = {"User-Agent": "droidclean-ioc-updater"}
RAW = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
MVT_ZIP = "https://codeload.github.com/mvt-project/mvt-indicators/zip/refs/heads/main"
CHECK_EVERY_S = 3600
RETRY_AFTER_S = 600            # no Internet, refused…
RETRY_CUT_S = 60               # the connection was cut: it fails fast and the next try usually works
BUILD = 2                      # raise it when iocdata.py reads the feeds differently: copies are built again
TIMEOUT_S = 6                   # per network operation
DEADLINE_S = 20                 # per file, whatever the speed
RESET_WAITS_S = (0.1, 0.2, 0.4, 0.8, 1.2)      # some networks cut about half of the connections to GitHub at once (18 dic)
MAX_BYTES = 5 * 1024 * 1024     # today's biggest download is 0.19 MB
MAX_MEMBERS = 5000
MAX_LOST = 0.30                 # more than this share of indicators gone = refused
MAX_GROWTH = 6


class UpdateError(Exception):
    """The download could not be used (offline, refused, not what was expected)."""


class CutError(UpdateError):
    """The connection kept being cut after the retries."""


class _Cut(Exception):
    """The other side cut the connection: worth another try."""


class Suspicious(UpdateError):
    """The download was valid data but must not be trusted (guard)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):      # noqa: ARG002
        return None                                                       # -> HTTPError 30x


def enabled() -> bool:
    return os.environ.get("DROIDCLEAN_IOC_UPDATE", "1") != "0"


def fetch(url: str, etag: str | None = None) -> tuple[bytes | None, str | None]:
    """(body, etag); body None = not changed (304). Raises UpdateError. A connection CUT by the other side is
    retried for under 3 s; having no Internet at all fails at once (a review must not wait)."""
    for wait in (*RESET_WAITS_S, None):
        try:
            return _fetch_once(url, etag)
        except _Cut as exc:
            if wait is None:
                raise CutError("GitHub o tu red cortan la conexión; se reintentará en la próxima revisión") from exc
            time.sleep(wait)
    raise AssertionError("unreachable")


def _fetch_once(url: str, etag: str | None) -> tuple[bytes | None, str | None]:
    headers = dict(UA, **({"If-None-Match": etag} if etag else {}))
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    end = time.monotonic() + DEADLINE_S
    try:
        with opener.open(urllib.request.Request(url, headers=headers), timeout=TIMEOUT_S) as r:
            body = bytearray()
            while chunk := r.read(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise UpdateError(f"descarga demasiado grande (> {MAX_BYTES // 1048576} MB)")
                if time.monotonic() > end:
                    raise UpdateError("la descarga tarda demasiado")
            return bytes(body), r.headers.get("ETag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, etag
        raise UpdateError(f"el servidor respondió {exc.code}") from exc
    except (OSError, ValueError, http.client.HTTPException) as exc:      # URLError, timeouts, TLS, DNS are OSError
        cause = getattr(exc, "reason", exc)
        if isinstance(cause, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, http.client.IncompleteRead,
                              ssl.SSLEOFError)):
            raise _Cut(str(cause)) from exc
        if isinstance(cause, ssl.SSLCertVerificationError):
            raise UpdateError("el certificado de GitHub no es válido en esta red (¿wifi con acceso o antivirus?)") from exc
        raise UpdateError("sin Internet o GitHub no responde") from exc


def zip_texts(blob: bytes) -> dict[str, dict[str, str]]:
    """{campaign folder: {file name: text}} of the MVT ZIP. Read in memory: no path from the ZIP is ever created."""
    out: dict[str, dict[str, str]] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            infos = z.infolist()
            if len(infos) > MAX_MEMBERS:
                raise UpdateError("ZIP con demasiados ficheros")
            left = MAX_BYTES
            for info in infos:
                parts = PurePosixPath(info.filename).parts
                if info.is_dir() or len(parts) < 3 or parts[-1] not in iocdata.MVT_FILES:
                    continue
                left -= info.file_size
                if left < 0:
                    raise UpdateError("ZIP demasiado grande al descomprimir")
                out.setdefault(parts[-2], {})[parts[-1]] = z.read(info).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, NotImplementedError, RuntimeError, OSError) as exc:
        raise UpdateError("el ZIP no es válido") from exc
    return out


def _innocent() -> set[str]:
    """Apps no indicator list may accuse: exact protected packages, common messaging apps, browsers and stores."""
    from .guards import protected_data
    from .scan import trust
    return (set(protected_data()["exact"]) | set(trust.MESSAGING) | set(trust.STORES) | set(trust.BROWSERS)
            | set(trust.TRANSFER))


def guard(kind: str, new: dict, cur: dict) -> dict:
    """Compare with the copy in use; raises Suspicious. Returns {"added": n, "removed": n, "total": n}."""
    a, b = iocdata.indicators_of(kind, cur), iocdata.indicators_of(kind, new)
    lost, added = a - b, b - a
    if a and len(lost) / len(a) > MAX_LOST:
        raise Suspicious(f"desaparecen {len(lost)} de {len(a)} indicadores")
    if a and len(b) > MAX_GROWTH * len(a):
        raise Suspicious(f"pasa de {len(a)} a {len(b)} indicadores de golpe")
    accused = sorted(added & _innocent())
    if accused:
        raise Suspicious("acusa a apps esenciales o muy comunes: " + ", ".join(accused[:5]))
    return {"added": len(added), "removed": len(lost), "total": len(b)}


def _status() -> dict:
    try:
        st = json.loads((iocdata.updated_dir() / "status.json").read_text(encoding="utf-8"))
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def _download(kind: str, etags: dict) -> tuple[dict | None, dict]:
    """(built copy or None if unchanged, new etags)."""
    today = date.today().isoformat()
    if kind == "mvt":
        blob, tag = fetch(MVT_ZIP, etags.get("zip"))
        if blob is None:
            return None, etags
        return iocdata.build_mvt(zip_texts(blob), _version(tag), today), {"zip": tag}
    got = {f: fetch(RAW + f, etags.get(f)) for f in iocdata.ECHAP_FILES}
    if all(body is None for body, _ in got.values()):
        return None, etags
    got = {f: (v if v[0] is not None else fetch(RAW + f)) for f, v in got.items()}      # one changed: both are needed
    texts = {f: body.decode("utf-8") for f, (body, _) in got.items()}
    tags = {f: tag for f, (_, tag) in got.items()}
    return iocdata.build_echap(texts, _version(tags["ioc.yaml"]), today), tags


def _version(etag: str | None) -> str:
    """Short version label: GitHub's content tag (the commits API has a low quota without an account)."""
    return "".join(c for c in (etag or "") if c.isalnum()).removeprefix("W")[:12] or "sin etiqueta"


def _store(kind: str, data: dict) -> None:
    folder = iocdata.updated_dir()
    old = iocdata.updated(kind)
    if old:
        write_json(folder / "anterior" / f"{kind}.json", old)
    write_json(folder / f"{kind}.json", data)


_seen: tuple | None = None


def _sync_cache() -> None:
    """Drop the in-memory index when the files changed (also if another droidclean process updated them)."""
    global _seen
    now = []
    for kind in iocdata.KINDS:
        try:
            st = (iocdata.updated_dir() / f"{kind}.json").stat()
            now.append((kind, st.st_mtime_ns, st.st_size))
        except OSError:
            now.append((kind, 0, 0))
    key = (str(iocdata.updated_dir()), *now)
    if key != _seen:
        from .scan import trust
        trust.ioc_index.cache_clear()
        _seen = key


def refresh(force: bool = False, dry_run: bool = False) -> dict:
    """Check the feeds and use what is new. Never raises. dry_run: download and compare, write nothing."""
    _sync_cache()
    if not enabled():
        return summary("disabled", {})
    st, now = _status(), time.time()
    last = st.get("checked_at") if isinstance(st.get("checked_at"), (int, float)) else 0
    wait = CHECK_EVERY_S if st.get("state") == "ok" else RETRY_CUT_S if st.get("cut") is True else RETRY_AFTER_S
    if st.get("build") != BUILD:
        st = {k: v for k, v in st.items() if k != "etags"}
        last = 0
    if not force and 0 <= now - last < wait:
        return summary(st.get("state") or "ok", {}, st.get("problems") or {})
    etags, changes, problems, cut = dict(st.get("etags") or {}), {}, {}, False
    for kind in iocdata.KINDS:
        have = etags.get(kind) if iocdata.updated(kind) else None       # an etag without its copy means nothing
        try:
            new, tags = _download(kind, have if isinstance(have, dict) else {})
            if new is None:
                continue
            iocdata.check(kind, new)
            changes[kind] = guard(kind, new, iocdata.load(kind))
            if not dry_run:
                _store(kind, new)
                etags[kind] = tags
        except Suspicious as exc:
            problems[kind] = f"rechazada por seguridad: {exc}"
        except UpdateError as exc:
            problems[kind] = str(exc)
            cut = cut or isinstance(exc, CutError)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            problems[kind] = f"formato inesperado ({str(exc)[:120]})"
        except OSError as exc:
            problems[kind] = f"no se pudo guardar ({exc.__class__.__name__})"
    state = "ok" if not problems else ("rejected" if any("seguridad" in p for p in problems.values()) else "offline")
    if not dry_run:
        try:
            write_json(iocdata.updated_dir() / "status.json",
                       {"checked_at": now, "checked": datetime.now().isoformat(timespec="seconds"), "state": state,
                        "problems": problems, "cut": cut, "build": BUILD, "etags": etags})
        except OSError:
            pass
        _sync_cache()
    return summary(state, changes, problems)


def summary(state: str, changes: dict, problems: dict | None = None) -> dict:
    """What a review tells the person about its indicators."""
    names = {"echap": "ECHAP (apps de vigilancia)", "mvt": "MVT (spyware)"}
    copies = {k: iocdata.load(k) for k in iocdata.KINDS}
    added, removed = (sum(c[k] for c in changes.values()) for k in ("added", "removed"))
    checked = _status().get("checked")
    oldest = min(c["copied"] for c in copies.values())
    if state == "disabled":
        text = "Actualización automática apagada (DROIDCLEAN_IOC_UPDATE=0)."
    elif problems:
        text = ("No se pudo actualizar " + "; ".join(f"{names[k]}: {v}" for k, v in problems.items() if k in names)
                + ". Se revisa con la última copia buena.")
    elif added or removed:
        text = f"Indicadores actualizados: {added} nuevos y {removed} retirados."
    else:
        text = "Indicadores al día."
    return {"state": state, "checked": checked, "new_indicators": added, "changes": changes, "problems": problems or {},
            "copies": {k: {"name": names[k], "date": c["copied"], "version": (c.get("commit") or "")[:12],
                           "indicators": len(iocdata.indicators_of(k, c))} for k, c in copies.items()},
            "text": f"{text} Copia más antigua en uso: {oldest}."}


def before_review() -> dict | None:
    """Called by the MCP server before every review tool. Whatever happens here, the review goes on."""
    try:
        return refresh()
    except Exception as exc:                                             # noqa: BLE001 - must never break a review
        return {"state": "offline", "new_indicators": 0, "text": f"No se pudo comprobar los indicadores ({type(exc).__name__})."}
