"""Live viewer (S-51): a local web page that shows, while Claude works through the MCP, every tool call, every
adb command (read / write), the phone screen redrawn from the last read, the current plan, the undo journal, the
bisect, the fake-✕ traps and the last findings of each tool. Updated every second.

Safety:
- listens on 127.0.0.1 only (never 0.0.0.0) and checks the Host header (no DNS rebinding); read-only: it has no
  endpoint that changes anything on the phone or on the PC;
- serves only its own static files and screenshots from the droidclean state folder (name validated);
- strict Content-Security-Policy (no inline script, no external resources); everything that came from the phone
  is inserted as text (textContent), never as HTML;
- the data is the event log (eventlog.py), already redacted when it was written.
Run:  python -m droidclean viewer [--port 8765]    or the MCP tool viewer_start.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import eventlog
from .state import root

STATIC = Path(__file__).resolve().parent / "viewer_static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SCREEN_RE = re.compile(r"^/api/screen/(sn-[0-9a-f]{16})/(screen-\d{8}-\d{6}\.png)$")
_servers: dict[int, ThreadingHTTPServer] = {}


def _newest(d: Path, pattern: str):
    files = sorted(d.glob(pattern), key=lambda f: f.stat().st_mtime) if d.is_dir() else []
    return files[-1] if files else None


def _read(p: Path, default=None):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def state() -> dict:
    """Snapshot of the PC-side state of the most recently used phone."""
    from .journal import describe_undo
    base = root() / "devices"
    devs = [d for d in base.iterdir() if d.is_dir() and d.name.startswith("sn-")] if base.is_dir() else []
    if not devs:
        return {"device": None}
    dev = max(devs, key=lambda d: max([f.stat().st_mtime for f in d.rglob("*") if f.is_file()] or [0]))
    j = _read(dev / "journal.json", {"entries": []}) or {"entries": []}
    entries = []
    for e in j.get("entries", [])[-150:]:
        try:
            undo = describe_undo(e)
        except (ValueError, KeyError):
            undo = "?"
        entries.append({"id": e["id"], "ts": e.get("ts"), "plan": e.get("plan_id"), "action": e["action"],
                        "what": e.get("package") or e.get("target"), "target": e.get("target"), "user": e.get("user"),
                        "state": e["state"], "detail": e.get("detail", ""), "undo": undo})
    plan_file = _newest(dev / "plans", "p-*.json")
    plan = _read(plan_file) if plan_file else None
    if plan:
        plan = {"plan_id": plan["plan_id"], "kind": plan.get("kind", "packages"), "created": plan.get("created"),
                "expires": plan.get("expires"), "counts": plan.get("counts"), "profile": plan.get("profile"),
                "rows": [{"id": r.get("row") or r.get("package"), "status": r.get("status"),
                          "title": r.get("title") or r.get("name") or r.get("package"), "reason": r.get("reason", ""),
                          "breaks": r.get("breaks", "") if isinstance(r.get("breaks"), str) else ""}
                         for r in plan.get("rows", [])][:200]}
    shot = _newest(dev / "screens", "screen-*.png")
    backups = sorted((dev / "backups").glob("*.json")) if (dev / "backups").is_dir() else []
    return {"device": dev.name, "journal": entries,
            "journal_counts": {s: sum(1 for e in j.get("entries", []) if e["state"] == s)
                               for s in ("applied", "reverted", "failed", "revert_failed", "skipped", "pending")},
            "plan": plan, "bisect": _read(dev / "bisect.json"), "ad_traps": _read(dev / "ad_traps.json", {}),
            "required": _read(dev / "system_required.json", {}),
            "screenshot": f"/api/screen/{dev.name}/{shot.name}" if shot else None,
            "backups": {"count": len(backups), "newest": backups[-1].name[:15] if backups else None}}


class Handler(BaseHTTPRequestHandler):
    server_version = "droidclean-viewer"

    def log_message(self, *a):                          # quiet: the viewer must not spam the MCP stdio
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj) -> None:
        self._send(200, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:                           # noqa: N802 (http.server API)
        port = self.server.server_address[1]
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            self._send(403, b"forbidden", "text/plain")       # DNS rebinding: only our own address
            return
        url = urlparse(self.path)
        if url.path in FILES:
            name, ctype = FILES[url.path]
            self._send(200, (STATIC / name).read_bytes(), ctype)
        elif url.path == "/api/events":
            q = parse_qs(url.query)
            try:
                off = max(int(q.get("offset", ["0"])[0]), 0)
            except ValueError:
                off = 0
            events, new = eventlog.read(off, 800)
            self._json({"events": events, "offset": new})
        elif url.path == "/api/state":
            self._json(state())
        else:
            m = SCREEN_RE.match(url.path)
            f = root() / "devices" / m.group(1) / "screens" / m.group(2) if m else None
            if f is not None and f.is_file():
                self._send(200, f.read_bytes(), "image/png")
            else:
                self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:                          # noqa: N802
        self._send(405, b"read-only", "text/plain")


def serve(port: int = 8765) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    httpd.daemon_threads = True
    return httpd


def start_background(port: int = 8765) -> dict:
    """Start (once) in a thread of the current process, e.g. the MCP server."""
    port = int(port)
    if not 1024 <= port <= 65535:
        return {"error": "puerto entre 1024 y 65535"}
    if port not in _servers:
        try:
            httpd = serve(port)
        except OSError as exc:
            return {"error": f"no se pudo abrir el puerto {port}: {exc}", "hint": "Prueba otro puerto (port=8766)."}
        threading.Thread(target=httpd.serve_forever, name="droidclean-viewer", daemon=True).start()
        _servers[port] = httpd
    return {"url": f"http://127.0.0.1:{port}/", "log": str(eventlog.path()),
            "note": "Solo se ve desde este PC. Ábrela en el navegador; se actualiza sola cada segundo."}
