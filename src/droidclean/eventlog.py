"""Event log for the live viewer (S-51): every MCP tool call, every adb command and the last screen read, as
JSON lines in <state>/viewer/events.jsonl, ON THIS PC ONLY (nothing is sent anywhere, D-06).

Privacy, applied BEFORE writing (same spirit as the reports, N-CYP-12/13):
- pairing passwords/codes and typed text are never written (`pair` arguments, `code`, `password`, `text`);
- the phone's serial is shortened to its last 3 characters; IPv4/MAC/IMEI and `serial=` lines go through
  specs.redact;
- results are truncated (4 KB per event); notification texts are never read by droidclean in the first place
  (rule 13), banking screens are refused before reading (ui.BankingScreen).
The file is capped (5 MB, one old copy kept). DROIDCLEAN_VIEWER_LOG=0 switches the log off.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path

MAX_BYTES = 5_000_000
MAX_EVENT = 4000
SECRET_KEYS = {"code", "password", "text", "secret", "pin"}
_lock = threading.Lock()
_seq = [0]


def enabled() -> bool:
    return os.environ.get("DROIDCLEAN_VIEWER_LOG", "1") != "0"


def path() -> Path:
    from .state import root
    d = root() / "viewer"
    d.mkdir(parents=True, exist_ok=True)
    return d / "events.jsonl"


def _redact(text: str) -> str:
    from .specs import redact
    return redact(text)


def _short_serial(s: str) -> str:
    return "…" + s[-3:] if s and len(s) > 3 else s


VERBS = {"shell", "exec-out", "pair", "connect", "disconnect", "mdns", "devices", "version", "start-server", "pull",
         "install-multiple", "reboot", "get-state", "wait-for-device", "bugreport"}


def mask_argv(argv: list[str]) -> list[str]:
    """adb argv without the adb executable, with the serial shortened and pairing secrets / typed text hidden."""
    out = [str(a) for a in argv]
    start = next((k for k, a in enumerate(out) if a == "-s" or a in VERBS), len(out))
    out = out[start:]
    if len(out) >= 2 and out[0] == "-s":
        out[1] = _short_serial(out[1])
    if "pair" in out:
        i = out.index("pair")
        out = out[: i + 2] + ["•••"] * len(out[i + 2:])
    for k in range(len(out) - 2):
        if out[k] == "input" and out[k + 1] == "text":
            out[k + 2:] = ["•••"]
            break
    return out


def _clean(value, depth: int = 0, secrets_: bool = False):
    """Redacted copy. `secrets_`=True (tool ARGUMENTS) also hides values of keys like code/password/text."""
    if depth > 6:
        return "…"
    if isinstance(value, dict):
        return {k: ("•••" if secrets_ and k.lower() in SECRET_KEYS else _clean(v, depth + 1, secrets_))
                for k, v in list(value.items())[:60]}
    if isinstance(value, (list, tuple)):
        return [_clean(v, depth + 1, secrets_) for v in list(value)[:60]]
    if isinstance(value, str):
        return _redact(value[:600])
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _redact(str(value)[:200])


def _shrink(value, depth: int = 0):
    """Keep the shape (so the viewer can still summarise it): lists cut to 5 items, long strings to 160."""
    if isinstance(value, dict):
        return {k: _shrink(v, depth + 1) for k, v in list(value.items())[:25]} if depth < 4 else "…"
    if isinstance(value, list):
        return [_shrink(v, depth + 1) for v in value[:5]] + ([f"… y {len(value) - 5} más"] if len(value) > 5 else [])
    if isinstance(value, str) and len(value) > 160:
        return value[:160] + "…"
    return value


def _write(ev: dict) -> None:
    if not enabled():
        return
    with _lock:
        _seq[0] += 1
        ev = {"ts": datetime.now().isoformat(timespec="milliseconds"), "pid": os.getpid(), "n": _seq[0], **ev}
        line = json.dumps(ev, ensure_ascii=False)
        if len(line) > MAX_EVENT:
            ev["result"] = _shrink(ev.get("result"))
            ev["truncated"] = True
            line = json.dumps(ev, ensure_ascii=False)
            if len(line) > MAX_EVENT * 3:
                ev["result"] = {"preview": json.dumps(ev["result"], ensure_ascii=False)[:MAX_EVENT]}
                line = json.dumps(ev, ensure_ascii=False)
        try:
            p = path()
            if p.exists() and p.stat().st_size > MAX_BYTES:
                p.replace(p.with_suffix(".1.jsonl"))
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass                                       # the log must never break the tool


def tool(name: str, risk: str, args: dict, result, ms: float, error: str | None = None) -> None:
    if isinstance(result, dict):
        result = {k: v for k, v in result.items() if k.lower() not in ("password", "secret")}
    _write({"kind": "tool", "tool": name, "risk": risk, "args": _clean(args, secrets_=True), "ms": round(ms),
            "result": _clean(result), "error": _redact(error) if error else None})


def command(argv: list[str], rc: int, ms: float, out_len: int = 0) -> None:
    from .cmdclass import kind
    shown = mask_argv(argv)
    text = _redact(" ".join(shown))[:400]
    phone = " ".join(shown[shown.index("shell") + 1:]) if "shell" in shown else text
    _write({"kind": "adb", "cmd": text, "rw": kind(phone), "rc": rc, "ms": round(ms), "bytes": out_len})


def screen(nodes: list[dict], foreground: dict | None, width: int = 0, height: int = 0, image: str | None = None) -> None:
    """Compact copy of the last screen read, to draw it in the viewer (text, class, bounds, state)."""
    from .ui import mask_codes                    # one-time codes never reach the viewer (N-MCP-04/05, lote 9)
    keep = [{"t": mask_codes(_redact(n.get("text") or n.get("desc") or ""))[:80], "c": n.get("class", ""), "b": n.get("bounds"),
             "k": bool(n.get("checkable")), "on": bool(n.get("checked")), "cl": bool(n.get("clickable")),
             "en": n.get("enabled", True), "pw": bool(n.get("password"))}
            for n in nodes if n.get("visible", True)][:220]
    _write({"kind": "screen", "nodes": keep, "foreground": _clean(foreground or {}), "w": width, "h": height,
            "image": image})


def image(p) -> None:
    """A screenshot was saved on the PC (the viewer shows the newest one)."""
    _write({"kind": "image", "file": Path(p).name, "device": Path(p).parent.parent.name})


class Timer:
    def __enter__(self):
        self.t = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.ms = (time.perf_counter() - self.t) * 1000
        return False


def read(offset: int = 0, limit: int = 500) -> tuple[list[dict], int]:
    """Events after byte `offset` (the viewer polls with the returned offset). A rotated file restarts at 0."""
    p = path()
    if not p.exists():
        return [], 0
    size = p.stat().st_size
    if offset > size:
        offset = 0
    out = []
    with open(p, "rb") as fh:
        fh.seek(offset)
        for raw in fh:
            if not raw.endswith(b"\n"):
                break                                  # a line still being written
            offset += len(raw)
            try:
                out.append(json.loads(raw.decode("utf-8")))
            except ValueError:
                continue
            if len(out) >= limit:
                break
    return out, offset
