"""Command line interface (N-CYP-23 UTF-8 output; `viewer` = live viewer S-51). Only formatting lives here; the core
returns data. Run with the package on the path: `$env:PYTHONPATH='src'; python -m droidclean <command>`."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .adb import Adb, AdbError, adb_doctor, list_devices
from .device import probe
from .packages import SCOPES, list_packages
from .specs import specs


def _print(obj, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    elif isinstance(obj, list):
        for row in obj:
            print("  ".join(f"{k}={v}" for k, v in row.items()) if isinstance(row, dict) else row)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            print(f"{k}: {v}")
    else:
        print(obj)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # N-CYP-23
        except AttributeError:
            pass
    ap = argparse.ArgumentParser(prog="droidclean", description="Android cleanup over ADB (read-only in v0.1).")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-s", "--serial", help="device serial / model (see `devices`)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="adb path and version")
    sub.add_parser("devices", help="connected devices")
    sub.add_parser("probe", help="brand, model, ROM, Android version, users, roles")
    sub.add_parser("specs", help="full technical sheet (identifiers redacted)")
    p = sub.add_parser("packages", help="list packages")
    p.add_argument("--scope", choices=sorted(SCOPES), default="all")
    p.add_argument("--user", type=int, default=0)
    p.add_argument("--contains", default="")
    v = sub.add_parser("viewer", help="live viewer of what Claude does through the MCP (http://127.0.0.1:PORT)")
    v.add_argument("--port", type=int, default=8765)
    a = ap.parse_args(argv)
    if a.cmd == "viewer":                                   # S-51: runs until Ctrl+C, local only
        from .viewer import serve
        httpd = serve(a.port)
        print(f"Visor en vivo: http://127.0.0.1:{a.port}/  (solo este PC; Ctrl+C para cerrar)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    try:
        if a.cmd == "status":
            _print(adb_doctor(), a.json)
        elif a.cmd == "devices":
            _print([d.as_dict() for d in list_devices()], a.json)
        elif a.cmd == "probe":
            _print(probe(Adb.connect(a.serial)).as_dict(), a.json)
        elif a.cmd == "specs":
            _print(specs(Adb.connect(a.serial)), True)
        elif a.cmd == "packages":
            rows = list_packages(Adb.connect(a.serial), a.scope, a.user, a.contains)
            _print([r.as_dict() for r in rows], a.json)
        return 0
    except AdbError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if exc.hint:
            print(f"→ {exc.hint}", file=sys.stderr)
        return 2
