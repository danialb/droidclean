"""Per-device state on the PC, written atomically and read strictly (D-09, N-CYP-03).

Layout: ~/.droidclean/devices/<device_key>/{backups/, plans/, journal.json, screens/}
(override the root with DROIDCLEAN_HOME, used by tests). A corrupt file is never overwritten:
StateError tells the person to move it aside, not to delete it (cleanyourphone tools/adb.py
write_json/read_json/StateError, MIT; cleanyourdroid journal bug N-CYD-16).
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path


class StateError(RuntimeError):
    """A state file exists but cannot be trusted. Move it aside; never delete it."""


def root() -> Path:
    base = os.environ.get("DROIDCLEAN_HOME")
    return Path(base) if base else Path.home() / ".droidclean"


def device_dir(device_key: str) -> Path:
    if not device_key.startswith("sn-") or not all(c.isalnum() or c == "-" for c in device_key):
        raise StateError(f"bad device key {device_key!r}")
    d = root() / "devices" / device_key
    d.mkdir(parents=True, exist_ok=True)
    return d


def _replace(tmp: str, path: Path) -> None:
    """os.replace with a few retries: on Windows an antivirus or the indexer can hold the file for a moment (N-UAD-14)."""
    for wait in (0.05, 0.1, 0.2, 0.4, 0.8):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            time.sleep(wait)
    os.replace(tmp, path)


def write_json(path: Path, data) -> None:
    """Atomic write: temp file in the same folder + os.replace (a crash never leaves half a file)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        _replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: Path, default=None):
    """Strict read: missing -> default; unreadable/corrupt -> StateError (never silently reset)."""
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise StateError(f"{path} está dañado ({exc}). Apártalo (muévelo a otra carpeta), no lo borres, "
                         "y vuelve a intentarlo.") from exc
