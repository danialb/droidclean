"""The single place that runs adb (F-0.1…F-0.7, N-ADC-06, N-ADC-07, N-ADC-17, N-CYP-05; Wi-Fi host commands F-0.12;
every command also goes to the live viewer's log, S-51; forbidden commands are refused before running, D-23/F-8.3).

Rules (CLAUDE.md, "Reglas de código"):
- argument lists only, never a host shell; always a timeout; always ``-s <serial>``
- every package name goes through ``PACKAGE_RE``; every value placed in the phone's
  shell goes through ``shq()``
- raise typed ``AdbError`` subclasses, never print or exit

Pieces reimplemented from (see docs/FUNCIONES-A-REUTILIZAR.md, layer 0):
- find_adb / connection errors: android-cleanup scripts/adbtools.py (MIT)
- adb override by JSON list env var: idea from cleanyourdroid tools/adbkit.py
- device selection and shell quoting: idea from Android-Debug-Bridge-MCP src/core/adb.ts (MIT)
- PACKAGE_RE: cleanyourphone tools/adb.py (MIT)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TIMEOUT = 30.0

# Java package names: segments of letters/digits/underscore, first char a letter, 2+ segments.
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]%]+$")


class AdbError(RuntimeError):
    """Base error. ``hint`` is a short, plain-language fix for the person."""

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.hint = hint


class AdbNotFound(AdbError):
    pass


class DeviceNotReady(AdbError):
    pass


class AmbiguousDevice(AdbError):
    pass


class InvalidArgument(AdbError):
    pass


class ForbiddenCommand(InvalidArgument):
    """A command on the D-23 list (cmdclass.FORBIDDEN): never sent to the phone, whoever asks."""


class DeviceLost(DeviceNotReady):
    """The phone went away mid-session (N-ADC-07). Sticky: later calls fail at once with one reason."""


# Messages that really mean "the client lost the device" (only together with a non-zero exit code).
LOST_MARKERS = ("device offline", "no devices/emulators found", "not found", "device unauthorized",
                "closed", "protocol fault", "connection reset")
MIN_ADB_MINOR = 41  # Android Debug Bridge version 1.0.41+ (N-ADC-17)


def clean_text(text: str, limit: int | None = None) -> str:
    """Neutralise phone-supplied text before it reaches the agent: Unicode control/format chars
    (category C*, incl. bidi and zero-width) become spaces, except newlines and tabs; optional length cap.
    Defends against instructions smuggled in app labels or notification text
    (from cleanyourphone tools/upkeep.py:clean_text, MIT; N-CYP-11)."""
    import unicodedata
    out = []
    for ch in str(text):
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch).startswith("C"):
            out.append(" ")
        else:
            out.append(ch)
    s = "".join(out)
    if limit is not None and len(s) > limit:
        s = s[:limit] + " …[recortado]"
    return s


def check_package(name: str) -> str:
    if not isinstance(name, str) or not PACKAGE_RE.match(name):
        raise InvalidArgument(f"not a valid package name: {name!r}")
    return name


def shq(value: str) -> str:
    """POSIX single-quote a value for the phone's shell."""
    return "'" + str(value).replace("'", "'\\''") + "'"


def _adb_from_env() -> list[str] | None:
    raw = os.environ.get("DROIDCLEAN_ADB")
    if not raw:
        return None
    raw = raw.strip()
    if raw.startswith("["):
        value = json.loads(raw)
        if not (isinstance(value, list) and value and all(isinstance(v, str) for v in value)):
            raise AdbNotFound("DROIDCLEAN_ADB must be a JSON list of strings")
        return value
    return [raw]


def find_adb() -> list[str]:
    """Return the adb command as a list (a list so tests can inject ``[python, fake_adb.py]``)."""
    env = _adb_from_env()
    if env:
        return env
    if os.environ.get("ADB") and Path(os.environ["ADB"]).is_file():
        return [os.environ["ADB"]]
    found = shutil.which("adb")
    if found:
        return [found]
    home = Path.home()
    exe = "adb.exe" if os.name == "nt" else "adb"
    candidates = [
        Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local")) / "Android/Sdk/platform-tools",
        Path("C:/platform-tools"),
        Path("C:/Android/platform-tools"),
        home / "platform-tools",
        home / "Downloads/platform-tools",
        home / "Library/Android/sdk/platform-tools",
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
    ]
    for folder in candidates:
        if (folder / exe).is_file():
            return [str(folder / exe)]
    raise AdbNotFound(
        "adb not found",
        hint="Instala Android platform-tools (winget install Google.PlatformTools) "
             "o pon en la variable ADB la ruta completa de adb.",
    )


@dataclass
class Result:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass
class DeviceEntry:
    serial: str
    state: str
    props: dict[str, str] = field(default_factory=dict)  # model, product, device, transport_id

    def as_dict(self) -> dict:
        return {"serial": self.serial, "state": self.state, **self.props}


def _run(cmd: list[str], timeout: float) -> subprocess.CompletedProcess:
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    import time as _time
    from . import eventlog                    # live viewer log (S-51): masked, on the PC only
    from .cmdclass import forbidden
    why = forbidden(" ".join(str(a) for a in cmd[1:]))      # last line of defence (D-23, F-8.3)
    if why:
        eventlog.command(cmd, -2, 0.0)
        raise ForbiddenCommand(f"comando prohibido, no se envía: {why}",
                               hint="droidclean nunca hace esto; no hay forma de saltárselo.")
    t0 = _time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False, **kwargs)
    except FileNotFoundError as exc:
        raise AdbNotFound(f"cannot run adb: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        eventlog.command(cmd, -1, (_time.perf_counter() - t0) * 1000)
        raise DeviceNotReady(f"adb timed out after {timeout}s: {' '.join(cmd[-3:])}",
                             hint="Revisa el cable y que el móvil esté desbloqueado.") from exc
    eventlog.command(cmd, proc.returncode, (_time.perf_counter() - t0) * 1000, len(proc.stdout or b""))
    return proc


def _text(data: bytes) -> str:
    return (data or b"").decode("utf-8", errors="replace").replace("\r\n", "\n")


def adb_version(adb: list[str] | None = None) -> str:
    adb = adb or find_adb()
    proc = _run(adb + ["version"], 15)
    return _text(proc.stdout).splitlines()[0] if proc.stdout else _text(proc.stderr).strip()


def adb_doctor(adb: list[str] | None = None) -> dict:
    """adb health (N-ADC-17): version >= 1.0.41, installed path, server started by another adb."""
    adb = adb or find_adb()
    out = _text(_run(adb + ["version"], 15).stdout)
    m = re.search(r"Android Debug Bridge version 1\.0\.(\d+)", out)
    minor = int(m.group(1)) if m else None
    installed = re.search(r"Installed as (.+)", out)
    start = _run(adb + ["start-server"], 30)
    start_text = _text(start.stdout) + _text(start.stderr)
    warnings = []
    if minor is None:
        warnings.append("No se pudo leer la versión de adb.")
    elif minor < MIN_ADB_MINOR:
        warnings.append(f"adb 1.0.{minor} es antiguo: instala platform-tools reciente (1.0.{MIN_ADB_MINOR}+).")
    if "doesn't match" in start_text or "killing" in start_text:
        warnings.append("Había un servidor adb de otra versión (suites de móvil, emuladores…). "
                        "Cierra esos programas si la conexión se corta.")
    return {"adb": " ".join(adb), "version_line": out.splitlines()[0] if out else "", "minor": minor,
            "installed_as": installed.group(1).strip() if installed else None, "ok": not warnings, "warnings": warnings}


# ---- host-side commands for Wi-Fi debugging (F-0.12; cleanyourphone tools/connect.py, MIT) ------------------------

HOST_COMMANDS = {"pair", "connect", "disconnect", "mdns"}
ADDRESS_RE = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:]+(?:%[\w.]+)?\]):\d{2,5}$")
_PLATFORM_RE = re.compile(r"^Version\s+(\d+)\.(\d+)\.(\d+)", re.M)


def platform_tools_version(adb: list[str] | None = None) -> tuple[int, int, int] | None:
    """Platform-Tools version from the `Version X.Y.Z-…` line of `adb version` (pairing needs 31.0.0+)."""
    adb = adb or find_adb()
    m = _PLATFORM_RE.search(_text(_run(adb + ["version"], 15).stdout))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def host_run(args: list[str], timeout: float = 30, adb: list[str] | None = None) -> Result:
    """adb commands that act on the PC's adb server, not on one phone: pair / connect / disconnect / mdns.
    Every argument is validated (addresses, 6-digit codes, generated pairing passwords). The output is returned
    to the caller, which must never show a pairing secret to the model."""
    adb = adb or find_adb()
    if not args or args[0] not in HOST_COMMANDS:
        raise InvalidArgument(f"host command not allowed: {args[:1]}")
    cmd = args[0]
    rest = list(args[1:])
    if cmd == "mdns" and rest not in (["services"], ["check"]):
        raise InvalidArgument("mdns: only `services` or `check`")
    if cmd in ("connect", "disconnect") and (len(rest) != 1 or not ADDRESS_RE.match(rest[0])):
        raise InvalidArgument("connect/disconnect need one IP:port")
    if cmd == "pair" and (len(rest) != 2 or not ADDRESS_RE.match(rest[0]) or not re.fullmatch(r"[A-Za-z0-9]{6,32}", rest[1])):
        raise InvalidArgument("pair needs IP:port and a code")
    proc = _run(adb + [cmd, *rest], timeout)
    return Result(adb + [cmd, rest[0] if rest else ""], proc.returncode, _text(proc.stdout), _text(proc.stderr))


def list_devices(adb: list[str] | None = None) -> list[DeviceEntry]:
    """Parse ``adb devices -l``."""
    adb = adb or find_adb()
    proc = _run(adb + ["devices", "-l"], 15)
    out = []
    for line in _text(proc.stdout).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2 or line.startswith("*"):
            continue
        props = {}
        for token in parts[2:]:
            key, sep, value = token.partition(":")
            if sep:
                props[key] = value
        out.append(DeviceEntry(parts[0], parts[1], props))
    return out


_STATE_HINTS = {
    "unauthorized": "Desbloquea el móvil y pulsa «Permitir» en «¿Permitir depuración USB?».",
    "offline": "Cable o puerto con fallos: prueba otro cable de datos, directo al PC.",
    "no permissions": "Linux: faltan las reglas udev de adb; desenchufa y vuelve a enchufar.",
    "recovery": "El móvil está en recovery; reinícialo a Android.",
    "sideload": "El móvil está en modo sideload.",
    "bootloader": "El móvil está en modo bootloader (fastboot), no en Android.",
}


def select_device(query: str | None = None, devices: list[DeviceEntry] | None = None) -> DeviceEntry:
    """Pick one device: exact serial, case-insensitive serial, transport_id, serial prefix,
    then model/product/device name. With no query: the only device in state ``device``."""
    devices = list_devices() if devices is None else devices
    if not query:
        query = os.environ.get("ANDROID_SERIAL") or None
    if query:
        q = query.strip()
        tiers = [
            [d for d in devices if d.serial == q],
            [d for d in devices if d.serial.lower() == q.lower()],
            [d for d in devices if d.props.get("transport_id") == q],
            [d for d in devices if d.serial.lower().startswith(q.lower())],
            [d for d in devices if q.lower() in {d.props.get(k, "").lower() for k in ("model", "product", "device")}],
        ]
        for matches in tiers:
            if len(matches) == 1:
                chosen = matches[0]
                break
            if len(matches) > 1:
                raise AmbiguousDevice(f"{len(matches)} devices match {q!r}: "
                                      + ", ".join(d.serial for d in matches))
        else:
            raise DeviceNotReady(f"no device matches {q!r}",
                                 hint="Mira la lista de dispositivos y usa su número de serie.")
    else:
        ready = [d for d in devices if d.state == "device"]
        if len(ready) == 1:
            chosen = ready[0]
        elif not ready:
            if devices:
                d = devices[0]
                raise DeviceNotReady(f"device {d.serial} is {d.state}", hint=_STATE_HINTS.get(d.state, ""))
            raise DeviceNotReady("no device connected",
                                 hint="Activa la depuración USB y usa un cable de datos.")
        else:
            raise AmbiguousDevice("more than one device connected: " + ", ".join(d.serial for d in ready),
                                  hint="Indica qué móvil (número de serie).")
    if chosen.state != "device":
        raise DeviceNotReady(f"device {chosen.serial} is {chosen.state}", hint=_STATE_HINTS.get(chosen.state, ""))
    return chosen


class Adb:
    """adb bound to one device serial."""

    def __init__(self, serial: str, adb: list[str] | None = None, timeout: float = DEFAULT_TIMEOUT):
        if not SERIAL_RE.match(serial or ""):
            raise InvalidArgument(f"not a valid serial: {serial!r}")
        self.serial = serial
        self.adb = adb or find_adb()
        self.timeout = timeout
        self.lost: str | None = None  # sticky DeviceLost reason

    @classmethod
    def connect(cls, query: str | None = None) -> "Adb":
        adb = find_adb()
        return cls(select_device(query, list_devices(adb)).serial, adb)

    def _is_lost(self, res: Result) -> bool:
        err = res.stderr.lower()
        return res.returncode != 0 and any(m in err for m in LOST_MARKERS) and "adb:" in err or (
            res.returncode != 0 and err.startswith("error: device"))

    def _state(self) -> str:
        proc = _run(self.adb + ["-s", self.serial, "get-state"], 15)
        return _text(proc.stdout).strip()

    def run(self, *args: str, timeout: float | None = None) -> Result:
        """Run adb against this phone. Lost = non-zero exit + a lost-device message (a timeout is
        'unknown', not lost). One retry after wait-for-device, then DeviceLost is sticky (N-ADC-07)."""
        if self.lost:
            raise DeviceLost(self.lost, hint="Reconecta el móvil y vuelve a empezar la sesión.")
        cmd = self.adb + ["-s", self.serial] + [str(a) for a in args]
        proc = _run(cmd, timeout or self.timeout)
        res = Result(cmd, proc.returncode, _text(proc.stdout), _text(proc.stderr))
        if self._is_lost(res):
            try:
                _run(self.adb + ["-s", self.serial, "wait-for-device"], 20)
            except AdbError:
                pass
            if self._state() == "device":
                proc = _run(cmd, timeout or self.timeout)
                res = Result(cmd, proc.returncode, _text(proc.stdout), _text(proc.stderr))
            if self._is_lost(res) or self._state() != "device":
                self.lost = f"device {self.serial} lost: {res.stderr.strip()[:200]}"
                raise DeviceLost(self.lost, hint=_STATE_HINTS["offline"])
        return res

    def raw(self, *args: str, timeout: float | None = None) -> bytes:
        cmd = self.adb + ["-s", self.serial] + [str(a) for a in args]
        proc = _run(cmd, timeout or self.timeout)
        if proc.returncode != 0:
            raise AdbError(_text(proc.stderr).strip() or f"adb exited {proc.returncode}")
        return proc.stdout

    def shell(self, command: str, timeout: float | None = None) -> str:
        """Run one command string in the phone's shell. Callers must build it with shq()/check_package()."""
        res = self.run("shell", command, timeout=timeout)
        err = res.stderr.strip()
        if res.returncode != 0 and err and "unauthorized" in err:
            raise DeviceNotReady(err, hint=_STATE_HINTS["unauthorized"])
        return res.stdout

    def pm(self, command: str, timeout: float | None = None) -> str:
        """`pm`/`cmd package` read with "error or empty is not none" (N-CYP-05): a failure raises."""
        res = self.run("shell", command, timeout=timeout)
        text = (res.stdout + "\n" + res.stderr).strip()
        low = text.lower()
        if res.returncode != 0 or low.startswith(("error", "failure")) or "exception" in low or "permission denial" in low:
            raise AdbError(f"package manager failed: {text[:300]}",
                           hint="En Xiaomi activa también «Depuración USB (ajustes de seguridad)».")
        return res.stdout

    def getprop(self, key: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._\-]+", key):
            raise InvalidArgument(f"bad property name: {key!r}")
        return self.shell(f"getprop {key}").strip()
