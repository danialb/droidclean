"""Read-only package listing (F-0.10, F-3.6)."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .adb import Adb, AdbError, InvalidArgument, check_package

SCOPES = {"all": "", "system": "-s", "third_party": "-3", "disabled": "-d", "enabled": "-e"}
SYSTEM_PREFIXES = ("/system/", "/product/", "/vendor/", "/system_ext/", "/apex/", "/odm/", "/oem/")


@dataclass
class Package:
    package: str
    installer: str
    path: str
    origin: str  # "system" | "user" | "unknown"

    def as_dict(self) -> dict:
        return asdict(self)


def _origin(path: str) -> str:
    if not path:
        return "unknown"
    if path.startswith(SYSTEM_PREFIXES):
        return "system"
    if path.startswith("/data/"):
        return "user"
    return "unknown"


_LINE = re.compile(r"^package:(?:(?P<path>/\S+?\.apk)=)?(?P<pkg>[A-Za-z][\w.]*)(?:\s+installer=(?P<inst>\S+))?")


def parse_list(text: str) -> list[Package]:
    out = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if m:
            path = m.group("path") or ""
            out.append(Package(m.group("pkg"), m.group("inst") or "", path, _origin(path)))
    return out


def list_packages(adb: Adb, scope: str = "all", user: int = 0, contains: str = "") -> list[Package]:
    """`pm list packages -f -i`, falling back to `cmd package list packages` (HyperOS 4 returns
    nothing from pm list; idea from android-ad-cleaner tool/run.py)."""
    if scope not in SCOPES:
        raise InvalidArgument(f"scope must be one of {sorted(SCOPES)}")
    if not isinstance(user, int) or user < 0:
        raise InvalidArgument("user must be a non-negative integer")
    flag = SCOPES[scope]
    args = f"-f -i {flag} --user {user}".replace("  ", " ")
    text = adb.pm(f"pm list packages {args}")
    if "package:" not in text:
        text = adb.pm(f"cmd package list packages {args}")
    pkgs = parse_list(text)
    if not pkgs and scope in ("all", "system"):
        # A phone always has system packages: empty means the read failed, not "none" (N-CYP-05).
        raise AdbError("the package list came back empty",
                       hint="Desbloquea el móvil y, en Xiaomi, activa «Depuración USB (ajustes de seguridad)».")
    if contains:
        needle = contains.lower()
        pkgs = [p for p in pkgs if needle in p.package.lower()]
    return sorted(pkgs, key=lambda p: p.package)


def package_dump(adb: Adb, package: str) -> str:
    check_package(package)
    return adb.shell(f"dumpsys package {package}")
