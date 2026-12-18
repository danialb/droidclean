"""Malware/stalkerware indicators as data: strict parsers, checks and which copy to use (D-16, D-36; I-03, H-24).

Two copies of each feed (echap, mvt):
- SHIPPED with droidclean: data/ioc/<kind>.json (tools/build_ioc.py), the floor that always works offline;
- UPDATED before a review (updates.py): <state root>/ioc/<kind>.json, used only if it is valid and newer.
Everything here is pure parsing of text: anything unexpected raises ValueError instead of being guessed, and
nothing that was downloaded is ever executed. No network in this module (only updates.py has it).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .state import root

SHIPPED = Path(__file__).resolve().parents[2] / "data" / "ioc"
KINDS = ("echap", "mvt")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
SHA1_RE = re.compile(r"^[0-9A-F]{40}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HASH_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
ECHAP_FILES = ("ioc.yaml", "watchware.yaml")
# sha256.txt alone is enough (BTMOB, EagleMsgSpy); file_paths.txt only tells iPhone campaigns apart (_is_ios)
MVT_FILES = ("package_names.txt", "package_cert_hashes.txt", "sha256.txt", "file_paths.txt")


def _val(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    return text


def parse_yaml(text: str, name: str) -> list[dict]:
    """The small YAML subset ECHAP uses: a list of mappings with scalars, lists and one nested level (c2: domains:)."""
    entries: list[dict] = []
    entry = key = sub = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"\s+#.*$", "", raw).rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        where = f"{name}:{n}"
        if indent == 0 and body.startswith("- "):
            k, _, v = body[2:].partition(":")
            entry = {k.strip(): _val(v)}
            entries.append(entry)
            key = sub = None
        elif entry is None:
            raise ValueError(f"{where}: content before the first entry")
        elif indent == 2 and not body.startswith("- "):
            k, sep, v = body.partition(":")
            if not sep:
                raise ValueError(f"{where}: expected key")
            key, sub = k.strip(), None
            entry[key] = _val(v) if v.strip() else []
        elif body.startswith("- ") and indent in (2, 4) and isinstance(entry.get(key), list) and sub is None:
            entry[key].append(_val(body[2:]))
        elif indent == 4 and not body.startswith("- ") and key:
            k, sep, v = body.partition(":")
            if not sep or v.strip():
                raise ValueError(f"{where}: unexpected nested value")
            if entry[key] == []:
                entry[key] = {}
            if not isinstance(entry[key], dict):
                raise ValueError(f"{where}: mixed list and mapping under {key}")
            sub = k.strip()
            entry[key][sub] = []
        elif body.startswith("- ") and indent in (4, 6) and sub is not None:
            entry[key][sub].append(_val(body[2:]))
        else:
            raise ValueError(f"{where}: unsupported line: {raw[:80]!r}")
    return entries


def build_echap(texts: dict[str, str], version: str | None, copied: str) -> dict:
    out, dropped = [], []
    for fname in ECHAP_FILES:
        for e in parse_yaml(texts[fname], fname):
            if not isinstance(e.get("name"), str) or not e["name"]:
                raise ValueError(f"{fname}: entry without a name")
            names = e.get("packages", [])
            pk = [p for p in names if PACKAGE_RE.match(p)]
            dropped += [{"name": e["name"], "package": p} for p in names if not PACKAGE_RE.match(p)]
            certs = [c.strip().upper() for c in e.get("certificates", [])]
            bad = [c for c in certs if not SHA1_RE.match(c)]
            if bad:
                raise ValueError(f"{e['name']}: certificate not SHA-1 hex: {bad[:3]}")
            c2 = e.get("c2") if isinstance(e.get("c2"), dict) else {}
            out.append({"name": e["name"], "names": e.get("names", []), "type": e.get("type", fname.split(".")[0]),
                        "packages": pk, "cert_sha1": certs, "c2_domains": sorted(set(c2.get("domains", []))),
                        "certificate_organizations": e.get("certificate_organizations", []), "source": fname})
    return {"version": 1, "source": "https://github.com/AssoEchap/stalkerware-indicators", "commit": version,
            "copied": copied, "license": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)",
            "attribution": "Stalkerware indicators by Echap (echap.eu.org), CC BY 4.0. Converted to JSON; content unchanged.",
            "entries": out, "dropped_packages": dropped}


def _lines(text: str | None) -> list[str]:
    return [l.strip() for l in (text or "").splitlines() if l.strip() and not l.startswith("#")]


def _is_ios(files: dict[str, str]) -> bool:
    """An iPhone campaign (Coruna, DarkSword): no Android app data and file paths that only exist on iOS."""
    return (not files.get("package_names.txt") and not files.get("package_cert_hashes.txt")
            and any(l.startswith("/private/var/") for l in _lines(files.get("file_paths.txt"))))


def build_mvt(campaigns: dict[str, dict[str, str]], version: str | None, copied: str) -> dict:
    """campaigns: {folder name: {file name: text}}; folders without app indicators are skipped."""
    entries = []
    for name in sorted(campaigns):
        files = campaigns[name]
        if _is_ios(files):
            continue
        pk = [p for p in _lines(files.get("package_names.txt")) if PACKAGE_RE.match(p)]
        certs: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
        for h in _lines(files.get("package_cert_hashes.txt")):
            h = h.replace(":", "").upper()
            if re.fullmatch(r"[0-9A-F]+", h) and len(h) in HASH_BY_LEN:
                certs[HASH_BY_LEN[len(h)]].append(h)
        apk = [h.upper() for h in _lines(files.get("sha256.txt")) if re.fullmatch(r"[0-9a-fA-F]{64}", h)]
        if pk or apk or any(certs.values()):
            entries.append({"name": name, "type": "forense" if "cellebrite" in name.lower() else "spyware",
                            "packages": pk, "cert": certs, "apk_sha256": apk})
    return {"version": 1, "source": "https://github.com/mvt-project/mvt-indicators", "commit": version, "copied": copied,
            "license": "MIT (data/ioc/mvt/LICENSE)",
            "attribution": "Indicators from mvt-indicators (MVT project, MIT). Converted to JSON; content unchanged.",
            "entries": entries}


def check(kind: str, data) -> dict:
    """Shape check of a built copy; raises ValueError. A damaged updated copy is ignored, never trusted."""
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("entries"), list):
        raise ValueError(f"{kind}: formato no válido")
    if not data["entries"]:
        raise ValueError(f"{kind}: sin indicadores")
    if not DATE_RE.match(str(data.get("copied") or "")) or not isinstance(data.get("attribution"), str):
        raise ValueError(f"{kind}: falta la fecha o la atribución")
    lists = ("packages", "cert_sha1", "c2_domains") if kind == "echap" else ("packages", "apk_sha256")
    for e in data["entries"]:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not isinstance(e.get("type"), str):
            raise ValueError(f"{kind}: entrada no válida")
        for k in lists:
            if not isinstance(e.get(k), list) or not all(isinstance(x, str) for x in e[k]):
                raise ValueError(f"{kind}: lista {k} no válida en {e['name'][:40]!r}")
        if kind == "mvt" and not (isinstance(e.get("cert"), dict) and all(isinstance(v, list) for v in e["cert"].values())):
            raise ValueError("mvt: certificados no válidos")
    return data


def indicators_of(kind: str, data: dict) -> set[str]:
    """Every package name and hash of a copy (to compare two copies)."""
    out: set[str] = set()
    for e in data["entries"]:
        out |= set(e["packages"])
        out |= set(e["cert_sha1"]) if kind == "echap" else set(e["apk_sha256"]) | {h for v in e["cert"].values() for h in v}
    return out


def updated_dir() -> Path:
    return root() / "ioc"


def shipped(kind: str) -> dict:
    return json.loads((SHIPPED / f"{kind}.json").read_text(encoding="utf-8"))


def updated(kind: str) -> dict | None:
    """The copy updates.py wrote, or None if there is none or it is damaged."""
    path = updated_dir() / f"{kind}.json"
    try:
        return check(kind, json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def load(kind: str) -> dict:
    """The newest valid copy; a droidclean shipped later than the last update wins."""
    if kind not in KINDS:
        raise ValueError(kind)
    base, new = shipped(kind), updated(kind)
    return new if new and new["copied"] >= base["copied"] else base
