"""Build data/third_party/uad.json from Universal Android Debloater's list (P-03 answered 18 dic, D-27).

Source: ..\\universal-android-debloater\\resources\\assets\\uad_lists.json (0x192/universal-android-debloater,
GPL-3.0). droidclean is for personal/family use and is not published (D-25), so the list is used LOCALLY as
data, with attribution; it is a SECONDARY source: our catalog (data/packages.json) and the protections
(data/protected.json, live roles) always win. Read as JSON only; nothing of UAD is executed.

Since lote 10 (I-13) the maintained successor UAD-NG is merged on top (data/third_party/uad_ng_lists.json, raw copy): its
level and text win, except that an id once «Unsafe» stays «Unsafe». Run build_protected.py and build_packages.py first.

Per package: list (Aosp/Carrier/Google/Misc/Oem/Pending), removal level (Recommended/Advanced/Expert/Unsafe),
description (English, control characters removed, capped), dependencies, neededBy. Duplicated ids keep the
MOST CAUTIOUS level; invalid ids are dropped; protected packages are kept but marked (they stay BLOCKED).

Run:  .venv\\Scripts\\python -I tools\\build_uad.py
"""
from __future__ import annotations

import json
import re
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT.parent / "universal-android-debloater" / "resources" / "assets" / "uad_lists.json"
NG = ROOT / "data" / "third_party" / "uad_ng_lists.json"           # raw file of the maintained successor, copied by hand
NG_COMMIT, NG_DATE = "31e3dea4546c9b05eb975474d30ea7c88fd0b930", "2026-11-05"
OUT = ROOT / "data" / "third_party" / "uad.json"
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
LEVELS = ["Recommended", "Advanced", "Expert", "Unsafe"]          # increasing caution
LISTS = {"Aosp", "Carrier", "Google", "Misc", "Oem", "Pending"}

sys.path.insert(0, str(ROOT / "src"))
from droidclean.guards import protection_reason  # noqa: E402


def clean(text: str, limit: int = 600) -> str:
    out = "".join(" " if unicodedata.category(c).startswith("C") and c not in "\n" else c for c in str(text or ""))
    out = re.sub(r"[ \t]+", " ", out).strip()
    return out if len(out) <= limit else out[:limit] + " …"


def main() -> int:
    raw = json.loads(SRC.read_text(encoding="utf-8", errors="replace"))
    entries: dict[str, dict] = {}
    dropped = []
    for i in raw:
        pid = str(i.get("id", ""))
        level = i.get("removal")
        if not PACKAGE_RE.match(pid) or level not in LEVELS or i.get("list") not in LISTS:
            dropped.append(pid)
            continue
        row = {"package": pid, "list": i["list"], "removal": level, "description": clean(i.get("description")),
               "dependencies": sorted({d for d in i.get("dependencies") or [] if PACKAGE_RE.match(str(d))}),
               "needed_by": sorted({d for d in i.get("neededBy") or [] if PACKAGE_RE.match(str(d))})}
        old = entries.get(pid)
        if old:                                             # duplicate id: keep the most cautious level
            if LEVELS.index(level) > LEVELS.index(old["removal"]):
                old["removal"] = level
            old["dependencies"] = sorted(set(old["dependencies"]) | set(row["dependencies"]))
            old["needed_by"] = sorted(set(old["needed_by"]) | set(row["needed_by"]))
            continue
        entries[pid] = row
    old_ids, news, changed = set(entries), 0, 0
    for pid, i in json.loads(NG.read_text(encoding="utf-8")).items():
        pid, level = pid.strip(), i.get("removal")
        if not PACKAGE_RE.match(pid) or level not in LEVELS or i.get("list") not in LISTS:
            dropped.append(pid)
            continue
        old = entries.get(pid)
        if old and old["removal"] == "Unsafe":                # what was «never» once stays «never» (I-13)
            level = "Unsafe"
        news += pid not in old_ids
        changed += bool(old) and old["removal"] != level
        entries[pid] = {"package": pid, "list": i["list"], "removal": level, "description": clean(i.get("description")),
                        "dependencies": sorted({d for d in i.get("dependencies") or [] if PACKAGE_RE.match(str(d))}),
                        "needed_by": sorted({d for d in i.get("neededBy") or [] if PACKAGE_RE.match(str(d))}
                                            | set(old["needed_by"] if old else []))}
    print(f"UAD-NG: {news} nuevos, {changed} con otro nivel")
    for row in entries.values():
        why = protection_reason(row["package"])
        if why:
            row["protected"] = why
    data = {"version": 1, "source": "https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation "
                      f"(resources/assets/uad_lists.json, commit {NG_COMMIT[:12]}, {NG_DATE}) sobre "
                      "https://github.com/0x192/universal-android-debloater (2023)",
            "license": "GPL-3.0",
            "note": "Fuente SECUNDARIA: el catálogo propio y protected.json mandan. Descripciones en inglés, tal cual de UAD.",
            "entries": sorted(entries.values(), key=lambda r: r["package"]), "dropped": sorted(set(dropped))}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    prot = sum(1 for r in entries.values() if r.get("protected"))
    print(f"wrote {OUT.relative_to(ROOT)}: {len(entries)} packages ({prot} protected), {len(set(dropped))} dropped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
