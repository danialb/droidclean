"""Build data/profiles.json from cleanyourphone's device profiles (F-1.13; MIT, copied with attribution).

Reads only JSON (no code is run). Each profile: brand, model, fingerprint regex, how it was verified
(`device` = tested on a phone, `documented` = from a firmware dump, `reference`), and lists `disable` / `ask` /
`never`. Validation (cleanyourphone tools/profiles.py validate_profile idea, N-CYP-10): a fingerprint regex must
compile and must NOT match the empty string (a failed probe would match every phone); `never` is deduplicated;
packages must be valid names.

Usage:  .venv\\Scripts\\python -I tools\\build_profiles.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT.parent / "cleanyourphone jparedesDS" / "profiles"
OUT = ROOT / "data" / "profiles.json"
PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")


def clean_changes(rows, keys=("package", "why", "breaks")):
    out, seen = [], set()
    for r in rows or []:
        pkg = r.get("package", "")
        if not PKG.match(pkg) or pkg in seen:
            continue
        seen.add(pkg)
        out.append({k: str(r.get(k, ""))[:300] for k in keys if k in r or k == "package"})
    return out


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    profiles, skipped = [], []
    for f in sorted(SRC.glob("*/*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        rx = d.get("fingerprint_regex", "")
        try:
            ok = bool(rx) and re.compile(rx).search("") is None
        except re.error:
            ok = False
        if not ok and not d.get("generic"):
            skipped.append(f"{f.parent.name}/{f.name}: huella vacía o que encaja con todo")
            continue
        profiles.append({
            "id": d["id"], "brand": d["brand"], "model": d["model"], "marketing_name": d.get("marketing_name", ""),
            "codename": d.get("codename", ""), "android": d.get("android", []), "fingerprint_regex": rx,
            "generic": bool(d.get("generic")), "verification": d.get("verification", "documented"),
            "auto_apply": bool(d.get("auto_apply", False)), "tested": d.get("tested", []),
            "disable": clean_changes(d.get("disable")), "ask": clean_changes(d.get("ask")),
            "never": clean_changes(d.get("never"), ("package", "why")), "notes": str(d.get("notes", ""))[:600],
            "sources": [{"title": s.get("title", ""), "url": s.get("url", "")} for s in d.get("sources", [])][:4],
            "file": f"{f.parent.name}/{f.name}"})
    data = {"version": 1, "source": "cleanyourphone (jparedesDS) profiles/, MIT — copied with attribution (NOTICE.md)",
            "count": len(profiles), "skipped": skipped, "profiles": profiles}
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(profiles)} perfiles, {len(skipped)} descartados")
    for s in skipped:
        print("  descartado:", s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
