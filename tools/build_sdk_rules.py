"""Build data/third_party/sdk_rules.json: which SDK (ads, analytics, push…) an APK carries (H-21, H-22).

Sources (Apache-2.0, downloaded BY HAND as repository zips on 18 dic 2026, read here as data only; their LICENSE
files are copied to data/third_party/licenses/):
- LibChecker-Rules (https://github.com/LibChecker/LibChecker-Rules): one JSON per native library (`native-libs/
  libX.so.json`) and per component class (`activities-libs/`, `services-libs/`, `receivers-libs/`,
  `providers-libs/`): label, team. Descriptions are not kept (mostly Chinese, long).
- Blocker general rules (https://github.com/lihenggui/blocker-general-rules, `rules/en/general.json`): 539 SDKs
  with company and `searchKeyword` = class-name prefixes. Regex rules are skipped (no regex from data, D-07 spirit).
Each SDK gets a category from its name (anuncios / analítica / push / otro) by keyword: a heuristic, shown as such.

Usage:  .venv\\Scripts\\python -I tools\\build_sdk_rules.py <LibChecker-Rules.zip> <blocker-general-rules.zip>
"""
from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "third_party" / "sdk_rules.json"
LIC = ROOT / "data" / "third_party" / "licenses"
CLASS_RE = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+$")
PREFIX_RE = re.compile(r"^[A-Za-z_$][\w$]*(\.[\w$]+)*\.?$")
LIB_RE = re.compile(r"^lib[\w.+\-]+\.so$")
ADS = re.compile(r"\bads?\b|advert|admob|applovin|mopub|ironsource|vungle|pangle|mintegral|inmobi|chartboost|unity ?ads|"
                 r"tapjoy|fyber|adcolony|startapp|appodeal|yandex mobile ads|gdt|广告", re.I)
ANALYTICS = re.compile(r"analytic|tracking|tracker|statistic|crash|appsflyer|adjust|branch|kochava|singular|umeng|"
                       r"mixpanel|amplitude|flurry|segment|sensors|growingio|talkingdata|bugly|sentry|统计", re.I)
PUSH = re.compile(r"\bpush\b|推送|messaging|notification", re.I)


def category(text: str) -> str:
    if ADS.search(text):
        return "anuncios"
    if ANALYTICS.search(text):
        return "analítica"
    if PUSH.search(text):
        return "push"
    return "otro"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    lc, bl = zipfile.ZipFile(argv[0]), zipfile.ZipFile(argv[1])
    native, components = {}, {}
    for name in lc.namelist():
        parts = name.split("/")
        if len(parts) != 3 or not parts[2].endswith(".json"):
            continue
        folder, key = parts[1], parts[2][:-5]
        try:
            d = json.loads(lc.read(name).decode("utf-8"))
        except ValueError:
            continue
        label, team = str(d.get("label", ""))[:80], str(d.get("team", ""))[:60]
        row = {"name": label, "company": team, "category": category(f"{label} {team} {d.get('description', '')[:300]}")}
        if folder == "native-libs" and LIB_RE.match(key):
            native[key] = row
        elif folder in ("activities-libs", "services-libs", "receivers-libs", "providers-libs") and CLASS_RE.match(key):
            components[key] = row
    prefixes = []
    rules_name = next(n for n in bl.namelist() if n.endswith("rules/en/general.json"))
    for r in json.loads(bl.read(rules_name).decode("utf-8")):
        if r.get("useRegexSearch"):
            continue
        name, company = str(r.get("name", ""))[:80], str(r.get("company") or "")[:60]
        cat = category(f"{name} {company} {str(r.get('description', ''))[:300]}")
        for kw in r.get("searchKeyword") or []:
            kw = str(kw).strip()
            if PREFIX_RE.match(kw) and "." in kw:
                prefixes.append({"prefix": kw, "name": name, "company": company, "category": cat,
                                 "safe_to_block": bool(r.get("safeToBlock"))})
    prefixes.sort(key=lambda x: -len(x["prefix"]))                  # longest prefix wins
    LIC.mkdir(parents=True, exist_ok=True)
    for z, label in ((lc, "LibChecker-Rules"), (bl, "blocker-general-rules")):
        lic = next(n for n in z.namelist() if n.count("/") == 1 and n.endswith("/LICENSE"))
        (LIC / f"{label}.LICENSE.txt").write_bytes(z.read(lic))
    data = {"version": 1, "downloaded": "2026-12-18",
            "sources": {"LibChecker-Rules": "https://github.com/LibChecker/LibChecker-Rules (Apache-2.0)",
                        "blocker-general-rules": "https://github.com/lihenggui/blocker-general-rules (Apache-2.0)"},
            "attribution": "SDK rules from LibChecker-Rules and Blocker general rules (Apache-2.0); categories are a "
                           "droidclean heuristic.",
            "native_libs": dict(sorted(native.items())), "components": dict(sorted(components.items())),
            "prefixes": prefixes}
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
    from collections import Counter
    print(f"wrote {OUT.relative_to(ROOT)}: {len(native)} native libs, {len(components)} components, {len(prefixes)} "
          f"class prefixes; categories {dict(Counter(p['category'] for p in prefixes))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
