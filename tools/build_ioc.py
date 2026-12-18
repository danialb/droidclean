"""Build the indicator files SHIPPED with droidclean: data/ioc/echap.json and data/ioc/mvt.json (D-16, I-03, H-24).

- ECHAP stalkerware-indicators (CC BY 4.0, attribution required), pinned to one commit, in
  data/ioc/echap/{ioc.yaml,watchware.yaml};
- mvt-indicators (MIT, LICENSE kept) in data/ioc/mvt/<campaign>/{package_names,package_cert_hashes,sha256}.txt:
  spyware that is an APP, plus the Cellebrite agent. BTMOB and EagleMsgSpy (APK hashes only) added on 18 dic (D-36).
Offline: it only reads those files, with the strict parsers of src/droidclean/iocdata.py (anything unexpected
stops the build). The copies refreshed before each review live in ~/.droidclean/ioc (src/droidclean/updates.py).

Run:  .venv\\Scripts\\python -I tools\\build_ioc.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from droidclean import iocdata  # noqa: E402

IOC = ROOT / "data" / "ioc"
COMMIT = "426156175adc84af7fbdd41486c046f9ecb40436"   # ECHAP master, 2026-10-20 (copied 2026-12-17)


def build(kind: str) -> dict:
    if kind == "echap":
        texts = {f: (IOC / "echap" / f).read_text(encoding="utf-8") for f in iocdata.ECHAP_FILES}
        return iocdata.build_echap(texts, COMMIT, "2026-12-17")
    camps = {d.name: {f: (d / f).read_text(encoding="utf-8") for f in iocdata.MVT_FILES if (d / f).is_file()}
             for d in (IOC / "mvt").iterdir() if d.is_dir()}
    return iocdata.build_mvt(camps, None, "2026-12-18")


def main() -> int:
    for kind in iocdata.KINDS:
        data = iocdata.check(kind, build(kind))
        (IOC / f"{kind}.json").write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"wrote data/ioc/{kind}.json: {len(data['entries'])} entries, "
              f"{len(iocdata.indicators_of(kind, data))} indicators, copied {data['copied']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
