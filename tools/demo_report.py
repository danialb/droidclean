"""Demo of the report (F-6.x, D-22, D-34) with the fake phone: no real phone, no network, nothing in ~/.droidclean.

Usage (from droidclean\\):
  .venv\\Scripts\\python -I tools\\demo_report.py                 phone in the worst state (FAKE_ADB_CRITICAL=1)
  .venv\\Scripts\\python -I tools\\demo_report.py --normal        ordinary phone
  .venv\\Scripts\\python -I tools\\demo_report.py --open          also open both PDFs
Writes hoja-cliente.pdf (1 page) and informe-completo.pdf to %TEMP%\\droidclean-demo\\ (replaced on every run).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(tempfile.gettempdir()) / "droidclean-demo"


def main(argv: list[str]) -> int:
    if set(argv) - {"--normal", "--open"}:
        print(__doc__)
        return 2
    work = Path(tempfile.mkdtemp(prefix="dc-demo-"))
    os.environ.update(DROIDCLEAN_ADB=json.dumps([sys.executable, "-I", str(ROOT / "tests" / "fake_adb.py")]),
                      FAKE_ADB_STATEFILE=str(work / "phone.json"), DROIDCLEAN_HOME=str(work / "home"), FAKE_ADB_SDK="34",
                      FAKE_ADB_CRITICAL="0" if "--normal" in argv else "1", DROIDCLEAN_VIEWER_LOG="0",
                      DROIDCLEAN_IOC_UPDATE="0",
                      FAKE_ADB_EXTRA_PKGS=json.dumps(["com.google.android.gms", "com.game.fun", "com.android.chrome"]))
    sys.path.insert(0, str(ROOT / "src"))
    from droidclean.adb import Adb
    from droidclean.report import build
    try:
        r = build(Adb.connect(), title="Informe de demostración (móvil simulado)")
        OUT.mkdir(exist_ok=True)
        made = []
        for name in ("hoja-cliente.pdf", "informe-completo.pdf"):
            src = Path(r["folder"]) / name
            if src.is_file():
                shutil.copy2(src, OUT / name)
                made.append(OUT / name)
                print(f"{OUT / name}  ({r['pdf'][name].get('pages', '?')} páginas)")
        if not made:
            print("No hay Chrome ni Edge para imprimir el PDF.")
            return 1
        if "--open" in argv and os.name == "nt":
            for f in made:
                os.startfile(f)                                   # noqa: S606 - our own PDF, asked with --open
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
