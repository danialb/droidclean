"""Update droidclean's malware/stalkerware indicators by hand. Normally NOT needed: every phone review checks them by
itself first (src/droidclean/updates.py, D-36). Useful to see what would change, or to prepare before going offline.

Usage (from droidclean\\):
  .venv\\Scripts\\python -I tools\\update_iocs.py                    update now (copies in ~/.droidclean/ioc)
  .venv\\Scripts\\python -I tools\\update_iocs.py --check            download and compare, change nothing
  .venv\\Scripts\\python -I tools\\update_iocs.py --status           which copies are in use (offline)
  .venv\\Scripts\\python -I tools\\update_iocs.py --check-firmware   check data/ioc/firmware.json (offline): hand-edited
                                                                   facts from vendor blogs, each needs its source URL
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from droidclean import updates  # noqa: E402


def check_firmware() -> list[str]:
    problems = []
    data = json.loads((ROOT / "data" / "ioc" / "firmware.json").read_text(encoding="utf-8"))
    for fam in data.get("families", []):
        if not fam.get("sources"):
            problems.append(f"{fam.get('name')}: sin fuentes")
        for key in ("packages", "lib_hashes", "apk_sha256", "system_properties"):
            for x in fam.get(key, []):
                if isinstance(x, dict) and not str(x.get("source", "")).startswith("http"):
                    problems.append(f"{fam.get('name')}/{key}: indicador sin URL de fuente: {x}")
    return problems


def show(r: dict) -> None:
    print(r["text"])
    for c in r["copies"].values():
        print(f"  {c['name']}: {c['indicators']} indicadores, copia del {c['date']} (versión {c['version'] or '—'})")
    for kind, c in r["changes"].items():
        print(f"  cambios en {kind}: +{c['added']} / -{c['removed']}")


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    known = {"--check", "--status", "--check-firmware"}
    if set(argv) - known or len(argv) > 1:
        print(__doc__)
        return 2
    if argv == ["--check-firmware"]:
        p = check_firmware()
        print("firmware.json: OK" if not p else "\n".join(p))
        return 1 if p else 0
    if argv == ["--status"]:
        show(updates.summary("ok", {}) | {"text": "Copias en uso:"})
        return 0
    if not updates.enabled():
        print("Actualización apagada: DROIDCLEAN_IOC_UPDATE=0")
        return 1
    r = updates.refresh(force=True, dry_run=argv == ["--check"])
    show(r)
    if argv == ["--check"]:
        print("Solo se ha comprobado: no se ha guardado nada.")
    return 1 if r["problems"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
