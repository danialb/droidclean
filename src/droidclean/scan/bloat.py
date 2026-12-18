"""Read-only bloatware view (T-1.9): (catalog + UAD, D-27) ∩ installed − protected, grouped, without creating a plan.

Same deterministic cross as plan.py (plan_rows), so what the person sees here is exactly what a plan
would propose; nothing is saved and nothing changes. Rows that are not installed are only counted.
"""
from __future__ import annotations

from collections import Counter

from ..adb import Adb
from ..plan import plan_rows

ORDER = ("DISABLE", "ASK", "KEEP", "SKIP", "BLOCKED")


def bloat_scan(adb: Adb, user: int = 0, goal: str = "all", expert: bool = False) -> dict:
    p, rows = plan_rows(adb, goal, user, [], expert)
    shown = [r for r in rows if r["status"] != "MISSING"]
    shown.sort(key=lambda r: (ORDER.index(r["status"]), r["kind"], r["package"]))
    return {
        "user": user, "goal": goal, "expert": expert,
        "counts": dict(Counter(r["status"] for r in rows)),
        "by_kind": dict(Counter(r["kind"] for r in shown if r["status"] in ("DISABLE", "ASK"))),
        "by_source": dict(Counter(r["source"] for r in shown if r["status"] in ("DISABLE", "ASK"))),
        "rows": [{**{k: r[k] for k in ("package", "name", "what", "breaks", "kind", "risk", "status", "reason", "source")},
                  **({"uad_level": r["uad"]["removal"]} if r.get("uad") else {})} for r in shown],
        "note": "Solo lectura: no se ha creado ningún plan. Para cambiar algo: backup_create y plan_create.",
    }
