"""Run the whole test suite in parallel: one process per test class, each with its own temp folder (the per-phone
lock file lives in the temp folder, so classes sharing the fake phone's serial do not wait for each other).
Same tests as `python -m unittest discover -s tests`, only faster. Every class runs; nothing is skipped.

Usage (from droidclean\\):  .venv\\Scripts\\python -I tools\\run_tests.py [--workers N] [TestClass …]
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRST = ("TestSimulation", "TestLote4", "TestLote2Recovery", "TestLote5", "TestLote6", "TestDisarm")      # the slow ones


def classes() -> list[str]:
    code = ("import sys,unittest;sys.path.insert(0,'tests');import test_core as t;"
            "L=unittest.defaultTestLoader;"
            "print('\\n'.join(n for n,c in vars(t).items() if isinstance(c,type) and issubclass(c,unittest.TestCase)"
            " and L.getTestCaseNames(c)))")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if out.returncode:
        raise SystemExit(out.stderr)
    return out.stdout.split()


def run(name: str) -> tuple[str, int, float, bool, str]:
    tmp = tempfile.mkdtemp(prefix="dc-run-")
    env = dict(os.environ, TMP=tmp, TEMP=tmp, TMPDIR=tmp, PYTHONIOENCODING="utf-8")
    t = time.monotonic()
    try:
        p = subprocess.run([sys.executable, "-m", "unittest", f"tests.test_core.{name}"], cwd=ROOT, env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1200)
        text, ok = p.stdout + p.stderr, p.returncode == 0
    except subprocess.TimeoutExpired:
        text, ok = "timeout (20 min)", False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    m = re.search(r"^Ran (\d+) test", text, re.M)
    return name, int(m.group(1)) if m else 0, time.monotonic() - t, ok and bool(m), text


def main(argv: list[str]) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    workers = min(6, max(2, (os.cpu_count() or 4) // 2))
    if "--workers" in argv:
        i = argv.index("--workers")
        workers = max(1, min(16, int(argv[i + 1])))
        argv = argv[:i] + argv[i + 2:]
    every = classes()
    todo = [c for c in every if not argv or c in argv]
    if argv and len(todo) != len(set(argv)):
        raise SystemExit(f"no existen: {sorted(set(argv) - set(every))}")
    todo.sort(key=lambda c: FIRST.index(c) if c in FIRST else len(FIRST))
    t, total, failed, times = time.monotonic(), 0, [], []
    with ThreadPoolExecutor(workers) as pool:
        for f in as_completed([pool.submit(run, c) for c in todo]):
            name, n, secs, ok, text = f.result()
            total += n
            times.append((secs, name))
            if not ok:
                failed.append(name)
                print(f"FALLA {name}\n{text[-4000:]}")
    print("más lentas:", ", ".join(f"{n} {s:.0f}s" for s, n in sorted(times, reverse=True)[:6]))
    print(f"{total} tests en {len(todo)} clases, {time.monotonic() - t:.0f} s con {workers} procesos: "
          + ("TODO BIEN" if not failed else "FALLAN " + ", ".join(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
