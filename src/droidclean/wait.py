"""One waiting primitive for the whole project (N-ADC-12; idea from android-ad-cleaner tool/wait.py, reimplemented:
no licence). Clock and sleep are injectable, so tests never wait for real; the number of rounds is bounded.

- until(sample, timeout, poll, ok=…, stable=n, changed_from=x) -> the accepted value, or raises GiveUp.
- wait_unlocked(adb): wake the screen and wait for the PERSON to unlock it. It never unlocks (CLAUDE.md rule 7).
"""
from __future__ import annotations

import time
from typing import Any, Callable

_NOTHING = object()


class GiveUp(TimeoutError):
    """The condition was not met in time. `last` = the last sampled value."""

    def __init__(self, message: str, last: Any = None):
        super().__init__(message)
        self.last = last


def until(sample: Callable[[], Any], timeout: float = 5.0, poll: float = 0.25, *,
          ok: Callable[[Any], bool] | None = None, stable: int = 1, changed_from: Any = _NOTHING,
          blocked: Callable[[Any], str | None] | None = None,
          clock: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None,
          what: str = "condición") -> Any:
    """Sample until the value is accepted `stable` times in a row (same value each time).
    ok: acceptance test (default: truthy). changed_from: accept only values different from this one.
    blocked: returns a reason to stop at once (e.g. «otra app en primer plano»)."""
    rounds = int(max(timeout, 0) / max(poll, 0.01)) + 1
    end = (clock or time.monotonic)() + timeout
    last, streak, prev = None, 0, _NOTHING
    for _ in range(rounds):
        last = sample()
        if blocked is not None:
            why = blocked(last)
            if why:
                raise GiveUp(why, last)
        good = (ok(last) if ok else bool(last)) and (changed_from is _NOTHING or last != changed_from)
        if good:
            streak = streak + 1 if (prev is _NOTHING or last == prev) else 1
            prev = last
            if streak >= stable:
                return last
        else:
            streak, prev = 0, _NOTHING
        if (clock or time.monotonic)() >= end:
            break
        (sleep or time.sleep)(poll)
    raise GiveUp(f"tiempo agotado esperando {what}", last)


def wait_unlocked(adb, timeout: float = 90.0, poll: float = 1.0, *, clock: Callable[[], float] | None = None,
                  sleep: Callable[[float], None] | None = None) -> bool:
    """Wake the screen (KEYCODE_WAKEUP only) and wait up to `timeout` s for the person to unlock it.
    True = unlocked. Never types a PIN, never swipes the lock screen away."""
    from .touch import wake
    from .ui import foreground
    wake(adb)                                          # the only screen input lives in touch.py
    try:
        until(lambda: not foreground(adb)["locked"], timeout, poll, clock=clock, sleep=sleep, what="el desbloqueo")
        return True
    except GiveUp:
        return False
