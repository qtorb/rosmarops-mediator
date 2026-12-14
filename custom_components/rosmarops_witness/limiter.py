"""Attempt limit, signed: 10 failed credentials from one address in 10 minutes.

A failed attempt counts against its source address. Once an address reaches the
limit, further failed attempts from it get HTTP 429 until its window ends. A
valid credential is checked first and always passes, so a flood of bad keys
cannot lock real agents out of the same address.

Home Assistant's own IP ban does not see these failures (CTO-87 F4.5): the
mediator checks its own credential on a route that Home Assistant does not
authenticate.
"""

from __future__ import annotations

import time

MAX_TRACKED = 10_000  # addresses kept in memory before expired ones are dropped


class Limiter:
    def __init__(self, max_fails: int, window: float, clock=time.monotonic):
        self.max_fails, self.window, self.clock = max_fails, window, clock
        self._fails: dict[str, tuple[int, float]] = {}

    def _current(self, src: str) -> tuple[int, float]:
        now = self.clock()
        n, start = self._fails.get(src, (0, now))
        if now - start >= self.window:
            self._fails.pop(src, None)
            return 0, now
        return n, start

    def blocked(self, src: str) -> bool:
        return self._current(src)[0] >= self.max_fails

    def retry_after(self, src: str) -> int:
        n, start = self._current(src)
        return max(1, int(self.window - (self.clock() - start)) + 1) if n else 0

    def fail(self, src: str) -> tuple[int, bool]:
        """Count one failure. Returns (count in this window, blocked now)."""
        n, start = self._current(src)
        if len(self._fails) >= MAX_TRACKED and src not in self._fails:
            self._sweep()
        self._fails[src] = (n + 1, start)
        return n + 1, n + 1 >= self.max_fails

    def _sweep(self) -> None:
        now = self.clock()
        for k in [k for k, (_, s) in self._fails.items() if now - s >= self.window]:
            del self._fails[k]
        if len(self._fails) >= MAX_TRACKED:
            # Still full: forget the oldest windows rather than grow without end.
            for k, _ in sorted(self._fails.items(), key=lambda kv: kv[1][1])[: MAX_TRACKED // 10]:
                del self._fails[k]
