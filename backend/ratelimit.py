"""
Minimal in-memory sliding-window rate limiter (no external dependencies).

Limits are per client IP and per path prefix group. State lives in process
memory, so with several worker processes each worker enforces its own limit,
and everything resets on restart. For multi-instance deployments use a shared
store (e.g. Redis / slowapi) or an API gateway instead.
"""

import time
from collections import deque
from typing import Deque, Dict, Optional, Tuple


class SlidingWindowLimiter:
    def __init__(self, max_requests: int, window_seconds: float = 60.0,
                 max_tracked_keys: int = 10000):
        self.max_requests = max_requests
        self.window = window_seconds
        self.max_tracked_keys = max_tracked_keys
        self._hits: Dict[str, Deque[float]] = {}

    def check(self, key: str, now: Optional[float] = None) -> Tuple[bool, float]:
        """Record a request for `key`.

        Returns (allowed, retry_after_seconds). Rejected requests are not
        recorded, so a client that backs off recovers on schedule.
        """
        if self.max_requests <= 0:
            return True, 0.0

        now = time.monotonic() if now is None else now
        cutoff = now - self.window

        hits = self._hits.get(key)
        if hits is None:
            if len(self._hits) >= self.max_tracked_keys:
                self._purge(cutoff)
            hits = self._hits[key] = deque()

        while hits and hits[0] <= cutoff:
            hits.popleft()

        if len(hits) >= self.max_requests:
            return False, max(0.0, hits[0] + self.window - now)

        hits.append(now)
        return True, 0.0

    def _purge(self, cutoff: float) -> None:
        """Drop idle clients so memory stays bounded."""
        stale = [k for k, h in self._hits.items() if not h or h[-1] <= cutoff]
        for k in stale:
            del self._hits[k]
        # Still full of active keys: drop the oldest-inserted half.
        if len(self._hits) >= self.max_tracked_keys:
            for k in list(self._hits)[: len(self._hits) // 2]:
                del self._hits[k]
