"""Keeps one caller from using up the server. In memory: a restart clears it."""

import threading
import time
from collections import defaultdict
from contextlib import contextmanager


class RateLimit:
    """Token bucket per caller: `burst` calls at once, then `per_minute` on average."""

    def __init__(self, per_minute: int, burst: int, clock=time.monotonic):
        self.rate, self.burst, self.clock = per_minute / 60, burst, clock
        self.buckets: dict[tuple, tuple[float, float]] = {}
        self.lock = threading.Lock()

    def allow(self, key: tuple) -> bool:
        with self.lock:
            now = self.clock()
            tokens, last = self.buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            allowed = tokens >= 1
            self.buckets[key] = (tokens - allowed, now)
            return allowed


class LogLimit:
    """For events anyone can repeat without end. Logging them all would push older lines out of the log."""

    def __init__(self, per_minute: int, burst: int, clock=time.monotonic):
        self.rate, self.skipped, self.lock = RateLimit(per_minute, burst, clock), defaultdict(int), threading.Lock()

    def allow(self, key: tuple) -> int | None:
        """None: don't log this one. Otherwise, how many were left out since the last logged line."""
        with self.lock:
            if self.rate.allow(key):
                return self.skipped.pop(key, 0)
            self.skipped[key] += 1
            return None


class Slots:
    """At most `limit` things at once per key. Refuses instead of queueing."""

    def __init__(self, limit: int):
        self.limit, self.used, self.lock = limit, defaultdict(int), threading.Lock()

    @contextmanager
    def take(self, key: str):
        with self.lock:
            granted = self.used[key] < self.limit
            self.used[key] += granted
        try:
            yield granted
        finally:
            with self.lock:
                self.used[key] -= granted
