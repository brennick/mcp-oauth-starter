"""Short-lived state that is fine to lose on restart."""

import secrets
import time
from collections import Counter
from typing import Generic, TypeVar

T = TypeVar("T")


class ExpiringMap(Generic[T]):
    """Values under random keys. Each expires, and the oldest is dropped once the map is full."""

    def __init__(self, *, seconds: float, max_items: int) -> None:
        self._seconds = seconds
        self._max_items = max_items
        self._items: dict[str, tuple[float, T]] = {}

    def add(self, value: T) -> str:
        if len(self._items) >= self._max_items:
            del self._items[next(iter(self._items))]
        key = secrets.token_urlsafe(32)
        self._items[key] = (time.monotonic() + self._seconds, value)
        return key

    def get(self, key: str) -> T | None:
        expires_at, value = self._items.get(key, (0.0, None))
        if expires_at <= time.monotonic():
            self._items.pop(key, None)
            return None
        return value

    def pop(self, key: str) -> T | None:
        value = self.get(key)
        self._items.pop(key, None)
        return value


class RateLimiter:
    """Allow `max_attempts` per key in each fixed window of `seconds`."""

    def __init__(self, *, max_attempts: int, seconds: float) -> None:
        self._max_attempts = max_attempts
        self._seconds = seconds
        self._attempts: Counter[str] = Counter()
        self._window_ends = 0.0

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if now >= self._window_ends:
            self._attempts.clear()
            self._window_ends = now + self._seconds
        self._attempts[key] += 1
        return self._attempts[key] <= self._max_attempts
