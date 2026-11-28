"""Small, boring abuse protection for the endpoints a stranger can reach.

The sign-in log is the only endpoint here that a stranger can hit without an
account: it is unauthenticated by nature (you call it *before* you are anyone),
so it gets a per-IP budget. The event endpoints are left alone — they are the
product's hot path and a bad limit would break real traffic. Volumetric
protection for those belongs at the gateway, and `docs/signin-log.md` says so.

Two backends: an in-process sliding window (default, works without Redis) and a
Redis counter when the service already has one. Both fail open — a limiter that
takes the API down is worse than the spam it prevents.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

DEFAULT_LIMIT = 30
DEFAULT_WINDOW_SECONDS = 3600


class SlidingWindowLimiter:
    """In-process limiter: one deque of timestamps per key."""

    def __init__(self, limit: int = DEFAULT_LIMIT, window_seconds: int = DEFAULT_WINDOW_SECONDS) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def hit(self, key: str) -> Tuple[bool, int]:
        """Record a hit. Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > self.window:
            hits.popleft()

        if len(hits) >= self.limit:
            retry_after = int(self.window - (now - hits[0])) + 1
            return False, max(1, retry_after)

        hits.append(now)
        # Cheap housekeeping: drop empty buckets so the dict cannot grow forever.
        if len(self._hits) > 10_000:
            for stale in [k for k, v in self._hits.items() if not v]:
                del self._hits[stale]
        return True, 0


class RedisLimiter:
    """Shared limiter for multi-worker deployments: INCR + EXPIRE on a window key."""

    def __init__(self, call: Callable, client_getter: Callable, limit: int, window_seconds: int) -> None:
        self._call = call
        self._client = client_getter
        self.limit = limit
        self.window = window_seconds

    async def hit(self, key: str) -> Tuple[bool, int]:
        client = self._client()
        if client is None:
            return True, 0
        bucket = int(time.time() // self.window)
        redis_key = f"tenet:ratelimit:{key}:{bucket}"
        try:
            count = await self._call(client.incr(redis_key))
            if count == 1:
                await self._call(client.expire(redis_key, self.window))
        except Exception as exc:  # noqa: BLE001 - fail open, never block on a limiter
            logger.warning("Rate limiter unavailable: %s", exc)
            return True, 0

        if count is None:
            return True, 0
        if int(count) > self.limit:
            return False, self.window
        return True, 0


def client_key(request, scope: str) -> str:
    """Identify a caller without trusting anything but the socket address.

    `X-Forwarded-For` is deliberately ignored: it is attacker-controlled unless a
    trusted proxy sets it, and a spoofable limiter is worse than none.
    """
    host = getattr(getattr(request, "client", None), "host", None) or "unknown"
    return f"{scope}:{host}"


def build_limiter(
    scope: str,
    redis_getter: Optional[Callable] = None,
    redis_call: Optional[Callable] = None,
    limit: int = DEFAULT_LIMIT,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
):
    """Returns an async `check(request) -> (allowed, retry_after)`."""
    memory = SlidingWindowLimiter(limit=limit, window_seconds=window_seconds)
    shared = (
        RedisLimiter(redis_call, redis_getter, limit, window_seconds)
        if redis_getter and redis_call
        else None
    )

    async def check(request) -> Tuple[bool, int]:
        key = client_key(request, scope)
        if shared is not None and redis_getter and redis_getter() is not None:
            return await shared.hit(key)
        return memory.hit(key)

    return check
