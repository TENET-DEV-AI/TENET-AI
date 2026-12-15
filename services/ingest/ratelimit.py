"""Small, boring abuse protection for the endpoints a stranger can reach.

The sign-in log is the one endpoint a stranger reaches *before* they are anyone,
so it gets a per-IP budget. The event endpoints are left alone — they are the
product's hot path and a bad limit would break real traffic. Volumetric
protection for those belongs at the gateway, and `docs/signin-log.md` says so.

Two backends: an in-process sliding window (default, works without Redis) and a
Redis counter when the service already has one.

Two rules this module holds to:

1. **The caller is identified by the socket address**, and only by that, unless
   an operator explicitly declares a trusted proxy. `X-Forwarded-For` is
   attacker-controlled, and a spoofable limiter is worse than none.
2. **It fails open on infrastructure trouble.** A limiter that takes the API
   down is worse than the spam it prevents.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import time
from collections import OrderedDict, deque
from typing import Callable, Deque, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

DEFAULT_LIMIT = 30
DEFAULT_WINDOW_SECONDS = 3600
MAX_TRACKED_KEYS = 10_000


class SlidingWindowLimiter:
    """In-process limiter: one deque of hit timestamps per key."""

    def __init__(
        self,
        limit: int = DEFAULT_LIMIT,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if window_seconds < 1:
            raise ValueError("window_seconds must be at least 1")
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        # An LRU map: move-to-end on every hit, pop from the front when over cap.
        self._hits: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def hit(self, key: str) -> Tuple[bool, int]:
        """Record a hit. Returns (allowed, retry_after_seconds)."""
        now = self._clock()
        hits = self._hits.get(key)
        if hits is None:
            hits = deque()
            self._hits[key] = hits
        else:
            self._hits.move_to_end(key)

        while hits and now - hits[0] > self.window:
            hits.popleft()

        if len(hits) >= self.limit:
            retry_after = int(self.window - (now - hits[0])) + 1
            return False, max(1, retry_after)

        hits.append(now)
        self._evict(now)
        return True, 0

    def _evict(self, now: float) -> None:
        """Keep the map bounded, in O(1) per insertion.

        The map is an LRU: every hit moves its key to the end, so the front is
        the least recently seen caller. Once over the cap we drop from the front,
        first the buckets whose newest hit is already outside the window.

        Trade-off, stated plainly: under a flood of distinct addresses beyond the
        cap, the oldest callers lose their window and start a fresh quota. The
        alternative — an unbounded map — is a memory exhaustion bug. Operators who
        need hard guarantees behind a high-cardinality flood should enforce the
        budget at the gateway as well.
        """
        if len(self._hits) <= MAX_TRACKED_KEYS:
            return

        # Pass one: anything that has aged out entirely.
        while self._hits:
            key, hits = next(iter(self._hits.items()))
            if hits and now - hits[-1] <= self.window:
                break
            del self._hits[key]

        # Pass two: still over cap, so drop least-recently-seen live buckets.
        while len(self._hits) > MAX_TRACKED_KEYS:
            self._hits.popitem(last=False)


class RedisLimiter:
    """Shared limiter for multi-worker deployments: INCR on a fixed window key."""

    def __init__(
        self,
        call: Callable,
        client_getter: Callable,
        limit: int,
        window_seconds: int,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if window_seconds < 1:
            raise ValueError("window_seconds must be at least 1")
        self._call = call
        self._client = client_getter
        self.limit = limit
        self.window = window_seconds
        self._clock = clock

    async def hit(self, key: str) -> Tuple[bool, int]:
        client = self._client()
        if client is None:
            return True, 0

        now = self._clock()
        bucket = int(now // self.window)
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
            # The bucket resets on the boundary, so say how long that really is.
            return False, max(1, int(self.window - (now % self.window)))
        return True, 0


def _limiter_secret() -> bytes:
    """Key for the caller hash.

    Set `RATELIMIT_SECRET` so the same address maps to the same bucket across
    restarts and workers. Without it we mint a random per-process key: the hash
    is still not reversible, but buckets reset on restart, which is a fair
    trade for a limiter.
    """
    configured = os.getenv("RATELIMIT_SECRET")
    if configured:
        return configured.encode()
    return _PROCESS_SECRET


_PROCESS_SECRET = secrets.token_bytes(32)


def client_key(
    request,
    scope: str,
    trust_forwarded_for: bool = False,
    forwarded_hops: int = 1,
) -> str:
    """A keyed hash of one caller — countable, not identifiable.

    A plain SHA-256 of an IPv4 address is trivially reversible by enumeration
    (2^32 candidates), so the address is HMAC'd with a server-side secret
    instead. The limiter's own storage never holds anything that leads back to
    an address.

    `trust_forwarded_for` exists because a reverse proxy makes every caller look
    like the proxy. It is off by default and must only be turned on when a proxy
    you control sets the header; `forwarded_hops` is how many proxies sit in
    front, counted from the right of `X-Forwarded-For`.
    """
    host = getattr(getattr(request, "client", None), "host", None) or "unknown"

    if trust_forwarded_for:
        header = getattr(request, "headers", {}).get("x-forwarded-for") if hasattr(request, "headers") else None
        if header:
            parts = [part.strip() for part in header.split(",") if part.strip()]
            if parts:
                # `X-Forwarded-For: client, proxy1, proxy2` — with N trusted
                # proxies in front, the client is the entry N+1 from the right.
                index = max(0, len(parts) - max(1, forwarded_hops) - 1)
                host = parts[index]

    digest = hmac.new(_limiter_secret(), f"{scope}:{host}".encode(), hashlib.sha256).hexdigest()[:16]
    return f"{scope}:{digest}"


def build_limiter(
    scope: str,
    redis_getter: Optional[Callable] = None,
    redis_call: Optional[Callable] = None,
    limit: int = DEFAULT_LIMIT,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    trust_forwarded_for: bool = False,
    forwarded_hops: int = 1,
):
    """Returns an async `check(request) -> (allowed, retry_after)`."""
    memory = SlidingWindowLimiter(limit=limit, window_seconds=window_seconds)
    shared = (
        RedisLimiter(redis_call, redis_getter, limit, window_seconds)
        if redis_getter and redis_call
        else None
    )

    async def check(request) -> Tuple[bool, int]:
        key = client_key(request, scope, trust_forwarded_for, forwarded_hops)
        if shared is not None and redis_getter and redis_getter() is not None:
            return await shared.hit(key)
        return memory.hit(key)

    return check
