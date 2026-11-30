"""Unit tests for the sign-in endpoint's abuse protection."""

import asyncio

import pytest

from services.ingest.ratelimit import RedisLimiter, SlidingWindowLimiter, build_limiter, client_key


class FakeRequest:
    def __init__(self, host: str) -> None:
        self.client = type("Client", (), {"host": host})()


class Clock:
    """A clock you control, so window behaviour is deterministic."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class TestSlidingWindowLimiter:
    def test_allows_up_to_the_limit_then_blocks(self):
        limiter = SlidingWindowLimiter(limit=3, window_seconds=60)
        for _ in range(3):
            allowed, _ = limiter.hit("ip:1.2.3.4")
            assert allowed
        allowed, retry_after = limiter.hit("ip:1.2.3.4")
        assert allowed is False
        assert 1 <= retry_after <= 61

    def test_budgets_are_per_key(self):
        limiter = SlidingWindowLimiter(limit=1, window_seconds=60)
        assert limiter.hit("ip:a")[0] is True
        assert limiter.hit("ip:a")[0] is False
        assert limiter.hit("ip:b")[0] is True

    def test_window_expiry_releases_the_budget(self):
        clock = Clock()
        limiter = SlidingWindowLimiter(limit=1, window_seconds=60, clock=clock)
        assert limiter.hit("ip:a")[0] is True
        assert limiter.hit("ip:a")[0] is False

        clock.now += 61
        assert limiter.hit("ip:a")[0] is True

    def test_rejects_a_non_positive_limit(self):
        with pytest.raises(ValueError):
            SlidingWindowLimiter(limit=0)
        with pytest.raises(ValueError):
            SlidingWindowLimiter(limit=1, window_seconds=0)

    def test_evicts_buckets_once_their_last_hit_is_stale(self, monkeypatch):
        monkeypatch.setattr("services.ingest.ratelimit.MAX_TRACKED_KEYS", 5)

        clock = Clock()
        limiter = SlidingWindowLimiter(limit=5, window_seconds=60, clock=clock)
        for index in range(6):
            limiter.hit(f"old:{index}")
        assert len(limiter._hits) == 6

        # Move past the window, then trip the sweep with one more caller.
        clock.now += 61
        limiter.hit("new:1")
        assert list(limiter._hits) == ["new:1"]


class TestClientKey:
    def test_uses_the_socket_address_only(self):
        request = FakeRequest("203.0.113.9")
        key = client_key(request, "signin")
        assert key.startswith("signin:")
        # The address itself is never part of the key…
        assert "203.0.113.9" not in key
        # …it is stable for one caller…
        assert key == client_key(FakeRequest("203.0.113.9"), "signin")
        # …and different callers get different buckets, or everyone shares one.
        assert key != client_key(FakeRequest("203.0.113.10"), "signin")

    def test_ignores_a_missing_client(self):
        request = type("Req", (), {"client": None, "headers": {}})()
        assert client_key(request, "signin").startswith("signin:")

    def test_ignores_forwarded_for_by_default(self):
        request = FakeRequest("10.0.0.5")
        request.headers = {"x-forwarded-for": "203.0.113.9"}
        assert client_key(request, "signin") == client_key(FakeRequest("10.0.0.5"), "signin")

    def test_honours_forwarded_for_only_when_a_proxy_is_declared(self):
        request = FakeRequest("10.0.0.5")
        request.headers = {"x-forwarded-for": "203.0.113.9, 10.0.0.5"}
        trusted = client_key(request, "signin", trust_forwarded_for=True, forwarded_hops=1)
        assert trusted != client_key(FakeRequest("10.0.0.5"), "signin")


class TestBuildLimiter:
    def test_falls_back_to_memory_without_redis(self):
        check = build_limiter(scope="signin", limit=1, window_seconds=60)

        allowed, _ = asyncio.run(check(FakeRequest("10.0.0.1")))
        assert allowed is True

        allowed, retry_after = asyncio.run(check(FakeRequest("10.0.0.1")))
        assert allowed is False
        assert retry_after >= 1


class FailingClient:
    """A client whose incr() raises when awaited, so the failure path is real."""

    def incr(self, key):
        async def boom():
            raise RuntimeError("redis down")

        return boom()

    def expire(self, key, ttl):
        async def ok():
            return True

        return ok()


class TestRedisLimiter:
    def test_fails_open_when_redis_is_unreachable(self):
        calls = []

        async def call(coro):
            calls.append(coro)
            return await coro

        limiter = RedisLimiter(call=call, client_getter=FailingClient, limit=1, window_seconds=60)
        allowed, _ = asyncio.run(limiter.hit("signin:1.1.1.1"))
        assert allowed is True
        assert calls, "the failing Redis call should have been attempted"

    def test_fails_open_without_a_client(self):
        limiter = RedisLimiter(call=_unused, client_getter=lambda: None, limit=1, window_seconds=60)
        allowed, _ = asyncio.run(limiter.hit("signin:1.1.1.1"))
        assert allowed is True


async def _raise():
    raise RuntimeError("redis down")


async def _unused(coro):
    return None


@pytest.mark.parametrize("limit", [1, 5])
def test_retry_after_is_always_positive(limit):
    limiter = SlidingWindowLimiter(limit=limit, window_seconds=30)
    for _ in range(limit):
        limiter.hit("k")
    allowed, retry_after = limiter.hit("k")
    assert allowed is False
    assert retry_after >= 1
