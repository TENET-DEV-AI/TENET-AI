"""Unit tests for the sign-in endpoint's abuse protection."""

import asyncio

import pytest

from services.ingest.ratelimit import RedisLimiter, SlidingWindowLimiter, build_limiter, client_key


class FakeRequest:
    def __init__(self, host: str) -> None:
        self.client = type("Client", (), {"host": host})()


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
        limiter = SlidingWindowLimiter(limit=1, window_seconds=0)
        assert limiter.hit("ip:a")[0] is True
        # A zero-second window means the previous hit is already outside it.
        assert limiter.hit("ip:a")[0] is True


class TestClientKey:
    def test_uses_the_socket_address_only(self):
        request = FakeRequest("203.0.113.9")
        assert client_key(request, "signin") == "signin:203.0.113.9"

    def test_ignores_a_missing_client(self):
        request = type("Req", (), {"client": None})()
        assert client_key(request, "signin") == "signin:unknown"


class TestBuildLimiter:
    def test_falls_back_to_memory_without_redis(self):
        check = build_limiter(scope="signin", limit=1, window_seconds=60)

        allowed, _ = asyncio.run(check(FakeRequest("10.0.0.1")))
        assert allowed is True

        allowed, retry_after = asyncio.run(check(FakeRequest("10.0.0.1")))
        assert allowed is False
        assert retry_after >= 1


class TestRedisLimiter:
    def test_fails_open_when_redis_is_unreachable(self):
        limiter = RedisLimiter(call=lambda coro: _raise(), client_getter=lambda: object(), limit=1, window_seconds=60)
        allowed, _ = asyncio.run(limiter.hit("signin:1.1.1.1"))
        assert allowed is True

    def test_fails_open_without_a_client(self):
        limiter = RedisLimiter(call=lambda coro: None, client_getter=lambda: None, limit=1, window_seconds=60)
        allowed, _ = asyncio.run(limiter.hit("signin:1.1.1.1"))
        assert allowed is True


async def _raise():
    raise RuntimeError("redis down")


@pytest.mark.parametrize("limit", [1, 5])
def test_retry_after_is_always_positive(limit):
    limiter = SlidingWindowLimiter(limit=limit, window_seconds=30)
    for _ in range(limit):
        limiter.hit("k")
    allowed, retry_after = limiter.hit("k")
    assert allowed is False
    assert retry_after >= 1
