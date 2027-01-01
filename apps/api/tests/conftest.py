import pytest

from app.rate_limit import RedisRequestRateLimiter


class FakePipeline:
    def __init__(self, redis: FakeRedis):
        self._redis = redis
        self._ops: list[tuple[str, tuple, dict]] = []

    def zremrangebyscore(self, *args, **kwargs):
        self._ops.append(("zremrangebyscore", args, kwargs))
        return self

    def zcard(self, *args, **kwargs):
        self._ops.append(("zcard", args, kwargs))
        return self

    def zadd(self, *args, **kwargs):
        self._ops.append(("zadd", args, kwargs))
        return self

    def expire(self, *args, **kwargs):
        self._ops.append(("expire", args, kwargs))
        return self

    def execute(self):
        results = [getattr(self._redis, name)(*args, **kwargs) for name, args, kwargs in self._ops]
        self._ops.clear()
        return results


class FakeRedis:
    def __init__(self):
        self._zsets: dict[str, dict[str, float]] = {}
        self._expires: dict[str, float] = {}
        self.now = 1_700_000_000.0

    def pipeline(self):
        return FakePipeline(self)

    def zremrangebyscore(self, key, minimum, maximum):
        self._purge(key)
        members = self._zsets.get(key, {})
        removed = [member for member, score in members.items() if minimum <= score <= maximum]
        for member in removed:
            del members[member]
        return len(removed)

    def zcard(self, key):
        self._purge(key)
        return len(self._zsets.get(key, {}))

    def zrange(self, key, start, end, withscores=False):
        self._purge(key)
        items = sorted(self._zsets.get(key, {}).items(), key=lambda item: item[1])
        sliced = items[start : None if end == -1 else end + 1]
        if withscores:
            return sliced
        return [member for member, _ in sliced]

    def zadd(self, key, mapping):
        self._purge(key)
        bucket = self._zsets.setdefault(key, {})
        bucket.update(mapping)
        return len(mapping)

    def expire(self, key, seconds):
        self._expires[key] = self.now + seconds
        return True

    def _purge(self, key):
        expires = self._expires.get(key)
        if expires is not None and expires <= self.now:
            self._zsets.pop(key, None)
            self._expires.pop(key, None)


@pytest.fixture(autouse=True)
def production_rate_limit_redis(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setenv("RATE_LIMIT_REDIS_URL", "redis://rate-redis:6379/0")
    monkeypatch.setattr(
        "app.rate_limit.Redis.from_url",
        lambda *_args, **_kwargs: fake,
    )
    return fake


@pytest.fixture
def redis_rate_limiter(production_rate_limit_redis):
    return RedisRequestRateLimiter(
        "redis://rate-redis:6379/0",
        client=production_rate_limit_redis,
    )
