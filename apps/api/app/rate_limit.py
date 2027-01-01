from collections import OrderedDict, deque
from threading import Lock
from time import monotonic, time
from uuid import uuid4

from fastapi import HTTPException, status
from redis import Redis
from redis.exceptions import RedisError


class RequestRateLimiter:
    def __init__(self, limit: int = 120, window_seconds: int = 60, max_subjects: int = 2048):
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_subjects = max_subjects
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = Lock()

    def check(self, subject: str) -> None:
        now = monotonic()
        with self._lock:
            requests = self._requests.get(subject)
            if requests is None:
                if len(self._requests) >= self.max_subjects:
                    self._requests.popitem(last=False)
                requests = deque()
                self._requests[subject] = requests
            else:
                self._requests.move_to_end(subject)
            cutoff = now - self.window_seconds
            while requests and requests[0] <= cutoff:
                requests.popleft()
            if len(requests) >= self.limit:
                retry_after = max(1, int(requests[0] + self.window_seconds - now))
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "Request rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            requests.append(now)


class RedisRequestRateLimiter:
    def __init__(
        self,
        redis_url: str,
        limit: int = 120,
        window_seconds: int = 60,
        client: Redis | None = None,
    ):
        self.limit = limit
        self.window_seconds = window_seconds
        self._redis = client or Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )

    def check(self, subject: str) -> None:
        now = time()
        key = f"hs-admin:rate:{subject}"
        member = f"{now:.6f}:{uuid4()}"
        try:
            pipe = self._redis.pipeline()
            pipe.zremrangebyscore(key, 0, now - self.window_seconds)
            pipe.zcard(key)
            _, count = pipe.execute()
            if int(count) >= self.limit:
                oldest = self._redis.zrange(key, 0, 0, withscores=True)
                retry_after = self.window_seconds
                if oldest:
                    retry_after = max(1, int(oldest[0][1] + self.window_seconds - now))
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    "Request rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            pipe = self._redis.pipeline()
            pipe.zadd(key, {member: now})
            pipe.expire(key, self.window_seconds)
            pipe.execute()
        except HTTPException:
            raise
        except RedisError as error:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, "Rate limiter unavailable"
            ) from error


def build_rate_limiter(redis_url: str) -> RequestRateLimiter | RedisRequestRateLimiter:
    if redis_url:
        return RedisRequestRateLimiter(redis_url)
    return RequestRateLimiter()
