import time
from collections import defaultdict, deque

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse

from app.config import settings

# (path_prefix, max_requests, window_seconds)
RATE_LIMIT_RULES: list[tuple[str, int, int]] = [
    ("/auth/login", 10, 60),
    ("/auth/register", 5, 60),
    ("/web/login", 10, 60),
    ("/web/register", 5, 60),
    ("/ingest/manifest", 60, 60),
]


class InMemoryRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._hits.clear()

    def is_allowed(self, client_ip: str, path: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        bucket = self._hits[(client_ip, path)]

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= max_requests:
            return False

        bucket.append(now)
        return True


rate_limiter = InMemoryRateLimiter()


def _get_client_ip(request: Request) -> str:
    if settings.ENV == "production":
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def rate_limit_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    if request.method == "POST":
        path = request.url.path
        for prefix, max_requests, window_seconds in RATE_LIMIT_RULES:
            if path == prefix:
                client_ip = _get_client_ip(request)
                if not rate_limiter.is_allowed(client_ip, prefix, max_requests, window_seconds):
                    return JSONResponse(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        content={"detail": "Too many requests. Please wait a minute and try again."},
                    )
                break

    response: Response = await call_next(request)
    return response