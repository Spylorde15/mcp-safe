from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from app import models  # noqa: F401 - ensures tables are registered on Base.metadata
from app.config import settings
from app.database import Base, engine
from app.rate_limit import rate_limit_middleware
from app.routes import api_keys, auth, ingest, legal, reviews, web
from sqlalchemy.exc import IntegrityError, ProgrammingError


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    try:
    Base.metadata.create_all(bind=engine)
    except (IntegrityError, ProgrammingError):
    # Another concurrent serverless instance created the tables first
    pass
    Base.metadata.create_all(bind=engine)
    yield


is_prod = settings.ENV == "production"

app = FastAPI(
    title=settings.APP_NAME,
    docs_url=None if is_prod else "/docs",
    redoc_url=None,
    openapi_url=None if is_prod else "/openapi.json",
    lifespan=lifespan,
)
app.middleware("http")(rate_limit_middleware)
app.include_router(auth.router)
app.include_router(api_keys.router)
app.include_router(ingest.router)
app.include_router(reviews.router)
app.include_router(web.router)
app.include_router(legal.router)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

    if not is_prod and request.url.path.startswith("/docs"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "frame-ancestors 'none'"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )

    if is_prod:
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "env": settings.ENV}