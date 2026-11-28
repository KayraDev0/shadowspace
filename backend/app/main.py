from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__
from app.analyzers.risk_engine import default_rules
from app.api import (
    assets,
    diff,
    events,
    findings,
    graph,
    health,
    investigations,
    reports,
    verifications,
)
from app.core.config import Settings, get_settings
from app.core.db import get_engine, get_sessionmaker
from app.core.dns import DnsClient, build_resolver
from app.core.logging import configure_logging
from app.core.tier2 import AuthoritativeLocator
from app.services.queue import ArqJobQueue, create_redis
from app.services.registry import build_collectors


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    default_rules()  # fail at startup if a rule file is invalid

    # Investigations run in the worker process; the API only queues them.
    redis = create_redis(settings.redis_url)
    app.state.sessions = get_sessionmaker()
    app.state.queue = ArqJobQueue(redis)
    try:
        yield
    finally:
        await redis.aclose()
        await get_engine().dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title="ShadowSpace API", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.collectors = build_collectors()
    # Ownership checks ask the zone's real nameservers, at public addresses only.
    app.state.nameservers = AuthoritativeLocator(
        DnsClient(build_resolver(settings), retries=settings.dns_retries)
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)
    routers = (
        health,
        investigations,
        events,
        assets,
        findings,
        graph,
        diff,
        reports,
        verifications,
    )
    for module in routers:
        app.include_router(module.router)
    return app


app = create_app()
