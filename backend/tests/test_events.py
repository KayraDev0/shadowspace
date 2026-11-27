import json
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.events import _load, stream_progress
from app.core.config import Settings
from app.main import create_app
from app.models import Investigation
from app.models.enums import InvestigationStatus

Sessions = async_sessionmaker[AsyncSession]


def state(status: str, **stats: int) -> dict[str, Any]:
    return {"status": status, "tier": 1, "duration_ms": None, "errors": [], "stats": stats}


async def add_row(sessions: Sessions, status: InvestigationStatus) -> uuid.UUID:
    async with sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            status=status,
            progress=10,
            collector_status={"subdomain_dns": state("running", found=3)},
        )
        session.add(row)
        await session.commit()
        return row.id


async def change(sessions: Sessions, investigation_id: uuid.UUID, **values: Any) -> None:
    async with sessions() as session:
        await session.execute(
            update(Investigation).where(Investigation.id == investigation_id).values(**values)
        )
        await session.commit()


def parse(chunk: str) -> tuple[str, dict[str, Any]]:
    event, data = chunk.strip().split("\n")
    return event.removeprefix("event: "), json.loads(data.removeprefix("data: "))


@pytest.fixture
def client(db_sessions: Sessions) -> httpx.AsyncClient:
    app = create_app(Settings(allowed_hosts="localhost"))
    app.state.sessions = db_sessions
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost")


async def test_stream_follows_progress_and_ends(
    db_sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.api.events.HEARTBEAT_S", 0.0)
    investigation_id = await add_row(db_sessions, InvestigationStatus.RUNNING)
    first = await _load(db_sessions, investigation_id, [])
    assert first is not None
    stream = stream_progress(db_sessions, investigation_id, [], first, interval_s=0)

    assert await anext(stream) == "retry: 3000\n\n"
    event, data = parse(await anext(stream))
    assert (event, data["progress"], data["subdomains"]["found"]) == ("progress", 10, 3)

    # Nothing changed: only a keep-alive comment.
    assert await anext(stream) == ": keep-alive\n\n"

    verifying = state("running", found=5, total=5, checked=2, resolved=1)
    await change(
        db_sessions, investigation_id, progress=70, collector_status={"subdomain_dns": verifying}
    )
    event, data = parse(await anext(stream))
    assert data["subdomains"] == {"found": 5, "total": 5, "checked": 2, "resolved": 1}

    await change(db_sessions, investigation_id, status=InvestigationStatus.DONE, progress=100)
    event, data = parse(await anext(stream))
    assert (event, data["status"]) == ("end", "done")
    with pytest.raises(StopAsyncIteration):
        await anext(stream)


async def test_endpoint_closes_for_a_finished_investigation(
    client: httpx.AsyncClient, db_sessions: Sessions
) -> None:
    investigation_id = await add_row(db_sessions, InvestigationStatus.FAILED)
    async with client:
        response = await client.get(f"/api/investigations/{investigation_id}/events")
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    event, data = parse(response.text.split("\n\n")[1])
    assert (event, data["status"]) == ("end", "failed")


async def test_endpoint_enforces_allowed_hosts(
    client: httpx.AsyncClient, db_sessions: Sessions
) -> None:
    investigation_id = await add_row(db_sessions, InvestigationStatus.DONE)
    async with client:
        response = await client.get(
            f"/api/investigations/{investigation_id}/events",
            headers={"Host": "rebind.example.com"},
        )
    assert response.status_code == 400
    assert "event:" not in response.text


async def test_unknown_investigation_is_not_found(client: httpx.AsyncClient) -> None:
    async with client:
        response = await client.get(f"/api/investigations/{uuid.uuid4()}/events")
    assert response.status_code == 404
