import socket
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx

from app.collectors.base import InvestigationContext
from app.core.config import Settings
from app.core.dns import DnsClient
from app.core.http import HttpClient
from app.core.validation import validate_domain
from tests.fakes import FakeResolver, FakeWhois, Zone, fixture_text, load_zone
from tests.sources import mock_sources

NOW = datetime(2026, 11, 26, tzinfo=UTC)
BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
RDAP_EXAMPLE = "https://rdap.registry.test/com/v1/domain/example.com"
ContextFactory = Callable[..., InvestigationContext]
pytest_plugins = ["tests.db", "tests.redis", "tests.tier2_fixtures"]


@pytest.fixture(autouse=True)
def _no_live_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Fail loudly if a test tries to reach anything but the local database."""
    real_connect = socket.socket.connect
    real_getaddrinfo = socket.getaddrinfo
    local = {"localhost", "127.0.0.1", "::1"}

    def guarded_connect(sock: socket.socket, address: Any) -> None:
        if isinstance(address, tuple) and address[0] not in local:
            raise AssertionError(f"test tried to open a live connection to {address}")
        real_connect(sock, address)

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host not in local and host is not None:
            raise AssertionError(f"test tried to resolve {host}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    yield


@pytest.fixture(autouse=True)
def _no_real_subfinder(monkeypatch: pytest.MonkeyPatch) -> None:
    """An installed Subfinder would make live requests; pretend it is absent."""
    monkeypatch.setattr("shutil.which", lambda *args, **kwargs: None)


@pytest.fixture
async def http_client() -> AsyncIterator[HttpClient]:
    # respx matches on host names, which the guarded transport replaces with addresses.
    # tests/core/test_ssrf.py covers the guarded transport itself.
    client = HttpClient(
        Settings(http_rate_per_s=1000, http_burst=1000), transport=httpx.AsyncHTTPTransport()
    )
    yield client
    await client.aclose()


@pytest.fixture
def make_context(http_client: HttpClient) -> ContextFactory:
    def factory(
        domain: str = "example.com",
        zone: Zone | None = None,
        whois: FakeWhois | None = None,
        **kwargs: Any,
    ) -> InvestigationContext:
        resolver = FakeResolver(load_zone() if zone is None else zone)
        return InvestigationContext(
            target=validate_domain(domain),
            http=http_client,
            dns=DnsClient(resolver, retries=0),
            whois=(whois or FakeWhois()).client,
            now=NOW,
            **kwargs,
        )

    return factory


@pytest.fixture
def rdap_routes() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        router.get(BOOTSTRAP).mock(
            return_value=httpx.Response(200, text=fixture_text("rdap/bootstrap.json"))
        )
        router.get(RDAP_EXAMPLE).mock(
            return_value=httpx.Response(200, text=fixture_text("rdap/example.com.json"))
        )
        mock_sources(router)
        yield router
