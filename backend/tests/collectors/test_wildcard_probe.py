import httpx
import pytest

from app.collectors.base import CollectorResult, InvestigationContext, run_collector
from app.collectors.http_collector import HttpCollector
from app.collectors.targets_collector import Host, WildcardGroup
from app.collectors.tls_collector import Handshake, TlsCollector
from app.collectors.wildcard_data import contact_hosts
from app.collectors.wildcard_probe import STOP_AFTER, WildcardProbe
from app.core.config import Settings
from app.core.gate import AddressGate
from app.core.http import InspectionClient
from app.models.enums import AssetType
from tests.certs import issue
from tests.conftest import ContextFactory

IP = "93.184.215.14"
APEX = "example.com"
CERTIFICATE = issue(f"*.{APEX}", sans=[f"*.{APEX}"]).certificate


def full(label: str) -> str:
    return f"{label}.{APEX}"


async def public(host: str, port: int) -> list[str]:
    return [IP]


class Scan:
    """A wildcard site: names in `own` serve their own page, all others the default one."""

    def __init__(
        self,
        make_context: ContextFactory,
        members: list[str],
        own: tuple[str, ...] = (),
        silent: tuple[str, ...] = (),
        concurrency: int = 1,
    ) -> None:
        self.requested: list[str] = []
        self.handshakes: list[str] = []
        self.own = {full(n) for n in own}
        self.silent = {full(n) for n in silent}
        self.labels = ["rep", *members]
        settings = Settings(http_rate_per_s=1000, http_burst=1000)
        client = InspectionClient(settings, AddressGate(), httpx.MockTransport(self.site))
        self.ctx: InvestigationContext = make_context(inspect=client, target_resolve=public)
        self.ctx.gate.allow(IP, concurrency)
        hosts = tuple(Host(full(n), AssetType.SUBDOMAIN, (IP,), wildcard=True) for n in self.labels)
        group = WildcardGroup(APEX, full("rep"), tuple(full(n) for n in members))
        self.ctx.results["targets"] = CollectorResult(
            artifacts={"hosts": hosts, "wildcard_groups": (group,)}
        )
        self.tls = TlsCollector(self.connect, rate_per_s=1000, trust_store=lambda: None)
        self.http = HttpCollector()

    async def connect(self, address: str, server_name: str) -> Handshake:
        self.handshakes.append(server_name)
        if server_name in self.silent:
            raise OSError
        return Handshake("TLSv1.3", "TLS_AES_256_GCM_SHA384", (CERTIFICATE,))

    def site(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        self.requested.append(str(request.url))
        if host in self.silent:
            raise httpx.ConnectError("no answer", request=request)
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{host}/"})
        # The default page names the host and carries a request id.
        body = f"<title>Default</title> {host} request {len(self.requested):016x}"
        if host in self.own:
            body = f"<title>Own</title> shop of {host}"
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=body)

    async def probe(self) -> CollectorResult:
        run = await run_collector(WildcardProbe(self.tls, self.http), self.ctx)
        assert run.result.errors == []
        self.ctx.results["wildcard_probe"] = run.result
        return run.result

    def verdicts(self, result: CollectorResult) -> dict[str, str]:
        return {
            a.value.removesuffix(f".{APEX}"): a.attributes["wildcard_probe"]["verdict"]
            for a in result.assets
        }


async def test_stops_after_five_default_answers_in_a_row(make_context: ContextFactory) -> None:
    members = [f"n{i}" for i in range(9)]
    scan = Scan(make_context, members)
    result = await scan.probe()

    verdicts = scan.verdicts(result)
    assert verdicts["rep"] == "representative"
    assert [verdicts[n] for n in members] == (
        ["default_response"] * STOP_AFTER + ["not_contacted"] * 4
    )
    assert len(scan.handshakes) == 1 + STOP_AFTER
    assert result.raw["zones"][0]["stopped"] is True
    assert result.raw["counts"]["not_contacted"] == 4
    assert [h.name for h in contact_hosts(scan.ctx)] == [
        full(n) for n in ["rep", *members[:STOP_AFTER]]
    ]
    contact = {a.value: a.attributes.get("contact") for a in result.assets}
    assert (contact[full("n8")], contact[full("n0")]) == ("wildcard_skipped", None)


async def test_a_separate_site_starts_the_count_again(make_context: ContextFactory) -> None:
    members = [f"n{i}" for i in range(10)]
    scan = Scan(make_context, members, own=("n4",))
    result = await scan.probe()

    verdicts = scan.verdicts(result)
    assert verdicts["n4"] == "separate_vhost"
    assert "not_contacted" not in [verdicts[n] for n in members]
    assert verdicts["n9"] == "default_response"
    assert result.raw["zones"][0]["separate_vhost"] == [full("n4")]


async def test_a_silent_name_is_not_judged(make_context: ContextFactory) -> None:
    scan = Scan(make_context, ["quiet", "same"], silent=("quiet",))
    verdicts = scan.verdicts(await scan.probe())
    assert (verdicts["quiet"], verdicts["same"]) == ("unjudged", "default_response")


@pytest.mark.parametrize("name", ["flaky", "rep"])
async def test_a_dropped_connection_is_not_a_separate_site(
    make_context: ContextFactory, name: str
) -> None:
    scan = Scan(make_context, ["flaky", "same"])
    connect = scan.connect

    async def dropped(address: str, server_name: str) -> Handshake:
        if server_name == full(name):
            raise ConnectionResetError
        return await connect(address, server_name)

    scan.tls = TlsCollector(dropped, rate_per_s=1000, trust_store=lambda: None)
    verdicts = scan.verdicts(await scan.probe())
    assert verdicts["flaky"] == "unjudged"
    # Without a complete answer from the representative nothing can be compared.
    assert verdicts["same"] == ("unjudged" if name == "rep" else "default_response")


async def test_a_batch_is_judged_in_order(make_context: ContextFactory) -> None:
    members = [f"n{i}" for i in range(9)]
    scan = Scan(make_context, members, concurrency=3)
    verdicts = scan.verdicts(await scan.probe())
    # The stop falls inside the second batch, which was contacted as a whole.
    assert [verdicts[n] for n in members] == ["default_response"] * 6 + ["not_contacted"] * 3


async def test_hosts_are_contacted_once_and_defaults_are_not_findings(
    make_context: ContextFactory,
) -> None:
    members = ["own", *(f"n{i}" for i in range(7))]
    scan = Scan(make_context, members, own=("own",))
    await scan.probe()
    tls = await run_collector(scan.tls, scan.ctx)
    web = await run_collector(scan.http, scan.ctx)

    assert len(scan.handshakes) == len(set(scan.handshakes)) == 7
    assert len(scan.requested) == len(set(scan.requested))
    assert not any(full("n6") in url for url in scan.requested)
    # Every contacted host stays listed; the findings name only those with their own answer.
    assert len(tls.result.raw["hosts"]) == len(web.result.raw["hosts"]) == 7
    expected = [full("rep"), full("own")]
    assert sorted(e["host"] for e in tls.result.raw["self_signed"]["names"]) == sorted(expected)
    assert sorted(e["host"] for e in web.result.raw["missing_hsts"]["names"]) == sorted(expected)


async def test_without_weak_wildcard_names_nothing_is_contacted(
    make_context: ContextFactory,
) -> None:
    ctx = make_context()
    ctx.results["targets"] = CollectorResult()
    probe = WildcardProbe(TlsCollector(trust_store=lambda: None), HttpCollector())
    run = await run_collector(probe, ctx)
    assert (run.result.assets, run.result.raw["zones"]) == ([], [])
