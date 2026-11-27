import asyncio
import ssl
import warnings
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from app.analyzers.risk_engine import evaluate
from app.collectors.base import CollectorResult, CollectorRun, RunStatus, run_collector
from app.collectors.certificates import analyse, name_matches
from app.collectors.targets_collector import Host
from app.collectors.tls_collector import (
    Connector,
    Handshake,
    HandshakeError,
    TlsCollector,
    tcp_handshake,
)
from app.collectors.trust import TrustStore, default_trust_store, load_bundle
from app.models.enums import AssetType, RelationType
from tests.certs import Issued, issue, server_context, tls_server
from tests.conftest import ContextFactory
from tests.fakes import FIXTURES

IP = "93.184.215.14"
NAME = "www.example.com"


async def public(host: str, port: int) -> list[str]:
    return [IP]


def host(name: str = NAME) -> Host:
    return Host(name, AssetType.SUBDOMAIN, (IP,))


async def collect(
    make_context: ContextFactory,
    connector: Connector,
    hosts: tuple[Host, ...] = (host(),),
    trust: TrustStore | None = None,
    **context: Any,
) -> CollectorRun:
    context.setdefault("target_resolve", public)
    ctx = make_context(**context)
    ctx.results["targets"] = CollectorResult(artifacts={"hosts": hosts})
    # Certificates are issued relative to the real clock.
    object.__setattr__(ctx, "now", datetime.now(UTC))
    collector = TlsCollector(
        connector, attempt_timeout_s=0.5, rate_per_s=1000, trust_store=lambda: trust
    )
    return await run_collector(collector, ctx)


def local(port: int) -> Connector:
    """A real handshake with the local test server, whatever address was checked."""

    async def connect(address: str, server_name: str) -> Handshake:
        assert address == IP
        return await tcp_handshake("127.0.0.1", port, server_name)

    return connect


async def against(
    make_context: ContextFactory,
    tmp_path: Path,
    leaf: Issued,
    chain: tuple[Issued, ...] = (),
    trusted: tuple[Issued, ...] = (),
) -> tuple[dict[str, Any], CollectorRun]:
    store = TrustStore(root.certificate for root in trusted) if trusted else None
    async with tls_server(server_context(tmp_path, leaf, chain)) as server:
        run = await collect(make_context, local(server.port), trust=store)
    assert run.status is RunStatus.DONE, run.result.errors
    assert server.server_names == [NAME]
    return run.result.raw["hosts"][0], run


def found(run: CollectorRun) -> set[str]:
    return {
        key
        for key, value in run.result.raw.items()
        if isinstance(value, dict) and value.get("count")
    }


async def test_valid_chain(make_context: ContextFactory, tmp_path: Path) -> None:
    root = issue("Test Root", ca=True)
    middle = issue("Test Intermediate", issuer=root, ca=True)
    leaf = issue(NAME, issuer=middle, sans=[NAME, "example.com"])

    record, run = await against(make_context, tmp_path, leaf, (middle,))

    assert record["status"] == "ok"
    assert record["protocol"] == "TLSv1.3"
    assert record["cipher"].startswith("TLS_")
    certificate = record["certificate"]
    assert certificate["subject_cn"] == NAME
    assert certificate["issuer_cn"] == "Test Intermediate"
    assert certificate["sans"] == [NAME, "example.com"]
    assert (certificate["key_type"], certificate["key_bits"]) == ("EC", 256)
    assert certificate["signature_hash"] == "sha256"
    assert [c["subject_cn"] for c in record["chain"]] == ["Test Intermediate"]
    assert (record["self_signed"], record["hostname_match"], record["expired"]) == (
        False,
        True,
        False,
    )
    assert 88 <= record["days_left"] <= 90
    assert run.result.raw["checked"] == 1
    assert found(run) == set()
    (cert_asset,) = (a for a in run.result.assets if a.type is AssetType.CERT)
    assert cert_asset.value == certificate["sha256"]
    (edge,) = run.result.relations
    assert (edge.type, edge.target.value) == (RelationType.ISSUED_FOR, NAME)
    (summary,) = (a.attributes["tls"] for a in run.result.assets if a.type is AssetType.SUBDOMAIN)
    assert (summary["status"], summary["problems"]) == ("ok", [])


async def test_expired_certificate(make_context: ContextFactory, tmp_path: Path) -> None:
    root = issue("Test Root", ca=True)
    leaf = issue(
        NAME,
        issuer=root,
        sans=[NAME],
        not_before=datetime.now(UTC) - timedelta(days=100),
        not_after=datetime.now(UTC) - timedelta(days=3),
    )
    record, run = await against(make_context, tmp_path, leaf)
    assert found(run) == {"expired"}
    assert record["days_left"] == -4


@pytest.mark.parametrize(("days", "expected"), [(13, {"expiring"}), (15, set())])
async def test_expiring_soon(
    days: int, expected: set[str], make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    leaf = issue(NAME, issuer=root, sans=[NAME], not_after=datetime.now(UTC) + timedelta(days))
    _, run = await against(make_context, tmp_path, leaf)
    assert found(run) == expected


async def test_self_signed_certificate(make_context: ContextFactory, tmp_path: Path) -> None:
    _, run = await against(make_context, tmp_path, issue(NAME, sans=[NAME]))
    assert found(run) == {"self_signed"}


async def test_hostname_mismatch(make_context: ContextFactory, tmp_path: Path) -> None:
    root = issue("Test Root", ca=True)
    leaf = issue("other.test", issuer=root, sans=["other.test", "*.other.test"])
    _, run = await against(make_context, tmp_path, leaf)
    assert found(run) == {"hostname_mismatch"}
    assert run.result.raw["hostname_mismatch"]["names"] == [
        {"host": NAME, "subject_cn": "other.test", "sans": ["other.test", "*.other.test"]}
    ]


async def test_common_name_alone_does_not_match(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    _, run = await against(make_context, tmp_path, issue(NAME, issuer=root))
    assert found(run) == {"hostname_mismatch"}


@pytest.mark.parametrize(
    ("name", "pattern", "matches"),
    [
        ("www.example.com", "www.example.com", True),
        ("WWW.Example.com.", "www.example.com", True),
        ("www.example.com", "*.example.com", True),
        ("a.b.example.com", "*.example.com", False),
        ("example.com", "*.example.com", False),
        ("example.com", "*.com", False),
        ("www.example.com", "w*.example.com", False),
        ("wrong.host.example.com", "*.example.com", False),
    ],
)
def test_name_matching(name: str, pattern: str, matches: bool) -> None:
    assert name_matches(name, [pattern]) is matches


async def test_weak_rsa_key(make_context: ContextFactory, tmp_path: Path) -> None:
    root = issue("Test Root", ca=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    leaf = issue(NAME, issuer=root, sans=[NAME], key=key)
    context = server_context_allowing_weak(tmp_path, leaf)
    async with tls_server(context) as server:
        run = await collect(make_context, local(server.port))
    assert found(run) == {"weak_key"}
    assert run.result.raw["weak_key"]["names"][0]["certificates"][0]["key_bits"] == 1024


def server_context_allowing_weak(directory: Path, leaf: Issued) -> ssl.SSLContext:
    certificate = directory / "weak.pem"
    certificate.write_bytes(leaf.pem)
    certificate.with_suffix(".key").write_bytes(leaf.key_pem)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.load_cert_chain(certificate, certificate.with_suffix(".key"))
    return context


@pytest.mark.parametrize("version", ["TLSv1", "TLSv1_1"])
async def test_legacy_protocol_is_negotiated_and_reported(
    version: str, make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    leaf = issue(NAME, issuer=root, sans=[NAME])
    context = server_context_allowing_weak(tmp_path, leaf)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = context.maximum_version = ssl.TLSVersion[version]
    async with tls_server(context) as server:
        run = await collect(make_context, local(server.port))
    assert found(run) == {"legacy_protocol"}
    expected = {"TLSv1": "TLSv1", "TLSv1_1": "TLSv1.1"}[version]
    assert run.result.raw["legacy_protocol"]["names"] == [{"host": NAME, "protocol": expected}]


def fixture_certificate(name: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate((FIXTURES / "tls" / name).read_bytes())


def test_sha1_signature_on_leaf_or_intermediate() -> None:
    signed = fixture_certificate("sha1-signed.pem")
    now = datetime.now(UTC)
    as_leaf = analyse("sha1.example.com", [signed], now)
    assert as_leaf["weak_signatures"] == [{"subject": "CN=sha1.example.com", "hash": "sha1"}]

    modern = issue("sha1.example.com", sans=["sha1.example.com"]).certificate
    as_intermediate = analyse("sha1.example.com", [modern, signed], now)
    assert [w["hash"] for w in as_intermediate["weak_signatures"]] == ["sha1"]


def test_sha1_signature_of_a_root_is_ignored() -> None:
    modern = issue("a.example.com", sans=["a.example.com"]).certificate
    root = fixture_certificate("sha1-root.pem")
    assert analyse("a.example.com", [modern, root], datetime.now(UTC))["weak_signatures"] == []


def refusing(error: Exception) -> Connector:
    async def connect(address: str, server_name: str) -> Handshake:
        raise error

    return connect


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ConnectionRefusedError(), "closed"),
        (OSError("network unreachable"), "unreachable"),
        (HandshakeError("alert"), "handshake_failed"),
    ],
)
async def test_failures_are_states_not_errors(
    error: Exception, status: str, make_context: ContextFactory
) -> None:
    run = await collect(make_context, refusing(error))
    assert run.status is RunStatus.DONE
    assert run.result.errors == []
    assert run.result.raw["hosts"] == [
        {"host": NAME, "status": status}
        | ({"reason": "alert"} if status == "handshake_failed" else {})
    ]
    assert run.result.raw["checked"] is None
    assert bool(run.result.warnings) == (status == "handshake_failed")


async def test_timeout(make_context: ContextFactory) -> None:
    async def hang(address: str, server_name: str) -> Handshake:
        await asyncio.Event().wait()
        raise AssertionError

    run = await collect(make_context, hang)
    assert run.result.raw["hosts"][0]["status"] == "unreachable"


async def test_closed_port_with_a_real_socket(make_context: ContextFactory) -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    run = await collect(make_context, local(port))
    assert run.result.raw["hosts"][0]["status"] == "closed"


@asynccontextmanager
async def raw_server(reply: bytes) -> AsyncIterator[int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(100)
        writer.write(reply)
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


@pytest.mark.parametrize("reply", [b"", b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\x00" * 500])
async def test_broken_server(reply: bytes, make_context: ContextFactory) -> None:
    async with raw_server(reply) as port:
        run = await collect(make_context, local(port))
    assert run.result.raw["hosts"][0]["status"] == "handshake_failed"


@pytest.mark.parametrize("addresses", [["127.0.0.1"], ["10.0.0.5"], [IP, "169.254.169.254"]])
async def test_ssrf_check_applies_at_connect_time(
    addresses: list[str], make_context: ContextFactory
) -> None:
    async def rebound(name: str, port: int) -> list[str]:
        return addresses

    run = await collect(make_context, refusing(AssertionError()), target_resolve=rebound)
    assert run.status is RunStatus.DONE
    assert run.result.raw["hosts"] == [{"host": NAME, "status": "blocked"}]


async def test_exactly_one_handshake_per_host_and_one_at_a_time_per_address(
    make_context: ContextFactory,
) -> None:
    seen: list[str] = []
    active = peak = 0

    async def connect(address: str, server_name: str) -> Handshake:
        nonlocal active, peak
        seen.append(server_name)
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        raise HandshakeError("no")

    names = [f"{n}.example.com" for n in "abcd"]
    await collect(make_context, connect, tuple(host(n) for n in names))
    assert sorted(seen) == names
    assert peak == 1


async def test_no_hosts(make_context: ContextFactory) -> None:
    run = await collect(make_context, refusing(AssertionError()), ())
    assert run.status is RunStatus.DONE
    assert (run.result.raw["checked"], run.result.raw["hosts"], run.result.assets) == (
        None,
        [],
        [],
    )


async def test_skipped_where_nothing_may_be_contacted(make_context: ContextFactory) -> None:
    run = await collect(make_context, refusing(AssertionError()), target_resolve=None)
    assert run.status is RunStatus.SKIPPED
    assert run.result.warnings == ["contact_unavailable"]


def untrusted_root_issuers(run: CollectorRun) -> list[str]:
    return [e["top_issuer"] for e in run.result.raw["untrusted_root"]["names"]]


async def test_chain_to_a_trusted_root(make_context: ContextFactory, tmp_path: Path) -> None:
    root = issue("Test Root", ca=True)
    middle = issue("Test Intermediate", issuer=root, ca=True)
    leaf = issue(NAME, issuer=middle, sans=[NAME])
    record, run = await against(make_context, tmp_path, leaf, (middle,), trusted=(root,))
    assert record["trusted_chain"] is True
    assert found(run) == set()
    assert run.result.warnings == []


@pytest.mark.parametrize("send_root", [True, False])
async def test_chain_to_an_unknown_root(
    send_root: bool, make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Unknown Root", ca=True)
    leaf = issue(NAME, issuer=root, sans=[NAME])
    chain = (root,) if send_root else ()
    other = issue("Test Root", ca=True)
    record, run = await against(make_context, tmp_path, leaf, chain, trusted=(other,))
    assert record["trusted_chain"] is False
    assert found(run) == {"untrusted_root"}
    assert untrusted_root_issuers(run) == ["CN=Unknown Root"]


async def test_missing_intermediate_does_not_reach_the_root(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    middle = issue("Test Intermediate", issuer=root, ca=True)
    leaf = issue(NAME, issuer=middle, sans=[NAME])
    _, run = await against(make_context, tmp_path, leaf, trusted=(root,))
    assert found(run) == {"untrusted_root"}


async def test_self_signed_is_reported_only_as_self_signed(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    record, run = await against(make_context, tmp_path, issue(NAME, sans=[NAME]), trusted=(root,))
    assert record["trusted_chain"] is False
    assert found(run) == {"self_signed"}


async def test_expired_certificate_of_a_trusted_root_is_not_untrusted(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    past = datetime.now(UTC) - timedelta(days=400)
    root = issue("Test Root", ca=True, not_before=past, not_after=past + timedelta(days=30))
    leaf = issue(NAME, issuer=root, sans=[NAME], not_before=past, not_after=past + timedelta(1))
    _, run = await against(make_context, tmp_path, leaf, trusted=(root,))
    assert found(run) == {"expired"}


def test_a_forged_issuer_name_is_not_enough() -> None:
    real = issue("Test Root", ca=True)
    impostor = issue("Test Root", ca=True)
    leaf = issue(NAME, issuer=impostor, sans=[NAME])
    store = TrustStore([real.certificate])
    assert store.chains_to_root([leaf.certificate, impostor.certificate]) is False


def test_an_intermediate_must_be_a_certificate_authority() -> None:
    root = issue("Test Root", ca=True)
    ordinary = issue("shop.example.com", issuer=root)
    leaf = issue(NAME, issuer=ordinary, sans=[NAME])
    store = TrustStore([root.certificate])
    assert store.chains_to_root([leaf.certificate, ordinary.certificate]) is False


def test_cross_signed_and_looping_certificates() -> None:
    root = issue("Test Root", ca=True)
    first = issue("Loop A", ca=True)
    second = issue("Loop B", issuer=first, ca=True)
    back = issue("Loop A", issuer=second, ca=True, key=first.key)
    leaf = issue(NAME, issuer=first, sans=[NAME])
    store = TrustStore([root.certificate])
    chain = [leaf, second, back, first]
    assert store.chains_to_root([c.certificate for c in chain]) is False


def test_sha1_signed_chains_can_still_be_followed() -> None:
    root = fixture_certificate("sha1-root.pem")
    leaf = fixture_certificate("sha1-signed.pem")
    assert TrustStore([root]).chains_to_root([leaf]) is True


async def test_without_a_trust_store_nothing_is_claimed(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Test Root", ca=True)
    record, run = await against(make_context, tmp_path, issue(NAME, issuer=root, sans=[NAME]))
    assert record["trusted_chain"] is None
    assert found(run) == set()
    assert run.result.warnings == ["trust_store_unavailable"]


def test_sha1_signature_from_the_wrong_key_is_refused() -> None:
    leaf = fixture_certificate("sha1-signed.pem")
    impostor = issue("Old Test Root", ca=True, key=rsa.generate_private_key(65537, 2048))
    assert TrustStore([impostor.certificate]).chains_to_root([leaf]) is False


def test_one_unreadable_root_does_not_empty_the_store() -> None:
    broken = b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"
    good = (FIXTURES / "tls" / "sha1-root.pem").read_bytes()
    assert len(load_bundle(broken + good)) == 1


def test_default_store_is_the_certifi_list() -> None:
    store = default_trust_store()
    assert store is not None
    assert store.describe() == {
        "name": "certifi (Mozilla root list)",
        "version": certifi.__version__,
        "roots": len(store),
    }
    assert len(store) == Path(certifi.where()).read_text().count("BEGIN CERTIFICATE")


async def test_trust_store_version_is_part_of_the_evidence(
    make_context: ContextFactory, tmp_path: Path
) -> None:
    root = issue("Unknown Root", ca=True)
    store = TrustStore([issue("Test Root", ca=True).certificate], name="test", version="7")
    leaf = issue(NAME, issuer=root, sans=[NAME])
    async with tls_server(server_context(tmp_path, leaf)) as server:
        run = await collect(make_context, local(server.port), trust=store)
    (match,) = evaluate({"tls": run.result.raw})
    assert match.rule.id == "TLS-008"
    assert match.evidence["tls.trust_store"] == {"name": "test", "version": "7", "roots": 1}


@pytest.mark.parametrize(
    ("error", "reset"), [(ConnectionResetError(), True), (TimeoutError(), False)]
)
async def test_a_reset_is_told_apart_from_silence(
    error: Exception, reset: bool, make_context: ContextFactory
) -> None:
    async def connect(address: str, server_name: str) -> Handshake:
        raise error

    ctx = make_context(target_resolve=public)
    collector = TlsCollector(connect, rate_per_s=1000, retry_delay_s=(0, 0))
    record = await collector.check(ctx, host(), None)
    assert (record["status"], record.get("reset", False)) == ("unreachable", reset)
