"""One TLS handshake with port 443 of every selected host. Tier 1.

Nothing is sent after the handshake, and there is no version or cipher probing: the
protocol and cipher are what this single handshake agreed on.

pyOpenSSL is used here only, because Python 3.12 has no public way to get the chain a
server sent. Certificates are read with `cryptography` (`certificates.py`).
"""

import asyncio
import contextlib
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import SSL

from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.collectors.certificates import analyse
from app.collectors.targets_collector import Host, for_each_host
from app.collectors.trust import TrustStore, default_trust_store
from app.collectors.wildcard_data import contact_hosts, probe_data
from app.core.messages import message
from app.core.netguard import BlockedAddressError, connect_checked
from app.core.ports import (
    CONNECT_TIMEOUT_S,
    PortState,
    PortUnavailableError,
    was_dropped,
    was_reset,
)
from app.core.ratelimit import HostRateLimiter
from app.core.tiers import Tier, ensure_host_allowed
from app.models.enums import AssetType, RelationType

PORT = 443
_CONCURRENCY = 10
_HANDSHAKE_TIMEOUT_S = 8.0
# Safety net around a connector, which enforces the two limits above itself.
_ATTEMPT_TIMEOUT_S = CONNECT_TIMEOUT_S + _HANDSHAKE_TIMEOUT_S + 2
# A handshake with a long certificate chain is a few dozen kilobytes.
_MAX_HANDSHAKE_BYTES = 512_000
_CHUNK = 16_384
LEGACY_PROTOCOLS = frozenset({"TLSv1", "TLSv1.1"})


class TlsStatus(StrEnum):
    OK = "ok"
    # Port 443 refused the connection: there is no HTTPS here, which is not an error.
    CLOSED = "closed"
    UNREACHABLE = "unreachable"
    HANDSHAKE_FAILED = "handshake_failed"
    BLOCKED = "blocked"


class HandshakeError(Exception):
    pass


class HandshakeCutError(HandshakeError):
    """The connection ended before the handshake completed."""


class HandshakeTimeoutError(HandshakeError):
    pass


# A reset or cut connection. Timeouts and TLS alerts are not retried.
_CUT = (HandshakeCutError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
_RETRY_DELAY_S = (1.0, 2.0)


@dataclass(frozen=True)
class Handshake:
    protocol: str
    cipher: str
    # As sent by the server, leaf first.
    chain: tuple[x509.Certificate, ...]
    # The key exchange group; None for TLS 1.2 without (EC)DHE.
    group: str | None = None


# (checked address, server name) -> the result of one handshake
Connector = Callable[[str, str], Awaitable[Handshake]]


def _client_context(classic: bool = False) -> SSL.Context:
    """Accepts old protocols, weak keys and any certificate, so they can be reported."""
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    context.set_min_proto_version(SSL.TLS1_VERSION)
    context.set_cipher_list(b"DEFAULT:@SECLEVEL=0")
    context.set_verify(SSL.VERIFY_NONE)
    if classic:
        context.set_tmp_ecdh(ec.SECP256R1())
    return context


async def _flush(connection: SSL.Connection, writer: asyncio.StreamWriter) -> None:
    while True:
        try:
            writer.write(connection.bio_read(_CHUNK))
        except SSL.WantReadError:
            break
    await writer.drain()


async def handshake_over(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    server_name: str,
    *,
    classic: bool = False,
) -> Handshake:
    connection = SSL.Connection(_client_context(classic), None)
    connection.set_tlsext_host_name(server_name.encode("ascii"))
    connection.set_connect_state()
    received = 0
    try:
        while True:
            try:
                connection.do_handshake()
                break
            except SSL.WantReadError:
                await _flush(connection, writer)
                data = await reader.read(_CHUNK)
                received += len(data)
                if not data:
                    raise HandshakeCutError("connection closed during the handshake") from None
                if received > _MAX_HANDSHAKE_BYTES:
                    raise HandshakeError("the handshake is too long") from None
                connection.bio_write(data)
        # The handshake is complete: losing the connection now must not repeat it.
        with contextlib.suppress(ConnectionError):
            await _flush(connection, writer)
        chain = connection.get_peer_cert_chain(as_cryptography=True)
    except SSL.Error as exc:
        raise HandshakeError(_reason(exc)) from exc
    except ValueError as exc:
        raise HandshakeError("the server sent a certificate that cannot be read") from exc
    if not chain:
        raise HandshakeError("the server sent no certificate")
    return Handshake(
        connection.get_protocol_version_name(),
        connection.get_cipher_name() or "",
        tuple(chain),
        connection.get_group_name(),
    )


def _reason(error: SSL.Error) -> str:
    try:
        return str(error.args[0][-1][-1])
    except (IndexError, TypeError):
        return "TLS error"


async def tcp_handshake(
    address: str,
    port: int,
    server_name: str,
    *,
    connect_timeout_s: float = CONNECT_TIMEOUT_S,
    handshake_timeout_s: float = _HANDSHAKE_TIMEOUT_S,
    classic: bool = False,
) -> Handshake:
    """`address` must come from the address check (`connect_checked`)."""
    try:
        async with asyncio.timeout(connect_timeout_s):
            reader, writer = await asyncio.open_connection(address, port)
    except TimeoutError as exc:
        raise PortUnavailableError(PortState.NO_ANSWER) from exc
    except ConnectionRefusedError as exc:
        raise PortUnavailableError(PortState.REFUSED) from exc
    try:
        async with asyncio.timeout(handshake_timeout_s):
            return await handshake_over(reader, writer, server_name, classic=classic)
    except TimeoutError as exc:
        # The port is open; only this handshake got no answer.
        raise HandshakeTimeoutError("the handshake timed out") from exc
    finally:
        writer.close()


async def _connect(address: str, server_name: str) -> Handshake:
    return await tcp_handshake(address, PORT, server_name)


async def _connect_classic(address: str, server_name: str) -> Handshake:
    return await tcp_handshake(address, PORT, server_name, classic=True)


class TlsCollector(BaseCollector):
    name = "tls"
    namespace = "tls"
    tier = Tier.LIGHT
    timeout_s = 300.0
    depends_on = ("targets",)
    # `asn` sets how many connections an address may get; the probe examines some hosts.
    after = ("asn", "wildcard_probe")

    def __init__(
        self,
        connector: Connector = _connect,
        *,
        attempt_timeout_s: float = _ATTEMPT_TIMEOUT_S,
        budget_s: float | None = None,
        rate_per_s: float = 5.0,
        trust_store: Callable[[], TrustStore | None] = default_trust_store,
        retry_delay_s: tuple[float, float] = _RETRY_DELAY_S,
        classic_connector: Connector | None = None,
    ) -> None:
        """`classic_connector` makes the retry; a replaced `connector` also serves for it."""
        self._retry_delay_s = retry_delay_s
        self._connector = connector
        if classic_connector is None:
            classic_connector = _connect_classic if connector is _connect else connector
        self._classic_connector = classic_connector
        self._trust_store = trust_store
        self._timeout = attempt_timeout_s
        self._budget_s = self.timeout_s - 15 if budget_s is None else budget_s
        # Per address, for the many names that may share one server.
        self._limiter = HostRateLimiter(rate_per_s, 3)

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        if ctx.target_resolve is None:
            return CollectorResult(skipped=True, warnings=[message("contact_unavailable")])
        hosts = contact_hosts(ctx)
        probed = probe_data(ctx)
        records: dict[str, dict[str, Any]] = {}
        trust = await self.load_trust()

        async def work(host: Host) -> None:
            record = probed.tls.get(host.name) or await self.check(ctx, host, trust)
            if host.name in probed.defaults:
                record = {**record, "wildcard_default": True}
            records[host.name] = record

        done = await for_each_host(
            ctx, hosts, work, concurrency=_CONCURRENCY, budget_s=self._budget_s
        )
        result = CollectorResult()
        if done < len(hosts):
            result.warnings.append(message("contact_incomplete", checked=done, total=len(hosts)))
        ordered = [(host, records[host.name]) for host in hosts if host.name in records]
        failed = sum(r["status"] == TlsStatus.HANDSHAKE_FAILED for _, r in ordered)
        if failed:
            result.warnings.append(message("tls_handshake_failures", count=failed))
        if trust is None and any(r["status"] == TlsStatus.OK for _, r in ordered):
            result.warnings.append(message("trust_store_unavailable"))
        result.raw = build_facts([record for _, record in ordered])
        # Which root list judged the chains; part of the evidence of that finding.
        result.raw["trust_store"] = None if trust is None else trust.describe()
        for host, record in ordered:
            _add_assets(result, host, record)
        return result

    async def load_trust(self) -> TrustStore | None:
        return await asyncio.to_thread(self._trust_store)

    async def check(
        self, ctx: InvestigationContext, host: Host, trust: TrustStore | None
    ) -> dict[str, Any]:
        assert ctx.target_resolve is not None
        ensure_host_allowed(host.name)

        def skip_unavailable(address: str) -> None:
            if state := ctx.ports.get(address, PORT):
                raise PortUnavailableError(state)

        async def once(address: str) -> Handshake:
            # No rate limit wait for a port that will not be tried.
            skip_unavailable(address)
            await self._limiter.acquire(address)
            async with ctx.gate.slot(address):
                # Another name may have found out while this one was waiting.
                skip_unavailable(address)
                try:
                    async with asyncio.timeout(self._timeout):
                        connect = self._classic_connector if retried else self._connector
                        handshake = await connect(address, host.name)
                except PortUnavailableError as exc:
                    ctx.ports.mark(address, PORT, exc.state)
                    if exc.state is PortState.NO_ANSWER:
                        ctx.gate.record(address, dropped=True)
                    raise
                except HandshakeError as exc:
                    # The TCP connection was made.
                    ctx.ports.mark_open(address, PORT)
                    dropped = isinstance(exc, HandshakeCutError | HandshakeTimeoutError)
                    ctx.gate.record(address, dropped=dropped)
                    raise
                except (OSError, TimeoutError) as exc:
                    if was_dropped(exc):
                        ctx.gate.record(address, dropped=True)
                    raise
                ctx.ports.mark_open(address, PORT)
                ctx.gate.record(address, dropped=False)
                return handshake

        retried = False
        # How the last attempt ended, if it never got as far as an answer.
        unanswered = False

        async def attempt(address: str) -> tuple[str, Handshake]:
            nonlocal retried, unanswered
            while True:
                try:
                    return address, await once(address)
                except PortUnavailableError:
                    raise
                except (HandshakeError, OSError, TimeoutError) as exc:
                    unanswered = was_dropped(exc) or isinstance(
                        exc, HandshakeCutError | HandshakeTimeoutError
                    )
                    # Once per host, whichever of its addresses it was.
                    if retried or not isinstance(exc, _CUT):
                        raise
                    retried = True
                # The gate is free while waiting.
                await asyncio.sleep(random.uniform(*self._retry_delay_s))

        record: dict[str, Any] = {"host": host.name}

        def classic() -> dict[str, Any]:
            return {"classic_retry": True} if retried else {}

        try:
            address, handshake = await connect_checked(
                host.name,
                PORT,
                attempt,
                resolve=ctx.target_resolve,
                retry_on=(OSError, TimeoutError),
            )
        except BlockedAddressError:
            return {**record, **classic(), "status": TlsStatus.BLOCKED.value}
        except PortUnavailableError as exc:
            status = TlsStatus.CLOSED if exc.state is PortState.REFUSED else TlsStatus.UNREACHABLE
            return {**record, **classic(), "status": status.value}
        except ConnectionRefusedError:
            return {**record, **classic(), "status": TlsStatus.CLOSED.value}
        except (OSError, TimeoutError) as exc:
            unreachable = {**record, **classic(), "status": TlsStatus.UNREACHABLE.value}
            # A reset says that something is there, unlike silence.
            return {**unreachable, "reset": True} if was_reset(exc) else unreachable
        except HandshakeError as exc:
            failed = {
                **record,
                **classic(),
                "status": TlsStatus.HANDSHAKE_FAILED.value,
                "reason": str(exc),
            }
            # Cut off or timed out: not an answer the site would give every time.
            return {**failed, "incomplete": True} if unanswered else failed
        try:
            details = analyse(host.name, list(handshake.chain), ctx.now, trust)
        except ValueError:
            reason = "the server sent a certificate that cannot be read"
            return {
                **record,
                **classic(),
                "status": TlsStatus.HANDSHAKE_FAILED.value,
                "reason": reason,
            }
        return {
            **record,
            **classic(),
            "status": TlsStatus.OK.value,
            "address": address,
            "protocol": handshake.protocol,
            "cipher": handshake.cipher,
            "group": handshake.group,
            **details,
        }


_PROBLEMS = (
    "expired",
    "expiring",
    "self_signed",
    "untrusted_root",
    "hostname_mismatch",
    "weak_key",
    "weak_signature",
    "legacy_protocol",
)


def problems(record: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Problem name -> what to show for this host."""
    if record["status"] != TlsStatus.OK:
        return {}
    certificate = record["certificate"]
    found: dict[str, dict[str, Any]] = {}
    for key in ("expired", "expiring"):
        if record[key]:
            found[key] = {"not_after": certificate["not_after"], "days_left": record["days_left"]}
    if record["self_signed"]:
        found["self_signed"] = {"subject": certificate["subject"]}
    elif record["trusted_chain"] is False:
        # A self-signed certificate is untrusted by definition and reported as such only.
        top = record["chain"][-1] if record["chain"] else certificate
        found["untrusted_root"] = {
            "issuer": certificate["issuer"],
            "top_issuer": top["issuer"],
            "certificates_sent": 1 + len(record["chain"]),
        }
    if record["hostname_match"] is False:
        found["hostname_mismatch"] = {
            "subject_cn": certificate["subject_cn"],
            "sans": (certificate["sans"] or [])[:10],
        }
    if record["weak_keys"]:
        found["weak_key"] = {"certificates": record["weak_keys"]}
    if record["weak_signatures"]:
        found["weak_signature"] = {"certificates": record["weak_signatures"]}
    if record["protocol"] in LEGACY_PROTOCOLS:
        found["legacy_protocol"] = {"protocol": record["protocol"]}
    if record.get("classic_retry"):
        # What was agreed on may differ from what the first, larger offer would have got.
        negotiated = {key: record.get(key) for key in ("protocol", "group", "cipher")}
        for evidence in found.values():
            evidence["classic_key_exchange_retry"] = negotiated
    return found


def build_facts(records: list[dict[str, Any]]) -> dict[str, Any]:
    checked = sum(r["status"] == TlsStatus.OK for r in records)
    facts: dict[str, Any] = {
        # None: nothing could be examined, so the category gets no grade.
        "checked": checked or None,
        "counts": {s.value: sum(r["status"] == s for r in records) for s in TlsStatus},
        "hosts": records,
    }
    # A host answering like its wildcard's representative is not a finding of its own.
    found = [(r["host"], problems(r)) for r in records if not r.get("wildcard_default")]
    for key in _PROBLEMS:
        names = [{"host": host, **p[key]} for host, p in found if key in p]
        facts[key] = {"count": len(names), "names": names}
    return facts


def _add_assets(result: CollectorResult, host: Host, record: dict[str, Any]) -> None:
    summary: dict[str, Any] = {"status": record["status"]}
    ok = record["status"] == TlsStatus.OK
    if ok:
        summary |= {
            "protocol": record["protocol"],
            "days_left": record["days_left"],
            "problems": list(problems(record)),
        }
    asset = AssetIn(type=host.asset_type, value=host.name, attributes={"tls": summary})
    result.assets.append(asset)
    if ok:
        certificate = record["certificate"]
        attributes = {
            key: certificate[key] for key in ("subject_cn", "issuer_cn", "issuer_org", "not_after")
        }
        node = AssetIn(type=AssetType.CERT, value=certificate["sha256"], attributes=attributes)
        result.link(node, AssetRef(type=host.asset_type, value=host.name), RelationType.ISSUED_FOR)
