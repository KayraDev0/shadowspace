"""Does a host offer TLS? Decided from the TLS and the web step together.

"Not offered" needs the host to answer over HTTP while the TCP connection to port 443
is refused, or gets no answer. A reset, a handshake that times out or fails, and a host
that answers on neither port settle nothing.

Applied to the stored facts before rules, grades and the UI read them, so the three
agree. The stored evidence stays as the collectors wrote it.
"""

from collections.abc import Mapping
from enum import StrEnum
from typing import Any

from app.analyzers.risk_engine import Facts


class Offer(StrEnum):
    """The web view of port 443."""

    OFFERED = "offered"
    # Not offered: the connection is refused (certain) or unanswered (very likely).
    REFUSED = "refused"
    SILENT = "silent"
    UNKNOWN = "unknown"


class TlsCoverage(StrEnum):
    """What the TLS category got from a host."""

    COMPLETED = "completed"
    NOT_OFFERED = "not_offered"
    # Neither port answered: nothing is known about the host.
    NO_ANSWER = "no_answer"
    # A connection problem: there may well be TLS, it was not seen.
    FAILED = "failed"


# How the HTTP step reports a TCP connection to port 443 that was never made.
_NO_CONNECTION = {"port_closed": Offer.REFUSED, "no_answer": Offer.SILENT}
_NO_TLS_STATUS = frozenset({"closed", "unreachable"})


def _quiet(tls: Mapping[str, Any] | None) -> bool:
    """The TLS step saw nothing that speaks against "no TLS here"."""
    return tls is None or (tls.get("status") in _NO_TLS_STATUS and not tls.get("reset"))


def web_offer(web: Mapping[str, Any], tls: Mapping[str, Any] | None) -> Offer:
    http, https = web.get("http") or {}, web.get("https") or {}
    if https.get("status") is not None or (tls is not None and tls.get("status") == "ok"):
        return Offer.OFFERED
    if http.get("status") is not None and _quiet(tls):
        return _NO_CONNECTION.get(str(https.get("stop")), Offer.UNKNOWN)
    return Offer.UNKNOWN


def tls_coverage(tls: Mapping[str, Any], web: Mapping[str, Any] | None) -> TlsCoverage:
    if tls.get("status") == "ok":
        return TlsCoverage.COMPLETED
    if web is None or not _quiet(tls):
        return TlsCoverage.FAILED
    if web_offer(web, tls) in (Offer.REFUSED, Offer.SILENT):
        return TlsCoverage.NOT_OFFERED
    return TlsCoverage.NO_ANSWER if web.get("ports_unavailable") else TlsCoverage.FAILED


def _by_host(section: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    return {record["host"]: record for record in section.get("hosts") or ()}


def _listed(names: list[dict[str, Any]]) -> dict[str, Any]:
    return {"count": len(names), "names": names}


def with_https_offer(facts: Facts) -> dict[str, Any]:
    """A copy of `facts` that says, per host, whether TLS is offered.

    `web.no_https_redirect` then only lists hosts that do offer HTTPS; the others are in
    `web.https_refused` or `web.https_silent`, never in both.
    """
    result = dict(facts)
    tls_section, web_section = facts.get("tls") or {}, facts.get("web") or {}
    tls_hosts, web_hosts = _by_host(tls_section), _by_host(web_section)
    if tls_hosts:
        result["tls"] = {
            **tls_section,
            "hosts": [
                {**record, "tls_coverage": tls_coverage(record, web_hosts.get(name)).value}
                for name, record in tls_hosts.items()
            ],
        }
    if not web_hosts:
        return result
    offers = {name: web_offer(record, tls_hosts.get(name)) for name, record in web_hosts.items()}
    web = {
        **web_section,
        "hosts": [{**r, "https_offer": offers[n].value} for n, r in web_hosts.items()],
    }
    for key, offer in (("https_refused", Offer.REFUSED), ("https_silent", Offer.SILENT)):
        names = []
        for name, record in web_hosts.items():
            # A wildcard's default answer is not a finding of its own.
            if offers[name] is not offer or record.get("wildcard_default"):
                continue
            entry: dict[str, Any] = {"host": name}
            if retry := record.get("classic_retry"):
                entry["classic_key_exchange_retry"] = retry
            names.append(entry)
        web[key] = _listed(names)
    if redirects := web_section.get("no_https_redirect"):
        # "Not redirected to HTTPS" presupposes that there is an HTTPS to go to.
        web["no_https_redirect"] = _listed(
            [e for e in redirects.get("names", ()) if offers.get(e["host"]) is Offer.OFFERED]
        )
    result["web"] = web
    return result
