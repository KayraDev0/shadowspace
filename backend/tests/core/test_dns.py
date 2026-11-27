import dns.exception
import dns.resolver

from app.core.dns import DnsClient, DnsStatus


class FailingResolver:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    async def resolve(self, qname: str, rdtype: str) -> None:
        self.calls += 1
        raise self.error


async def test_timeout_is_retried_and_reported_as_unknown() -> None:
    resolver = FailingResolver(dns.exception.Timeout())
    answer = await DnsClient(resolver, retries=2).query("example.com", "A")
    assert (answer.status, answer.conclusive, resolver.calls) == (DnsStatus.ERROR, False, 3)


async def test_nxdomain_is_conclusive_and_not_retried() -> None:
    resolver = FailingResolver(dns.resolver.NXDOMAIN())
    answer = await DnsClient(resolver, retries=2).query("example.com", "A")
    assert (answer.status, answer.conclusive, resolver.calls) == (DnsStatus.NXDOMAIN, True, 1)
