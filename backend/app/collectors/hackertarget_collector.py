"""Host names from HackerTarget's keyless hostsearch (small daily quota). Tier 0."""

from app.collectors.base import InvestigationContext
from app.collectors.subdomains import Fetched, SourceError, SubdomainSource

_API = "https://api.hackertarget.com/hostsearch/?q="


class HackerTargetCollector(SubdomainSource):
    name = "hackertarget"
    namespace = "hackertarget"
    timeout_s = 30.0

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        response = await self.get(ctx, f"{_API}{ctx.target.registrable_domain}", timeout_s=20.0)
        text = response.text.strip()
        lowered = text.lower()
        # Problems are reported in the body of a 200 response.
        if "api count exceeded" in lowered:
            raise SourceError("rate_limited")
        if not text or lowered.startswith(("no records", "no dns")):
            return
        if lowered.startswith("error"):
            raise SourceError("source_error")
        for line in text.splitlines():
            host, comma, _ = line.partition(",")
            if comma:
                result.names.add(host)
        if not result.names:
            raise SourceError("invalid_response")
