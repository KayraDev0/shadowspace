"""Names from certificate transparency logs via crt.sh. Tier 0."""

from app.collectors.base import InvestigationContext
from app.collectors.subdomains import Fetched, SourceError, SubdomainSource, parse_json

_MAX_BYTES = 40_000_000


class CrtshCollector(SubdomainSource):
    name = "crtsh"
    namespace = "crtsh"
    # crt.sh is slow and often answers 502/503 under load.
    timeout_s = 200.0
    backoff_s = (2.0, 5.0)

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        url = f"https://crt.sh/?q=%25.{ctx.target.registrable_domain}&output=json"
        response = await self.get(ctx, url, timeout_s=60.0, max_bytes=_MAX_BYTES)
        entries = parse_json(response)
        if not isinstance(entries, list):
            raise SourceError("invalid_response")
        for entry in entries:
            if not isinstance(entry, dict):
                raise SourceError("invalid_response")
            for key in ("name_value", "common_name"):
                value = entry.get(key)
                if isinstance(value, str):
                    result.names.update(value.splitlines())
