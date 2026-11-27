"""Host names seen by the Wayback Machine (CDX API). Tier 0.

Only host names and the number of archived URLs of each are kept: the URLs themselves may
contain personal data or tokens. The query collapses by URL key, so every line is a
different URL.
"""

from urllib.parse import urlencode

from app.collectors.base import InvestigationContext
from app.collectors.hostname_cleanup import is_ldh_name, url_hostname
from app.collectors.subdomains import Fetched, SourceError, SubdomainSource, normalize_subdomain
from app.core.messages import message

_API = "https://web.archive.org/cdx/search/cdx"
_LIMIT = 100_000
_MAX_BYTES = 40_000_000


class WaybackCollector(SubdomainSource):
    name = "wayback"
    namespace = "wayback"
    # The cache holds extracted names, so a change in extraction needs a new version.
    cache_version = 3
    timeout_s = 100.0
    backoff_s = (3.0,)

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        params = {
            "url": ctx.target.registrable_domain,
            "matchType": "domain",
            "fl": "original",
            "collapse": "urlkey",
            "limit": str(_LIMIT),
        }
        response = await self.get(
            ctx, f"{_API}?{urlencode(params)}", timeout_s=45.0, max_bytes=_MAX_BYTES
        )
        lines = response.text.split()
        parsed = False
        for line in lines:
            host = url_hostname(line)
            if not host:
                continue
            parsed = True
            name = normalize_subdomain(host, ctx.target.registrable_domain)
            # Stricter than other sources: archived links often contain junk.
            if name and is_ldh_name(name):
                result.names.add(name)
                result.url_counts[name] += 1
        if lines and not parsed:
            raise SourceError("invalid_response")
        if len(lines) >= _LIMIT:
            result.warnings.append(message("truncated", limit=_LIMIT))
