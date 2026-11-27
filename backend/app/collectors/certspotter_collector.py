"""Names from certificate transparency logs via Cert Spotter. Tier 0."""

from urllib.parse import urlencode

from pydantic import SecretStr

from app.collectors.base import InvestigationContext
from app.collectors.subdomains import Fetched, SourceError, SubdomainSource, parse_json
from app.core.messages import message

_API = "https://api.certspotter.com/v1/issuances"
_MAX_PAGES = 20


class CertSpotterCollector(SubdomainSource):
    name = "certspotter"
    namespace = "certspotter"
    timeout_s = 90.0
    backoff_s = (2.0,)

    def __init__(self, api_key: SecretStr | None = None) -> None:
        super().__init__()
        self._api_key = api_key

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        headers = {}
        if self._api_key and self._api_key.get_secret_value():
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"
        params = {
            "domain": ctx.target.registrable_domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
        for _ in range(_MAX_PAGES):
            response = await self.get(
                ctx, f"{_API}?{urlencode(params)}", headers=headers, timeout_s=20.0
            )
            page = parse_json(response)
            if not isinstance(page, list):
                raise SourceError("invalid_response")
            if not page:
                return
            for issuance in page:
                names = issuance.get("dns_names") if isinstance(issuance, dict) else None
                if not isinstance(names, list):
                    raise SourceError("invalid_response")
                result.names.update(name for name in names if isinstance(name, str))
            last = page[-1].get("id")
            if not isinstance(last, str) or last == params.get("after"):
                return
            params["after"] = last
        result.warnings.append(message("truncated", limit=f"{_MAX_PAGES} pages"))
