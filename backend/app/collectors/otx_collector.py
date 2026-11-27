"""Host names from AlienVault OTX passive DNS. Tier 0."""

from pydantic import SecretStr

from app.collectors.base import InvestigationContext
from app.collectors.subdomains import Fetched, SourceError, SubdomainSource, parse_json

_API = "https://otx.alienvault.com/api/v1/indicators/domain"


class OtxCollector(SubdomainSource):
    name = "otx"
    namespace = "otx"
    timeout_s = 70.0
    backoff_s = (3.0,)

    def __init__(self, api_key: SecretStr | None = None) -> None:
        super().__init__()
        self._api_key = api_key

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        url = f"{_API}/{ctx.target.registrable_domain}/passive_dns"
        key = self._api_key.get_secret_value() if self._api_key else ""
        response = await self.get(
            ctx,
            url,
            headers={"X-OTX-API-KEY": key} if key else None,
            timeout_s=30.0,
            max_bytes=20_000_000,
            # httpx would carry a custom header over to another host on a redirect.
            follow_redirects=not key,
        )
        data = parse_json(response)
        records = data.get("passive_dns") if isinstance(data, dict) else None
        if not isinstance(records, list):
            raise SourceError("invalid_response")
        for record in records:
            host = record.get("hostname") if isinstance(record, dict) else None
            if isinstance(host, str):
                result.names.add(host)
