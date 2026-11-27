"""respx routes serving the subdomain source fixtures."""

import httpx
import respx

from tests.fakes import fixture_text

SOURCE_URLS = {
    "crtsh": "https://crt.sh/",
    "certspotter": "https://api.certspotter.com/v1/issuances",
    "wayback": "https://web.archive.org/cdx/search/cdx",
    "otx": "https://otx.alienvault.com/api/v1/indicators/domain/",
    "hackertarget": "https://api.hackertarget.com/hostsearch/",
}


def mock_sources(router: respx.MockRouter) -> None:
    for name, path in (
        ("crtsh", "crtsh/example.com.json"),
        ("wayback", "wayback/example.com.txt"),
        ("otx", "otx/example.com.json"),
        ("hackertarget", "hackertarget/example.com.txt"),
    ):
        router.get(url__startswith=SOURCE_URLS[name]).respond(200, text=fixture_text(path))
    # The first page has data, the one after it is empty.
    certspotter = SOURCE_URLS["certspotter"]
    router.get(url__startswith=certspotter, params__contains={"after": "102"}).mock(
        return_value=httpx.Response(200, text="[]")
    )
    router.get(url__startswith=certspotter).mock(
        return_value=httpx.Response(200, text=fixture_text("certspotter/page1.json"))
    )
