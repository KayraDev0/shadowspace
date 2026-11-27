"""The few things read from a page's HTML. Nothing is executed or followed."""

from dataclasses import dataclass
from html.parser import HTMLParser

# Only the start of a page is parsed; hostile markup must not cost unbounded CPU time.
PARSE_LIMIT = 512_000
_MAX_ITEMS = 300
_MAX_VALUE = 500
_MAX_TITLE = 200


@dataclass(frozen=True)
class PageSignals:
    title: str | None = None
    generators: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    stylesheets: tuple[str, ...] = ()
    # Content-Security-Policy set with a <meta> tag.
    meta_csp: str | None = None


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: list[str] = []
        self.generators: list[str] = []
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.meta_csp: str | None = None
        self._in_title = False
        self._title_seen = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: (value or "")[:_MAX_VALUE] for key, value in attrs}
        if tag == "title" and not self._title_seen:
            self._in_title = self._title_seen = True
        elif tag == "meta":
            if values.get("name", "").lower() == "generator":
                _append(self.generators, values.get("content", ""))
            if values.get("http-equiv", "").lower() == "content-security-policy":
                self.meta_csp = values.get("content") or self.meta_csp
        elif tag == "script":
            _append(self.scripts, values.get("src", ""))
        elif tag == "link" and "stylesheet" in values.get("rel", "").lower():
            _append(self.stylesheets, values.get("href", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and sum(map(len, self.title)) < _MAX_TITLE:
            self.title.append(data)


def _append(target: list[str], value: str) -> None:
    value = value.strip()
    if value and len(target) < _MAX_ITEMS:
        target.append(value)


def parse_html(text: str) -> PageSignals:
    parser = _Parser()
    try:
        parser.feed(text[:PARSE_LIMIT])
        parser.close()
    except (AssertionError, ValueError):
        # html.parser raises on some malformed declarations; keep what was read.
        pass
    title = " ".join("".join(parser.title).split())[:_MAX_TITLE]
    return PageSignals(
        title or None,
        tuple(parser.generators),
        tuple(parser.scripts),
        tuple(parser.stylesheets),
        parser.meta_csp,
    )
