"""Loads the Tier 2 wordlists: the bundled ones (see app/wordlists/README.md) or the
operator's own brute-force list from TIER2_WORDLIST."""

import hashlib
import re
from functools import lru_cache
from pathlib import Path

from app.core.tier2 import Wordlist

WORDLIST_DIR = Path(__file__).resolve().parents[1] / "wordlists"
BUNDLED_BRUTEFORCE = WORDLIST_DIR / "subdomains-top2000.txt"
BUNDLED_PERMUTATION = WORDLIST_DIR / "permutation-words.txt"
# A custom list is read up to this many lines; TIER2_MAX_QUERIES limits the queries anyway.
MAX_CUSTOM_LINES = 200_000
_MAX_FILE_BYTES = 16 * 1024 * 1024
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class WordlistError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_labels(lines: list[str]) -> tuple[tuple[str, ...], int]:
    labels: dict[str, None] = {}
    rejected = 0
    for line in lines:
        label = line.strip().lower()
        if not label or label.startswith("#"):
            continue
        if _LABEL.match(label) and label not in labels:
            labels[label] = None
        else:
            rejected += 1
    return tuple(labels), rejected


def _load(path: Path, source: str) -> Wordlist:
    try:
        if not path.is_file():
            raise WordlistError("wordlist_missing")
        if path.stat().st_size > _MAX_FILE_BYTES:
            raise WordlistError("wordlist_too_large")
        data = path.read_bytes()
    except OSError as exc:
        raise WordlistError("wordlist_unreadable") from exc
    lines = data.decode("utf-8", errors="replace").splitlines()[:MAX_CUSTOM_LINES]
    labels, rejected = parse_labels(lines)
    if not labels:
        raise WordlistError("wordlist_empty")
    return Wordlist(path.name, source, labels, hashlib.sha256(data).hexdigest(), rejected)


def bruteforce_wordlist(custom: str | None) -> Wordlist:
    if custom:
        return _load(Path(custom), "custom")
    return _bundled(str(BUNDLED_BRUTEFORCE))


def permutation_words() -> Wordlist:
    return _bundled(str(BUNDLED_PERMUTATION))


@lru_cache
def _bundled(path: str) -> Wordlist:
    return _load(Path(path), "bundled")
