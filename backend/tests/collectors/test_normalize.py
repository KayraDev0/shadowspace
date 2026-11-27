import pytest

from app.collectors.subdomains import normalize_all, normalize_subdomain


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("WWW.Example.COM.", "www.example.com"),
        ("*.api.example.com", "api.example.com"),
        ("*.*.api.example.com", "api.example.com"),
        ("  a.b.example.com \n", "a.b.example.com"),
        ("_sip._tcp.example.com", "_sip._tcp.example.com"),
        ("bücher.example.com", "xn--bcher-kva.example.com"),
        ("BÜCHER。example.com", "xn--bcher-kva.example.com"),
        ("xn--bcher-kva.example.com", "xn--bcher-kva.example.com"),
    ],
)
def test_normalizes_names_in_scope(raw: str, expected: str) -> None:
    assert normalize_subdomain(raw, "example.com") == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "example.com",
        "*.example.com",
        "example.org",
        "www.example.org",
        "notexample.com",
        "example.com.attacker.test",
        "admin@example.com",
        "user@mail.example.com",
        "https://www.example.com/",
        "www.example.com:8080",
        "a..example.com",
        "-a.example.com",
        "a.*.example.com",
        "two words.example.com",
        "a" * 64 + ".example.com",
        ("a" * 60 + ".") * 5 + "example.com",
    ],
)
def test_rejects_invalid_or_out_of_scope_names(raw: str) -> None:
    assert normalize_subdomain(raw, "example.com") is None


def test_multi_label_suffix_scope() -> None:
    assert normalize_subdomain("a.example.com.tr", "example.com.tr") == "a.example.com.tr"
    assert normalize_subdomain("other.com.tr", "example.com.tr") is None


def test_duplicates_are_merged() -> None:
    raw = ["A.example.com", "a.example.com.", "*.a.example.com", "b.example.org"]
    assert normalize_all(raw, "example.com") == ["a.example.com"]
