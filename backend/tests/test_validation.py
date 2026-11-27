import pytest

from app.core.validation import DomainError, DomainValidationError, validate_domain


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ("", DomainError.EMPTY),
        ("127.0.0.1", DomainError.IP_ADDRESS),
        ("10.0.0.5", DomainError.IP_ADDRESS),
        ("8.8.8.8", DomainError.IP_ADDRESS),
        ("::1", DomainError.IP_ADDRESS),
        ("[fd00::1]", DomainError.IP_ADDRESS),
        ("127.1", DomainError.IP_ADDRESS),
        ("2130706433", DomainError.IP_ADDRESS),
        ("0x7f.0.0.1", DomainError.IP_ADDRESS),
        ("１２７.0.0.1", DomainError.IP_ADDRESS),
        ("localhost", DomainError.RESERVED_NAME),
        ("api.localhost", DomainError.RESERVED_NAME),
        ("printer.local", DomainError.RESERVED_NAME),
        ("db.corp.internal", DomainError.RESERVED_NAME),
        ("DB.Internal.", DomainError.RESERVED_NAME),
        ("router.home.arpa", DomainError.RESERVED_NAME),
        ("http://example.com", DomainError.NOT_A_DOMAIN),
        ("example.com/admin", DomainError.NOT_A_DOMAIN),
        ("user@example.com", DomainError.NOT_A_DOMAIN),
        ("example.com:8080", DomainError.NOT_A_DOMAIN),
        ("*.example.com", DomainError.NOT_A_DOMAIN),
        ("exa mple.com", DomainError.NOT_A_DOMAIN),
        ("intranet", DomainError.SINGLE_LABEL),
        ("-bad.example.com", DomainError.INVALID_LABEL),
        ("a..example.com", DomainError.INVALID_LABEL),
        ("example.invalidtld", DomainError.UNKNOWN_SUFFIX),
        ("com.tr", DomainError.PUBLIC_SUFFIX),
        (("a" * 60 + ".") * 5 + "com", DomainError.TOO_LONG),
    ],
)
def test_rejected(raw: str, code: DomainError) -> None:
    with pytest.raises(DomainValidationError) as caught:
        validate_domain(raw)
    assert caught.value.code is code


@pytest.mark.parametrize(
    ("raw", "fqdn", "registrable"),
    [
        ("  Example.COM. ", "example.com", "example.com"),
        ("shop.eu.example.com", "shop.eu.example.com", "example.com"),
        ("www.example.com.tr", "www.example.com.tr", "example.com.tr"),
        ("münchen.de", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
    ],
)
def test_accepted(raw: str, fqdn: str, registrable: str) -> None:
    target = validate_domain(raw)
    assert (target.fqdn, target.registrable_domain) == (fqdn, registrable)
