import pytest
from pydantic import ValidationError

from app.core.config import Settings
from tests.redis import unsafe_reason

MAIN = "redis://127.0.0.1:6379/0"


@pytest.mark.parametrize(
    "url", ["redis://127.0.0.1:6379/0", "redis://localhost/1", "redis://[::1]:6379/2"]
)
def test_loopback_redis_is_accepted(url: str) -> None:
    assert Settings(redis_url=url).redis_url == url


@pytest.mark.parametrize(
    "url",
    [
        "redis://redis:6379/0",
        "redis://203.0.113.5/0",
        "redis://127.0.0.1.example.com/0",
        "redis:///0?host=203.0.113.5",
        "unix:///tmp/redis.sock",
    ],
)
def test_other_redis_hosts_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(redis_url=url, redis_allowed_hosts="127.0.0.1,localhost")


def test_allow_list_admits_a_compose_host() -> None:
    settings = Settings(redis_url="redis://redis:6379/0", redis_allowed_hosts="localhost,redis")
    assert settings.redis_url == "redis://redis:6379/0"


def test_rejection_does_not_leak_the_password() -> None:
    with pytest.raises(ValidationError) as caught:
        Settings(redis_url="redis://:s3cret@203.0.113.5/0")
    assert "s3cret" not in str(caught.value)


@pytest.mark.parametrize(
    "test_url",
    [
        MAIN,
        "redis://localhost:6379",
        "redis://127.0.0.1:6379/0",
        "redis://127.0.0.1:6380/0",
        "redis://127.0.0.1:6379/1",
        "redis://127.0.0.1:6379/15?db=0",
    ],
)
def test_unsafe_test_database_is_refused(test_url: str) -> None:
    assert unsafe_reason(test_url, MAIN)


def test_main_database_15_is_never_flushed() -> None:
    url = "redis://localhost:6379/15"
    assert unsafe_reason("redis://127.0.0.1:6379/15", url)


def test_dedicated_test_database_is_accepted() -> None:
    assert unsafe_reason("redis://127.0.0.1:6379/15", MAIN) is None
