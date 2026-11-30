import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

_BACKEND_DIR = Path(__file__).resolve().parents[2]
# Upper bound of TIER2_TIME_BUDGET_S; the runner's and the worker's timeouts include it.
TIER2_MAX_TIME_BUDGET_S = 1800.0


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        # Validation errors must not echo values such as connection strings.
        hide_input_in_errors=True,
        # Later files win; real environment variables win over both.
        env_file=(_BACKEND_DIR.parent / ".env", _BACKEND_DIR / ".env"),
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://shadowspace@localhost:5432/shadowspace"
    test_database_url: str | None = None

    # The queue holds job data, so only loopback and explicitly listed hosts are accepted.
    redis_url: str = "redis://127.0.0.1:6379/0"
    test_redis_url: str = "redis://127.0.0.1:6379/15"
    redis_allowed_hosts: str = "127.0.0.1,localhost"

    log_level: str = "INFO"
    log_json: bool = False

    http_timeout_s: float = 10.0
    http_rate_per_s: float = 5.0
    http_burst: int = 10
    http_max_response_bytes: int = 5_000_000

    # Most hosts contacted (TLS and HTTP) per investigation.
    http_host_limit: int = 100
    # Sent in the User-Agent, so operators of contacted sites can find out who we are.
    project_url: str = "https://github.com/KayraDev0/shadowspace"

    dns_timeout_s: float = 3.0
    dns_retries: int = 1
    # 50 was slower and failed about five times as often when measured (2026-11-27, WSL).
    dns_concurrency: int = 20

    collector_concurrency: int = 8

    whois_timeout_s: float = 5.0

    # Optional; raises Certspotter's rate limit.
    certspotter_api_key: SecretStr | None = None
    # Optional; OTX also answers without a key, with stricter limits.
    otx_api_key: SecretStr | None = None
    subdomain_cache_ttl_s: int = 86_400
    # Most names kept and verified per investigation.
    subdomain_max: int = 10_000

    # Tier 2 (active discovery), only in scans that ask for it with the consent box ticked.
    # True: only on domains whose ownership was verified (DNS TXT, re-read at scan start).
    # False (default): no verification; the user alone is responsible for the target.
    tier2_require_verification: bool = False
    # Queries per second over all Tier 2 DNS traffic of one scan, on top of DNS_CONCURRENCY.
    tier2_dns_qps: float = 20.0
    # Most Tier 2 queries (brute-force, permutations, wildcard probes, zone transfers).
    tier2_max_queries: int = 10_000
    # Wall-clock budget of all Tier 2 collectors of one scan together.
    tier2_time_budget_s: float = 600.0
    # Most permutation candidates generated per scan.
    tier2_max_permutations: int = 3_000
    # Own brute-force wordlist (one label per line); the bundled list when empty.
    tier2_wordlist: Path | None = None

    # Host header allow-list (comma separated); protects the unauthenticated local API
    # against DNS rebinding.
    allowed_hosts: str = "localhost,127.0.0.1"

    @field_validator("project_url")
    @classmethod
    def _header_safe_url(cls, value: str) -> str:
        if not value.startswith("https://") or not value.isascii() or not value.isprintable():
            raise ValueError("project_url must be a printable https:// URL")
        return value

    @field_validator("tier2_dns_qps", "tier2_time_budget_s")
    @classmethod
    def _positive(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("must be positive")
        return value

    @field_validator("tier2_time_budget_s")
    @classmethod
    def _bounded_budget(cls, value: float) -> float:
        if value > TIER2_MAX_TIME_BUDGET_S:
            raise ValueError(f"must be at most {TIER2_MAX_TIME_BUDGET_S:g}")
        return value

    @field_validator("tier2_max_queries", "tier2_max_permutations")
    @classmethod
    def _non_negative(cls, value: int) -> int:
        if value < 0:
            raise ValueError("must not be negative")
        return value

    @field_validator("tier2_wordlist", mode="before")
    @classmethod
    def _empty_wordlist(cls, value: object) -> object:
        return None if value == "" else value

    @field_validator("database_url", "test_database_url")
    @classmethod
    def _force_asyncpg(cls, value: str | None) -> str | None:
        if value is None:
            return None
        url = make_url(value)
        if url.drivername in {"postgresql", "postgres"}:
            url = url.set(drivername="postgresql+asyncpg")
        return url.render_as_string(hide_password=False)

    @model_validator(mode="after")
    def _check_redis_hosts(self) -> Self:
        allowed = {h.strip().lower() for h in self.redis_allowed_hosts.split(",") if h.strip()}
        for name in ("redis_url", "test_redis_url"):
            url = urlsplit(getattr(self, name))
            host = url.hostname or ""
            # The messages never include the URL: it may contain a password.
            if url.scheme not in {"redis", "rediss"}:
                raise ValueError(f"{name} must start with redis:// or rediss://")
            if host not in allowed and not _is_loopback(host):
                raise ValueError(f"{name}: host must be loopback or in REDIS_ALLOWED_HOSTS")
        return self

    @property
    def allowed_host_list(self) -> list[str]:
        return [host.strip() for host in self.allowed_hosts.split(",") if host.strip()]

    @property
    def effective_test_database_url(self) -> str:
        """TEST_DATABASE_URL, or the main URL pointed at `shadowspace_test`."""
        if self.test_database_url:
            return self.test_database_url
        url = make_url(self.database_url).set(database="shadowspace_test")
        return url.render_as_string(hide_password=False)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
