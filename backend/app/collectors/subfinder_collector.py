"""Optional: ProjectDiscovery Subfinder, passive sources only. Tier 0.

Subfinder is a separate program, so its requests do not go through `core/http.py`.
The arguments are fixed (no shell, no active options) apart from the validated domain.
"""

import asyncio
import json
import os
import shutil
from collections.abc import Callable

from app.collectors.base import InvestigationContext
from app.collectors.subdomains import Fetched, SubdomainSource
from app.core.messages import message

_RATE_PER_S = 10
_RUN_TIMEOUT_S = 120.0
_MAX_LINES = 100_000
# The rest of the environment (database URL, API keys) is none of Subfinder's business.
_ENV_KEYS = ("HOME", "PATH", "XDG_CONFIG_HOME")


def build_command(path: str, domain: str) -> list[str]:
    # -duc: no update check. Never add -active or any other active option.
    return [path, "-d", domain, "-silent", "-json", "-duc", "-rl", str(_RATE_PER_S)]


class SubfinderCollector(SubdomainSource):
    name = "subfinder"
    namespace = "subfinder"
    # Longer than the process limit, so partial output is not lost.
    timeout_s = _RUN_TIMEOUT_S + 15

    def __init__(
        self,
        which: Callable[[str], str | None] | None = None,
        run_timeout_s: float = _RUN_TIMEOUT_S,
    ) -> None:
        super().__init__()
        self._which = which
        self._run_timeout_s = run_timeout_s

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        path = (self._which or shutil.which)("subfinder")
        if path is None:
            result.skipped = True
            return
        env = {key: os.environ[key] for key in _ENV_KEYS if key in os.environ}
        try:
            process = await asyncio.create_subprocess_exec(
                *build_command(path, ctx.target.registrable_domain),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env=env,
            )
        except OSError as exc:
            result.errors.append(message("subfinder_failed", reason=type(exc).__name__))
            return
        try:
            async with asyncio.timeout(self._run_timeout_s):
                await _read_hosts(process, result)
                code = await process.wait()
            if code != 0:
                result.errors.append(message("subfinder_failed", reason=f"exit code {code}"))
        except TimeoutError:
            result.warnings.append(message("subfinder_timeout", seconds=f"{self._run_timeout_s:g}"))
        except ValueError:  # a line longer than the stream buffer
            result.errors.append(message("invalid_response"))
        finally:
            # Also reached on cancellation: never leave the process behind.
            if process.returncode is None:
                process.kill()
                await process.wait()


async def _read_hosts(process: asyncio.subprocess.Process, result: Fetched) -> None:
    assert process.stdout is not None
    lines = invalid = 0
    async for line in process.stdout:
        lines += 1
        if lines > _MAX_LINES:
            result.warnings.append(message("truncated", limit=_MAX_LINES))
            process.kill()
            return
        try:
            host = json.loads(line)["host"]
        except (ValueError, KeyError, TypeError):
            invalid += 1
            continue
        if isinstance(host, str):
            result.names.add(host)
    if invalid and not result.names:
        result.errors.append(message("invalid_response"))
