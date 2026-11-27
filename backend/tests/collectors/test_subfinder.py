"""Subfinder is exercised with small stand-in scripts; the real tool is never run."""

import json
import os
import sys
from pathlib import Path

from app.collectors.base import CollectorRun, RunStatus, run_collector
from app.collectors.subfinder_collector import SubfinderCollector, build_command
from app.models.enums import AssetType
from tests.conftest import ContextFactory


def _alive(pid_file: Path) -> bool:
    return Path(f"/proc/{pid_file.read_text()}").exists()


def stand_in(tmp_path: Path, body: str) -> str:
    path = tmp_path / "subfinder"
    path.write_text(f"#!{sys.executable}\nimport json, os, sys, time\n{body}\n")
    path.chmod(0o755)
    return str(path)


async def run(path: str | None, make_context: ContextFactory, **kwargs: float) -> CollectorRun:
    collector = SubfinderCollector(which=lambda _: path, **kwargs)
    return await run_collector(collector, make_context())


def found(run: CollectorRun) -> list[str]:
    return [a.value for a in run.result.assets if a.type is AssetType.SUBDOMAIN]


def emit(*hosts: str) -> str:
    return "".join(f"print({json.dumps(json.dumps({'host': h}))}, flush=True)\n" for h in hosts)


def test_command_is_passive_and_rate_limited() -> None:
    command = build_command("/usr/bin/subfinder", "example.com")
    assert command[1:] == ["-d", "example.com", "-silent", "-json", "-duc", "-rl", "10"]
    assert not {"-active", "-nW", "-all", "-recursive"} & set(command)


async def test_missing_tool_is_skipped_silently(make_context: ContextFactory) -> None:
    result = await run(None, make_context)
    assert result.status is RunStatus.SKIPPED
    assert (result.result.errors, result.result.warnings) == ([], [])


async def test_success_filters_scope_and_environment(
    tmp_path: Path, make_context: ContextFactory
) -> None:
    os.environ["SHADOWSPACE_SECRET_PROBE"] = "x"
    try:
        body = (
            "assert 'SHADOWSPACE_SECRET_PROBE' not in os.environ\n"
            "assert sys.argv[1:3] == ['-d', 'example.com']\n"
        ) + emit("WWW.example.com", "api.example.com", "evil.example.org")
        result = await run(stand_in(tmp_path, body), make_context)
    finally:
        del os.environ["SHADOWSPACE_SECRET_PROBE"]
    assert (result.status, result.result.errors) == (RunStatus.DONE, [])
    assert found(result) == ["api.example.com", "www.example.com"]


async def test_empty_output(tmp_path: Path, make_context: ContextFactory) -> None:
    result = await run(stand_in(tmp_path, ""), make_context)
    assert (found(result), result.result.errors) == ([], [])


async def test_timeout_kills_the_process_and_keeps_partial_output(
    tmp_path: Path, make_context: ContextFactory
) -> None:
    pid_file = tmp_path / "pid"
    body = f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
    body += emit("a.example.com") + "time.sleep(60)"
    result = await run(stand_in(tmp_path, body), make_context, run_timeout_s=1.0)
    assert found(result) == ["a.example.com"]
    assert result.result.warnings == ["subfinder_timeout|seconds=1"]
    assert not _alive(pid_file)


async def test_failure_exit_code(tmp_path: Path, make_context: ContextFactory) -> None:
    result = await run(stand_in(tmp_path, "sys.exit(2)"), make_context)
    assert result.result.errors == ["subfinder_failed|reason=exit code 2"]


async def test_malformed_output(tmp_path: Path, make_context: ContextFactory) -> None:
    result = await run(stand_in(tmp_path, "print('not json')"), make_context)
    assert result.result.errors == ["invalid_response"]
