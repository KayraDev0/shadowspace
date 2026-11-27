import asyncio
from typing import Any

import pytest

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    InvestigationContext,
    RunStatus,
)
from app.collectors.dag import build_graph, run_collectors
from app.services.registry import build_collectors
from tests.conftest import ContextFactory


class Step(BaseCollector):
    tier = 1
    namespace = "step"

    def __init__(
        self,
        name: str,
        log: list[str],
        *,
        depends_on: tuple[str, ...] = (),
        after: tuple[str, ...] = (),
        outcome: str = "done",
        gate: asyncio.Event | None = None,
        ended: asyncio.Event | None = None,
        **flags: Any,
    ) -> None:
        self.name = name  # type: ignore[misc]
        self.depends_on = depends_on  # type: ignore[misc]
        self.after = after  # type: ignore[misc]
        for flag, value in flags.items():
            setattr(self, flag, value)
        self.log = log
        self.outcome = outcome
        self.gate = gate
        self.ended = ended
        self.seen: dict[str, CollectorResult] = {}

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        self.log.append(f"start {self.name}")
        if self.gate:
            await self.gate.wait()
        await asyncio.sleep(0)
        self.seen = dict(ctx.results)
        self.log.append(f"end {self.name}")
        if self.ended:
            self.ended.set()
        if self.outcome == "error":
            raise RuntimeError("boom")
        return CollectorResult(raw={"from": self.name}, skipped=self.outcome == "skipped")


async def test_dependencies_run_in_order_and_see_the_results(make_context: ContextFactory) -> None:
    log: list[str] = []
    third = Step("c", log, depends_on=("b",))
    steps = [third, Step("b", log, depends_on=("a",)), Step("a", log)]
    runs = await run_collectors(steps, make_context(), asyncio.Semaphore(4))
    assert log == ["start a", "end a", "start b", "end b", "start c", "end c"]
    assert [r.name for r in runs] == ["c", "b", "a"]
    assert third.seen["b"].raw == {"from": "b"}


async def test_independent_collectors_run_in_parallel(make_context: ContextFactory) -> None:
    log: list[str] = []
    gate = asyncio.Event()
    ended = asyncio.Event()
    steps = [
        Step("slow", log, gate=gate),
        Step("waits", log, depends_on=("slow",)),
        Step("free", log, ended=ended),
    ]
    # One slot is enough for `free`: the waiting collector must not hold one.
    task = asyncio.create_task(run_collectors(steps, make_context(), asyncio.Semaphore(2)))
    async with asyncio.timeout(1):
        await ended.wait()
    assert "start waits" not in log
    gate.set()
    await task
    assert log[-1] == "end waits"


@pytest.mark.parametrize("outcome", ["error", "skipped"])
async def test_failed_dependency_skips_the_whole_chain(
    outcome: str, make_context: ContextFactory
) -> None:
    log: list[str] = []
    steps = [
        Step("a", log, outcome=outcome),
        Step("b", log, depends_on=("a",)),
        Step("c", log, depends_on=("b",)),
        Step("other", log),
    ]
    runs = {r.name: r for r in await run_collectors(steps, make_context(), asyncio.Semaphore(4))}
    assert runs["b"].status is runs["c"].status is RunStatus.SKIPPED
    assert runs["b"].result.warnings == ["dependency_failed|collector=a"]
    assert runs["c"].result.warnings == ["dependency_failed|collector=b"]
    assert runs["other"].status is RunStatus.DONE
    assert "start b" not in log


@pytest.mark.parametrize("outcome", ["done", "error"])
async def test_after_only_orders(outcome: str, make_context: ContextFactory) -> None:
    log: list[str] = []
    last = Step("last", log, after=("first", "not_registered"))
    steps = [last, Step("first", log, outcome=outcome)]
    runs = await run_collectors(steps, make_context(), asyncio.Semaphore(4))
    assert log[-2:] == ["start last", "end last"]
    assert runs[0].status is RunStatus.DONE
    assert ("first" in last.seen) == (outcome == "done")


async def test_consumer_waits_for_every_source_even_failed_ones(
    make_context: ContextFactory,
) -> None:
    log: list[str] = []
    steps = [
        Step("consumer", log, consumes_discoveries=True),
        Step("one", log, provides_discoveries=True, outcome="error"),
        Step("two", log, provides_discoveries=True),
    ]
    runs = await run_collectors(steps, make_context(), asyncio.Semaphore(4))
    assert log.index("start consumer") > max(log.index("end one"), log.index("end two"))
    assert runs[0].status is RunStatus.DONE


@pytest.mark.parametrize(
    ("edges", "error"),
    [
        ({"a": ("b",), "b": ("a",)}, "cycle"),
        ({"a": ("a",)}, "cycle"),
        ({"a": ("missing",)}, "unknown"),
    ],
)
def test_graph_that_cannot_run_is_rejected(edges: dict[str, tuple[str, ...]], error: str) -> None:
    with pytest.raises(ValueError, match=error):
        build_graph([Step(name, [], depends_on=deps) for name, deps in edges.items()])


def test_duplicate_names_are_rejected() -> None:
    with pytest.raises(ValueError, match="unique"):
        build_graph([Step("a", []), Step("a", [])])


def test_registered_collectors_form_a_runnable_graph() -> None:
    graph = build_graph(build_collectors())
    assert set(graph["subdomain_dns"]) >= {"crtsh", "wayback", "subfinder"}
