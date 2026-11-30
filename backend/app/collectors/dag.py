"""Runs collectors as a dependency graph; independent ones run in parallel.

Two kinds of edges:
* `depends_on`: the collector needs the other's result. If that one fails or is skipped,
  the dependent is skipped too.
* `after`: ordering only. The collector starts once the other finished, however it ended.

A collector with `consumes_discoveries` is `after` every other discovery source.
"""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from graphlib import CycleError, TopologicalSorter

from app.collectors.base import (
    BaseCollector,
    CollectorResult,
    CollectorRun,
    InvestigationContext,
    RunStatus,
    run_collector,
)
from app.core.messages import message

Execute = Callable[[BaseCollector], Awaitable[CollectorRun]]
OnSkip = Callable[[BaseCollector, CollectorRun], Awaitable[None]]


def build_graph(collectors: Sequence[BaseCollector]) -> dict[str, tuple[str, ...]]:
    """name -> everything it waits for. Raises ValueError for a graph that cannot run."""
    names = [c.name for c in collectors]
    if len(set(names)) != len(names):
        raise ValueError("collector names must be unique")
    sources = [c.name for c in collectors if c.provides_discoveries]
    graph: dict[str, tuple[str, ...]] = {}
    for collector in collectors:
        missing = sorted(set(collector.depends_on) - set(names))
        if missing:
            raise ValueError(f"{collector.name} depends on unknown: {', '.join(missing)}")
        # An `after` name that is not registered has nothing to order against.
        soft = [name for name in collector.after if name in names]
        if collector.consumes_discoveries:
            # A consumer that is also a source (permutations) waits for all the others.
            soft += [name for name in sources if name != collector.name]
        graph[collector.name] = tuple(dict.fromkeys([*collector.depends_on, *soft]))
    try:
        TopologicalSorter(graph).prepare()
    except CycleError as exc:
        raise ValueError(f"collector dependency cycle: {' -> '.join(exc.args[1])}") from exc
    return graph


async def run_dag(
    collectors: Sequence[BaseCollector],
    execute: Execute,
    *,
    results: dict[str, CollectorResult],
    on_skip: OnSkip | None = None,
) -> list[CollectorRun]:
    """Results of successful collectors are put in `results` before dependents start.

    Returns the runs in the order of `collectors`.
    """
    graph = build_graph(collectors)
    finished = {c.name: asyncio.Event() for c in collectors}
    statuses: dict[str, RunStatus] = {}

    async def one(collector: BaseCollector) -> CollectorRun:
        try:
            for name in graph[collector.name]:
                await finished[name].wait()
            failed = next(
                (n for n in collector.depends_on if statuses.get(n) is not RunStatus.DONE), None
            )
            if failed is None:
                run = await execute(collector)
            else:
                skipped = CollectorResult(
                    skipped=True, warnings=[message("dependency_failed", collector=failed)]
                )
                run = CollectorRun(collector.name, RunStatus.SKIPPED, skipped, 0)
                if on_skip:
                    await on_skip(collector, run)
            statuses[collector.name] = run.status
            if run.status is RunStatus.DONE:
                results[collector.name] = run.result
            return run
        finally:
            finished[collector.name].set()

    return list(await asyncio.gather(*(one(c) for c in collectors)))


async def run_collectors(
    collectors: Sequence[BaseCollector], ctx: InvestigationContext, semaphore: asyncio.Semaphore
) -> list[CollectorRun]:
    async def execute(collector: BaseCollector) -> CollectorRun:
        # Acquired after the dependencies, so waiting never blocks the others.
        async with semaphore:
            return await run_collector(collector, ctx)

    return await run_dag(collectors, execute, results=ctx.results)
