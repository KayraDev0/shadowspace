import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { subscribeProgress, type ProgressSource } from "./events";

class FakeSource implements ProgressSource {
  readyState = 0;
  closed = false;
  onopen: ProgressSource["onopen"] = null;
  onerror: ProgressSource["onerror"] = null;
  private listeners: Record<string, (event: Event) => void> = {};

  addEventListener(type: string, listener: unknown) {
    this.listeners[type] = listener as (event: Event) => void;
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(type: "progress" | "end", data: object = {}) {
    this.listeners[type]?.({ data: JSON.stringify(data) } as unknown as Event);
  }
  fail(readyState: 0 | 2) {
    this.readyState = readyState;
    this.onerror?.call(this as never, {} as Event);
  }
}

function setup(loaded = true) {
  const sources: FakeSource[] = [];
  const urls: string[] = [];
  const handlers = {
    onProgress: vi.fn(),
    onEnd: vi.fn(() => Promise.resolve(loaded)),
    onConnection: vi.fn(),
  };
  const stop = subscribeProgress("a/b", handlers, (url) => {
    urls.push(url);
    const source = new FakeSource();
    sources.push(source);
    return source;
  });
  const last = () => sources[sources.length - 1] as FakeSource;
  return { sources, urls, handlers, stop, last };
}

describe("subscribeProgress", () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  it("delivers progress events from the investigation's stream", () => {
    const { urls, handlers, last } = setup();
    last().emit("progress", { progress: 40 });
    expect(urls).toEqual(["/api/investigations/a%2Fb/events"]);
    expect(handlers.onProgress).toHaveBeenCalledWith({ progress: 40 });
  });

  it("closes when the scan ends and does not reconnect", async () => {
    const { sources, handlers, last } = setup();
    last().emit("end");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(handlers.onEnd).toHaveBeenCalledOnce();
    expect(last().closed).toBe(true);
    expect(sources).toHaveLength(1);
  });

  it("tries again when the result could not be loaded", async () => {
    const { sources, last } = setup(false);
    last().emit("end");
    await vi.advanceTimersByTimeAsync(1000);
    expect(sources).toHaveLength(2);
  });

  it("leaves transient errors to the browser", async () => {
    const { sources, handlers, last } = setup();
    last().fail(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(handlers.onConnection).toHaveBeenLastCalledWith(false);
    expect(sources).toHaveLength(1);
  });

  it("reconnects with backoff after the browser gives up", async () => {
    const { sources, last } = setup();
    last().fail(2);
    await vi.advanceTimersByTimeAsync(1000);
    expect(sources).toHaveLength(2);
    last().fail(2);
    await vi.advanceTimersByTimeAsync(1000);
    expect(sources).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1000);
    expect(sources).toHaveLength(3);
  });

  it("stops completely when unsubscribed", async () => {
    const { sources, stop, last } = setup();
    last().fail(2);
    stop();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sources).toHaveLength(1);
  });
});
