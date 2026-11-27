import type { InvestigationProgress } from "./types";

const MAX_DELAY_MS = 10_000;
const CLOSED = 2; // EventSource.CLOSED

export type ProgressSource = Pick<
  EventSource,
  "addEventListener" | "close" | "readyState" | "onopen" | "onerror"
>;

export interface ProgressHandlers {
  onProgress: (data: InvestigationProgress) => void;
  /** The scan is over. Resolve `false` if the result could not be loaded, to try again. */
  onEnd: () => Promise<boolean>;
  onConnection: (connected: boolean) => void;
}

/** Follows a running scan until it ends or the returned function is called. */
export function subscribeProgress(
  id: string,
  { onProgress, onEnd, onConnection }: ProgressHandlers,
  open: (url: string) => ProgressSource = (url) => new EventSource(url),
): () => void {
  let source: ProgressSource | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let failures = 0;
  let stopped = false;

  const reconnect = () => {
    source?.close();
    clearTimeout(timer);
    timer = setTimeout(connect, Math.min(1000 * 2 ** failures++, MAX_DELAY_MS));
  };

  function connect() {
    const current = open(`/api/investigations/${encodeURIComponent(id)}/events`);
    source = current;
    current.onopen = () => {
      failures = 0;
      onConnection(true);
    };
    current.addEventListener("progress", (event) => {
      onProgress(JSON.parse((event as MessageEvent<string>).data) as InvestigationProgress);
    });
    current.addEventListener("end", () => {
      // Without this the browser would reconnect to the finished stream.
      current.close();
      void onEnd().then((loaded) => {
        if (!loaded && !stopped) reconnect();
      });
    });
    current.onerror = () => {
      onConnection(false);
      // The browser retries by itself, except after a non-200 answer (e.g. API restarting).
      if (current.readyState === CLOSED) reconnect();
    };
  }

  connect();
  return () => {
    stopped = true;
    clearTimeout(timer);
    source?.close();
  };
}
