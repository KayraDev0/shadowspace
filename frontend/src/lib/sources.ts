import type { TFunction } from "i18next";

import i18n from "@/i18n";

/** Display name of a discovery source; an unknown one is shown as it is. */
export function sourceName(source: string, t: TFunction): string {
  const key = `sources.${source}`;
  return i18n.exists(key) ? String(t(key as never)) : source;
}

/** Tier 2 discovery methods; names they found carry a badge of their own. */
export const ACTIVE_SOURCES: ReadonlySet<string> = new Set([
  "dns_bruteforce",
  "permutation",
  "axfr",
]);
