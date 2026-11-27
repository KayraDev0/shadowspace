import type { TFunction } from "i18next";

import i18n from "@/i18n";

/** Display name of a discovery source; an unknown one is shown as it is. */
export function sourceName(source: string, t: TFunction): string {
  const key = `sources.${source}`;
  return i18n.exists(key) ? String(t(key as never)) : source;
}
