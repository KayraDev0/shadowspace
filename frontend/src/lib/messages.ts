/**
 * Collector errors and warnings arrive as `code` or `code|key=value|…`
 * (see backend/app/core/messages.py).
 */
export function parseMessage(raw: string): { code: string; params: Record<string, string> } {
  const [code = "", ...pairs] = raw.split("|");
  const params: Record<string, string> = {};
  for (const pair of pairs) {
    const split = pair.indexOf("=");
    if (split > 0) params[pair.slice(0, split)] = pair.slice(split + 1);
  }
  return { code, params };
}

interface Translator {
  t: (key: string, params: Record<string, string>) => string;
  exists: (key: string) => boolean;
}

/** Translated text; anything that is not a known code (older scans) is shown as it is. */
export function translateMessage(raw: string, { t, exists }: Translator): string {
  const { code, params } = parseMessage(raw);
  const key = `messages.${code}`;
  return /^\w+$/.test(code) && exists(key) ? t(key, params) : raw;
}
