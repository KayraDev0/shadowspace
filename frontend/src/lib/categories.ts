/** Finding and grade categories, in display order. Every one needs a `category.*` translation. */
export const CATEGORIES = [
  "domain",
  "dns",
  "email",
  "subdomain",
  "tls",
  "web",
  "exposure",
  "takeover",
] as const;

export type Category = (typeof CATEGORIES)[number];
