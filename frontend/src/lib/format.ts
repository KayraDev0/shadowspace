import type { TFunction } from "i18next";

export function formatDateTime(value: string | null | undefined, locale: string): string {
  return format(value, locale, { dateStyle: "medium", timeStyle: "short" });
}

/** "27 Kas 12:36": compact enough for two scans side by side. */
export function formatShortDateTime(value: string | null | undefined, locale: string): string {
  return format(value, locale, {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** The first block of a UUID, enough to tell scans of one domain apart. */
export const shortId = (id: string): string => id.slice(0, 8);

export function formatDate(value: string | null | undefined, locale: string): string {
  return format(value, locale, { dateStyle: "medium", timeZone: "UTC" });
}

function format(
  value: string | null | undefined,
  locale: string,
  options: Intl.DateTimeFormatOptions,
): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : new Intl.DateTimeFormat(locale, options).format(date);
}

export function formatEvidence(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) return value.length ? value.map(formatEvidence).join("\n") : "[]";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

/** Loose check, only used to offer "scan this" in the command palette; the API validates. */
export function looksLikeDomain(value: string): boolean {
  return /^[^\s/\\:@]+\.[^\s/\\:@.]{2,}\.?$/u.test(value.trim());
}

/** Common X.509 signature algorithm identifiers. */
const SIGNATURE_ALGORITHMS: Record<string, string> = {
  "1.2.840.113549.1.1.4": "MD5 with RSA",
  "1.2.840.113549.1.1.5": "SHA-1 with RSA",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.113549.1.1.11": "SHA-256 with RSA",
  "1.2.840.113549.1.1.12": "SHA-384 with RSA",
  "1.2.840.113549.1.1.13": "SHA-512 with RSA",
  "1.2.840.10045.4.1": "ECDSA with SHA-1",
  "1.2.840.10045.4.3.2": "ECDSA with SHA-256",
  "1.2.840.10045.4.3.3": "ECDSA with SHA-384",
  "1.2.840.10045.4.3.4": "ECDSA with SHA-512",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
};

export function signatureName(certificate: {
  signature_algorithm?: string;
  signature_hash?: string | null;
}): string | null {
  const { signature_algorithm: oid, signature_hash: hash } = certificate;
  return (oid && SIGNATURE_ALGORITHMS[oid]) || hash?.toUpperCase() || oid || null;
}

export function formatNumber(value: number, locale: string): string {
  return new Intl.NumberFormat(locale).format(value);
}

/** "45 sn" or "2 dk 5 sn"; `t` supplies the units. */
export function formatDuration(seconds: number, t: TFunction): string {
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return t("common.durationSeconds", { seconds: total });
  return t("common.durationMinutes", { minutes: Math.floor(total / 60), seconds: total % 60 });
}
