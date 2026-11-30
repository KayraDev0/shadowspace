import type { Verification } from "@/lib/api/types";

export type VerificationDisplay = "pending" | "verified" | "expired" | "revoked" | "failed";

/**
 * The API keeps a failed check `pending` with a `last_error`; the list shows it as failed.
 * A record past its expiry counts as expired even before the API rewrites it.
 */
export function displayStatus(item: Verification, now = Date.now()): VerificationDisplay {
  if (item.status === "revoked" || item.status === "expired") return item.status;
  if (Date.parse(item.expires_at) <= now) return "expired";
  if (item.status === "pending" && item.last_error && item.last_error !== "revoked_by_user") {
    return "failed";
  }
  return item.status;
}

/** The record name as DNS panels that append the zone themselves want it. */
export function shortRecordName(recordName: string, domain: string): string {
  const suffix = `.${domain}`;
  return recordName.endsWith(suffix) ? recordName.slice(0, -suffix.length) : recordName;
}
