import i18n from "@/i18n";

import { ApiError } from "./client";

/** Translated reason why a scan could not be started. */
export function createErrorMessage(cause: Error): string {
  if (cause instanceof ApiError) {
    const tier2 = `new.errors.${cause.code}`;
    if (cause.code && i18n.exists(tier2)) return i18n.t(tier2 as never);
    if (cause.status === 403) return i18n.t("new.errors.forbidden");
    const key = `domainErrors.${cause.code}`;
    if (cause.code && i18n.exists(key)) return i18n.t(key as never);
    if (cause.status < 500) return i18n.t("domainErrors.generic");
  }
  return i18n.t("errors.api");
}

/** Translated reason why a verification request failed. */
export function verificationErrorMessage(cause: Error): string {
  if (cause instanceof ApiError) {
    for (const key of [`verification.errors.${cause.code}`, `domainErrors.${cause.code}`]) {
      if (cause.code && i18n.exists(key)) return i18n.t(key as never);
    }
    if (cause.status < 500) return i18n.t("verification.errors.generic");
  }
  return i18n.t("errors.api");
}
