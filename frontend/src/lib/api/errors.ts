import i18n from "@/i18n";

import { ApiError } from "./client";

/** Translated reason why a scan could not be started. */
export function createErrorMessage(cause: Error): string {
  if (cause instanceof ApiError) {
    const key = `domainErrors.${cause.code}`;
    if (cause.code && i18n.exists(key)) return i18n.t(key as never);
    if (cause.status < 500) return i18n.t("domainErrors.generic");
  }
  return i18n.t("errors.api");
}
