import { useTranslation } from "react-i18next";

import { ErrorState } from "@/components/shared/layout";

export function RouteError() {
  return (
    <div className="p-8">
      <ErrorState onRetry={() => window.location.reload()} />
    </div>
  );
}

export function NotFound() {
  const { t } = useTranslation();
  return <ErrorState title={t("errors.pageNotFound")} />;
}
