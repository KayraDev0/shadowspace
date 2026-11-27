// Loaded lazily (see LazySeverityChart) so Recharts stays out of the initial bundle.
import { useTranslation } from "react-i18next";

import type { SeverityCounts } from "@/lib/api/types";
import { SEVERITIES, SEVERITY_COLOR } from "@/lib/severity";

import BarListChart from "./BarListChart";

export default function SeverityChart({ counts }: { counts: SeverityCounts }) {
  const { t } = useTranslation();
  const data = SEVERITIES.map((severity) => ({
    key: severity,
    label: t(`severity.${severity}`),
    count: counts[severity] ?? 0,
    color: SEVERITY_COLOR[severity],
  }));
  return <BarListChart data={data} valueName={t("nav.findings")} />;
}
