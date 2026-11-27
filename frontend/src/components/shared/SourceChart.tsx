// Loaded lazily so Recharts stays out of the initial bundle.
import { useTranslation } from "react-i18next";

import { sourceName } from "@/lib/sources";

import BarListChart from "./BarListChart";

/** One measure, so one neutral colour: severity colours must keep their meaning. */
const BAR_COLOR = "var(--color-chart)";

export default function SourceChart({ sources }: { sources: [string, number][] }) {
  const { t } = useTranslation();
  const data = sources.map(([source, count]) => ({
    key: source,
    label: sourceName(source, t),
    count,
    color: BAR_COLOR,
  }));
  return <BarListChart data={data} valueName={t("overview.names")} labelWidth={148} />;
}
