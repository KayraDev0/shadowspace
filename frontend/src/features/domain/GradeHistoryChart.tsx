// Imports Recharts: only load this lazily (see DomainHistory).
import { useTranslation } from "react-i18next";
import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { CHART_TOOLTIP } from "@/components/shared/chartTheme";
import { GradeBadge } from "@/components/shared/badges";
import { useLanguage } from "@/i18n";
import type { Grade, HistoryItem } from "@/lib/api/types";
import { CATEGORIES } from "@/lib/categories";
import { formatShortDateTime } from "@/lib/format";

const SCORE: Record<Grade, number> = { A: 5, B: 4, C: 3, D: 2, F: 1 };
const LETTER: Record<number, Grade> = { 5: "A", 4: "B", 3: "C", 2: "D", 1: "F" };

interface Point {
  date: string;
  score: number | null;
}

/**
 * One small step line per category (small multiples): eight series in one chart could only
 * be told apart by colour. Oldest scan on the left; a gap where a category was not graded.
 */
export default function GradeHistoryChart({ items }: { items: HistoryItem[] }) {
  const { t } = useTranslation();
  const language = useLanguage();
  const scans = items.filter((item) => item.status === "done").reverse();
  const series = CATEGORIES.map((category) => {
    const points: Point[] = scans.map((scan) => {
      const grade = scan.grades.find((entry) => entry.category === category)?.grade ?? null;
      return {
        date: formatShortDateTime(scan.created_at, language),
        score: grade ? SCORE[grade] : null,
      };
    });
    const last = [...points].reverse().find((point) => point.score !== null);
    return { category, points, last: last ? LETTER[last.score ?? 0] : null };
  }).filter((entry) => entry.points.some((point) => point.score !== null));

  return (
    <ul className="grid gap-x-6 gap-y-3 sm:grid-cols-2 xl:grid-cols-4">
      {series.map(({ category, points, last }) => {
        const label = t(`category.${category}` as never);
        return (
          <li key={category} className="flex items-center gap-3">
            <GradeBadge grade={last ?? null} className="size-8 text-base" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs text-secondary">{label}</p>
              <div className="h-10">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={points} margin={{ top: 4, right: 4, bottom: 4, left: 4 }}>
                    <XAxis dataKey="date" hide />
                    <YAxis domain={[1, 5]} hide />
                    <Tooltip
                      {...CHART_TOOLTIP}
                      formatter={(value) => [LETTER[Number(value)] ?? "–", label]}
                    />
                    <Line
                      type="stepAfter"
                      dataKey="score"
                      stroke="var(--color-chart)"
                      strokeWidth={2}
                      dot={false}
                      activeDot={{ r: 4, stroke: "var(--color-surface)", strokeWidth: 2 }}
                      isAnimationActive={false}
                      connectNulls={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
