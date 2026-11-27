import { lazy, Suspense } from "react";

import { Skeleton } from "@/components/ui/skeleton";
import type { SeverityCounts } from "@/lib/api/types";

const SeverityChart = lazy(() => import("./SeverityChart"));

export function LazySeverityChart({ counts }: { counts: SeverityCounts }) {
  // The fixed height reserves the space, so loading the chart causes no layout shift.
  return (
    <div className="h-44">
      <Suspense fallback={<Skeleton className="h-full" />}>
        <SeverityChart counts={counts} />
      </Suspense>
    </div>
  );
}
