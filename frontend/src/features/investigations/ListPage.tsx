import { Plus, Radar } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState, ErrorState, PageHeader, PageSkeleton } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { InvestigationTable } from "@/features/investigations/InvestigationTable";
import { useInvestigationList } from "@/lib/api/hooks";

const PAGE_SIZE = 100;

export default function ListPage() {
  const { t } = useTranslation();
  const [offset, setOffset] = useState(0);
  const { data, isPending, isError, refetch } = useInvestigationList(PAGE_SIZE, offset);

  const newButton = (
    <Button asChild>
      <Link to="/new">
        <Plus aria-hidden />
        {t("nav.newInvestigation")}
      </Link>
    </Button>
  );

  if (isPending) return <PageSkeleton />;
  if (isError) return <ErrorState onRetry={() => void refetch()} />;

  return (
    <div className="space-y-6">
      <PageHeader title={t("nav.investigations")} actions={newButton} />
      {data.total === 0 ? (
        <EmptyState
          icon={Radar}
          title={t("dashboard.emptyTitle")}
          description={t("dashboard.emptyDescription")}
          action={newButton}
        />
      ) : (
        <>
          <InvestigationTable items={data.items} deletable />
          {data.total > PAGE_SIZE && (
            <div className="flex items-center justify-end gap-3 text-sm text-secondary">
              {t("common.showing", { count: data.items.length, total: data.total })}
              <Button
                variant="outline"
                size="sm"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
              >
                {t("common.previous")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={offset + PAGE_SIZE >= data.total}
                onClick={() => setOffset(offset + PAGE_SIZE)}
              >
                {t("common.next")}
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
