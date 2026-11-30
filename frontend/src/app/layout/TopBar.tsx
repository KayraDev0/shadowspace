import { ChevronRight, Search } from "lucide-react";
import { Fragment } from "react";
import { useTranslation } from "react-i18next";
import { Link, useLocation } from "react-router-dom";

import {
  currentInvestigationId,
  INVESTIGATION_NAV,
  investigationPath,
  MAIN_NAV,
  VERIFICATIONS_PATH,
} from "@/app/nav";
import { StatusBadge } from "@/components/shared/badges";
import { useInvestigation } from "@/lib/api/hooks";

const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.userAgent);
const SHORTCUT = IS_MAC ? "⌘K" : "Ctrl K";

interface Crumb {
  label: string;
  to: string;
  mono?: boolean;
}

export function TopBar({ onOpenPalette }: { onOpenPalette: () => void }) {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const id = currentInvestigationId(pathname);
  const { data } = useInvestigation(id);

  const crumbs: Crumb[] = [];
  if (id) {
    crumbs.push({ label: t("nav.investigations"), to: "/investigations" });
    crumbs.push({ label: data?.domain ?? "…", to: investigationPath(id), mono: true });
    const section = pathname.split("/")[3];
    const item = INVESTIGATION_NAV.find((entry) => entry.path === section);
    if (section && item) {
      crumbs.push({ label: t(`nav.${item.key}`), to: pathname });
    }
  } else {
    const item = MAIN_NAV.find((entry) => entry.path === pathname);
    if (item) crumbs.push({ label: t(`nav.${item.key}`), to: item.path });
    if (pathname === VERIFICATIONS_PATH) {
      crumbs.push({ label: t("nav.settings"), to: "/settings" });
      crumbs.push({ label: t("nav.verifiedDomains"), to: VERIFICATIONS_PATH });
    }
  }

  return (
    <div className="sticky top-0 z-10 flex h-14 items-center gap-3 border-b bg-background/90 px-4 backdrop-blur md:px-6">
      <nav aria-label="Breadcrumb" className="flex min-w-0 flex-1 items-center gap-1.5 text-sm">
        {crumbs.map((crumb, index) => (
          <Fragment key={crumb.to}>
            {index > 0 && <ChevronRight className="size-3.5 shrink-0 text-subtle" aria-hidden />}
            <Link
              to={crumb.to}
              aria-current={index === crumbs.length - 1 ? "page" : undefined}
              className={`truncate rounded hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring ${index === crumbs.length - 1 ? "text-foreground" : "text-secondary"} ${crumb.mono ? "font-mono text-[13px]" : ""}`}
            >
              {crumb.label}
            </Link>
          </Fragment>
        ))}
      </nav>
      {data && <StatusBadge status={data.status} />}
      <button
        type="button"
        onClick={onOpenPalette}
        aria-label={t("palette.open")}
        className="flex h-8 items-center gap-2 rounded-md border px-2.5 text-sm text-subtle hover:border-border-hover hover:text-secondary focus-visible:outline-2 focus-visible:outline-ring"
      >
        <Search className="size-3.5" aria-hidden />
        <span className="hidden lg:inline">{t("palette.open")}</span>
        <kbd className="hidden rounded border px-1.5 font-mono text-[11px] sm:inline">
          {SHORTCUT}
        </kbd>
      </button>
    </div>
  );
}
