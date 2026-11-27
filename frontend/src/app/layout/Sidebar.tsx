import { PanelLeftClose, PanelLeftOpen, Radar } from "lucide-react";
import { useTranslation } from "react-i18next";
import { NavLink, useLocation } from "react-router-dom";

import {
  currentInvestigationId,
  INVESTIGATION_NAV,
  investigationPath,
  MAIN_NAV,
  type NavItem,
} from "@/app/nav";
import { cn } from "@/lib/utils";

function SidebarLink({ item, to, collapsed }: { item: NavItem; to: string; collapsed: boolean }) {
  const { t } = useTranslation();
  const label = t(`nav.${item.key}`);
  return (
    <NavLink
      to={to}
      end={item.path === "" || item.path === "/" || item.path === "/investigations"}
      title={collapsed ? label : undefined}
      aria-label={label}
      className={({ isActive }) =>
        cn(
          "flex h-8 items-center gap-2.5 rounded-md px-2.5 text-sm focus-visible:outline-2 focus-visible:outline-ring",
          isActive
            ? "bg-primary/10 text-primary"
            : "text-secondary hover:bg-elevated hover:text-foreground",
          collapsed && "justify-center px-0",
        )
      }
    >
      <item.icon className="size-4 shrink-0" aria-hidden />
      {!collapsed && <span className="truncate">{label}</span>}
      {!collapsed && item.soon && (
        <span className="ml-auto text-[10px] text-subtle uppercase">{t("common.soon")}</span>
      )}
    </NavLink>
  );
}

export function Sidebar({
  collapsed,
  canExpand,
  onToggle,
}: {
  collapsed: boolean;
  canExpand: boolean;
  onToggle: () => void;
}) {
  const { t } = useTranslation();
  const investigationId = currentInvestigationId(useLocation().pathname);
  const ToggleIcon = collapsed ? PanelLeftOpen : PanelLeftClose;

  return (
    <aside
      className={cn(
        "sticky top-0 flex h-screen shrink-0 flex-col border-r bg-surface",
        collapsed ? "w-14" : "w-60",
      )}
    >
      <div
        className={cn(
          "flex h-14 items-center gap-2 border-b px-4",
          collapsed && "px-0 justify-center",
        )}
      >
        <Radar className="size-5 text-primary" aria-hidden />
        {!collapsed && <span className="font-semibold tracking-tight">ShadowSpace</span>}
      </div>
      <nav aria-label={t("nav.main")} className="flex-1 space-y-0.5 overflow-y-auto p-2">
        {MAIN_NAV.map((item) => (
          <SidebarLink key={item.key} item={item} to={item.path} collapsed={collapsed} />
        ))}
        {investigationId && (
          <div className="mt-3 space-y-0.5 border-t pt-3">
            {INVESTIGATION_NAV.map((item) => (
              <SidebarLink
                key={item.key}
                item={item}
                to={investigationPath(investigationId, item.path)}
                collapsed={collapsed}
              />
            ))}
          </div>
        )}
      </nav>
      {canExpand && (
        <button
          type="button"
          onClick={onToggle}
          aria-label={t(collapsed ? "nav.expand" : "nav.collapse")}
          aria-expanded={!collapsed}
          className="m-2 grid h-8 place-items-center rounded-md text-subtle hover:bg-elevated hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
        >
          <ToggleIcon className="size-4" aria-hidden />
        </button>
      )}
    </aside>
  );
}
