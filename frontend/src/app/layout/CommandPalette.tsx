import { Title } from "@radix-ui/react-dialog";
import { Command } from "cmdk";
import { Globe, Radar } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useLocation, useNavigate } from "react-router-dom";

import { currentInvestigationId, INVESTIGATION_NAV, investigationPath, MAIN_NAV } from "@/app/nav";
import { useInvestigationList } from "@/lib/api/hooks";
import { looksLikeDomain } from "@/lib/format";

const ITEM =
  "flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-secondary data-[selected=true]:bg-elevated data-[selected=true]:text-foreground";
const GROUP =
  "[&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-subtle";

export default function CommandPalette({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const { data } = useInvestigationList();
  const investigationId = currentInvestigationId(useLocation().pathname);
  const typed = search.trim();

  const go = (to: string) => {
    onOpenChange(false);
    setSearch("");
    navigate(to);
  };

  return (
    <Command.Dialog
      open={open}
      onOpenChange={onOpenChange}
      label={t("palette.title")}
      overlayClassName="fixed inset-0 z-40 bg-black/60"
      contentClassName="fixed top-[15vh] left-1/2 z-50 w-[min(36rem,calc(100vw-2rem))] -translate-x-1/2 overflow-hidden rounded-lg border border-border-hover bg-surface"
      aria-describedby={undefined}
    >
      <Title className="sr-only">{t("palette.title")}</Title>
      <Command.Input
        value={search}
        onValueChange={setSearch}
        placeholder={t("palette.placeholder")}
        className="w-full border-b bg-transparent px-4 py-3 text-sm outline-none placeholder:text-subtle"
      />
      <Command.List className="max-h-80 overflow-y-auto p-2">
        <Command.Empty className="py-8 text-center text-sm text-secondary">
          {t("palette.empty")}
        </Command.Empty>
        {looksLikeDomain(typed) && (
          <Command.Group heading={t("palette.actions")} className={GROUP}>
            <Command.Item
              forceMount
              value={`scan ${typed}`}
              onSelect={() => go(`/new?domain=${encodeURIComponent(typed)}`)}
              className={ITEM}
            >
              <Radar className="size-4" aria-hidden />
              {t("palette.scan", { domain: typed })}
            </Command.Item>
          </Command.Group>
        )}
        {Boolean(data?.items.length) && (
          <Command.Group heading={t("palette.recent")} className={GROUP}>
            {data?.items.slice(0, 50).map((item) => (
              <Command.Item
                key={item.id}
                value={`${item.domain} ${item.id}`}
                onSelect={() => go(investigationPath(item.id))}
                className={ITEM}
              >
                <Globe className="size-4" aria-hidden />
                <span className="font-mono text-[13px]">{item.domain}</span>
              </Command.Item>
            ))}
          </Command.Group>
        )}
        <Command.Group heading={t("palette.pages")} className={GROUP}>
          {MAIN_NAV.map((item) => (
            <Command.Item
              key={item.key}
              value={t(`nav.${item.key}`)}
              onSelect={() => go(item.path)}
              className={ITEM}
            >
              <item.icon className="size-4" aria-hidden />
              {t(`nav.${item.key}`)}
            </Command.Item>
          ))}
          {investigationId &&
            INVESTIGATION_NAV.map((item) => (
              <Command.Item
                key={item.key}
                value={t(`nav.${item.key}`)}
                onSelect={() => go(investigationPath(investigationId, item.path))}
                className={ITEM}
              >
                <item.icon className="size-4" aria-hidden />
                {t(`nav.${item.key}`)}
              </Command.Item>
            ))}
        </Command.Group>
      </Command.List>
    </Command.Dialog>
  );
}
