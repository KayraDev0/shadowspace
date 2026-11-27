import * as Dialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/shared/badges";
import { ClassicRetry } from "@/components/shared/ClassicRetry";
import { FactList, MonoList, OptionalMono } from "@/components/shared/facts";
import { WildcardDefaultBadge } from "@/components/shared/hosts";
import { MonoValue } from "@/components/shared/MonoValue";
import { Button } from "@/components/ui/button";
import type { WebHost, WebSide } from "@/lib/api/facts";

function Chain({ start, side }: { start: string; side: WebSide | undefined }) {
  const { t } = useTranslation();
  const steps = [start, ...(side?.redirects ?? [])];
  return (
    <div className="space-y-2">
      <ol className="space-y-1">
        {steps.map((url, index) => (
          // Target-controlled text: shown, never linked.
          <li key={`${index}:${url}`} className="flex gap-2">
            <span aria-hidden className="text-subtle">
              {index === 0 ? "•" : "→"}
            </span>
            <MonoValue value={url} />
          </li>
        ))}
      </ol>
      <p className="flex flex-wrap gap-1.5">
        {side?.status != null && <Badge>HTTP {side.status}</Badge>}
        {side?.stop && <Badge>{t(`webStop.${side.stop}`)}</Badge>}
        {side?.stop === "error" && side.error && <Badge className="font-mono">{side.error}</Badge>}
      </p>
    </div>
  );
}

const Heading = ({ children }: { children: React.ReactNode }) => (
  <h3 className="mb-2 text-xs font-medium text-subtle uppercase">{children}</h3>
);

export function HostDetail({ host, onClose }: { host: WebHost; onClose: () => void }) {
  const { t } = useTranslation();
  const headers = Object.entries(host.security_headers ?? {});
  const version = host.version_headers ?? {};
  return (
    <Dialog.Root open onOpenChange={(open) => !open && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/60" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed inset-y-0 right-0 z-50 w-full max-w-xl space-y-6 overflow-y-auto border-l bg-surface p-6 text-sm"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0 space-y-2">
              <Dialog.Title className="font-mono text-base break-all">{host.host}</Dialog.Title>
              {host.wildcard_default && <WildcardDefaultBadge />}
            </div>
            <Dialog.Close asChild>
              <Button variant="ghost" size="icon" aria-label={t("common.close")}>
                <X aria-hidden />
              </Button>
            </Dialog.Close>
          </div>
          <FactList
            items={[
              [t("webTab.statusCode"), <OptionalMono key="s" value={host.status?.toString()} />],
              [
                t("webTab.pageTitle"),
                <span key="t" className="break-words">
                  {host.title || "—"}
                </span>,
              ],
              [t("webTab.finalUrl"), <OptionalMono key="u" value={host.url} />],
              ["Server", <OptionalMono key="server" value={version.server} />],
              ["X-Powered-By", <OptionalMono key="powered" value={version["x-powered-by"]} />],
              ...Object.entries(version)
                .filter(([name]) => name !== "server" && name !== "x-powered-by")
                .map(
                  ([name, value]) =>
                    [name, <OptionalMono key={name} value={value} />] as [string, React.ReactNode],
                ),
            ]}
          />
          {host.classic_retry && <ClassicRetry retry={host.classic_retry} />}
          <section>
            <Heading>{t("webTab.httpChain")}</Heading>
            <Chain start={`http://${host.host}/`} side={host.http} />
          </section>
          <section>
            <Heading>{t("webTab.httpsChain")}</Heading>
            <Chain start={`https://${host.host}/`} side={host.https} />
          </section>
          <section>
            <Heading>{t("webTab.securityHeaders")}</Heading>
            <FactList
              items={headers.map(([name, value]) => [
                name,
                <OptionalMono key={name} value={value} />,
              ])}
            />
          </section>
          <section>
            <Heading>{t("webTab.cookies")}</Heading>
            {host.cookies?.length ? (
              <ul className="space-y-2">
                {host.cookies.map((cookie) => (
                  <li key={cookie.name} className="flex flex-wrap items-center gap-1.5">
                    <MonoValue value={cookie.name} />
                    <Badge>{t(cookie.secure ? "webTab.secureOn" : "webTab.secureOff")}</Badge>
                    <Badge>
                      {t(cookie.http_only ? "webTab.httpOnlyOn" : "webTab.httpOnlyOff")}
                    </Badge>
                    {cookie.same_site && <Badge>SameSite={cookie.same_site}</Badge>}
                  </li>
                ))}
              </ul>
            ) : (
              <MonoList values={[]} />
            )}
          </section>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
