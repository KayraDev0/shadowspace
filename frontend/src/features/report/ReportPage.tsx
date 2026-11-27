import { ArrowLeft, Printer } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { I18nextProvider, useTranslation } from "react-i18next";
import { Link, useParams, useSearchParams } from "react-router-dom";

import { investigationPath } from "@/app/nav";
import { ErrorState } from "@/components/shared/layout";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import i18n, { useLanguage, type Language } from "@/i18n";
import { ApiError } from "@/lib/api/client";
import { useReport } from "@/lib/api/hooks";
import { cn } from "@/lib/utils";

import { ReportDocument } from "./ReportDocument";
import { ReportGraph } from "./ReportGraph";

const LANGUAGES: readonly Language[] = ["tr", "en"];

function Toolbar({
  id,
  lang,
  onLang,
  ready,
}: {
  id: string;
  lang: Language;
  onLang: (lang: Language) => void;
  ready: boolean;
}) {
  const { t } = useTranslation();
  return (
    <div className="print-hidden sticky top-0 z-10 border-b bg-elevated/95 backdrop-blur">
      <div className="mx-auto flex max-w-[52rem] flex-wrap items-center gap-x-4 gap-y-2 px-6 py-3">
        <Link
          to={investigationPath(id)}
          className="flex items-center gap-1.5 rounded text-sm text-secondary hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
        >
          <ArrowLeft className="size-4" aria-hidden />
          {t("report.back")}
        </Link>
        <div
          role="group"
          aria-label={t("report.language")}
          className="ml-auto flex rounded-md border bg-background p-0.5"
        >
          {LANGUAGES.map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={lang === value}
              onClick={() => onLang(value)}
              className={cn(
                "h-7 rounded px-2.5 text-xs font-medium uppercase focus-visible:outline-2 focus-visible:outline-ring",
                lang === value
                  ? "bg-elevated text-foreground"
                  : "text-secondary hover:text-foreground",
              )}
            >
              {value}
            </button>
          ))}
        </div>
        <Button onClick={() => window.print()} disabled={!ready} aria-describedby="print-hint">
          <Printer aria-hidden />
          {ready ? t("report.download") : t("report.preparing")}
        </Button>
        <p id="print-hint" className="w-full text-right text-xs text-secondary">
          {t("report.downloadHint")}
        </p>
      </div>
    </div>
  );
}

function ReportBody({
  id,
  lang,
  onLang,
}: {
  id: string;
  lang: Language;
  onLang: (l: Language) => void;
}) {
  const { t } = useTranslation();
  const report = useReport(id);
  const [graphSettled, setGraphSettled] = useState(false);
  const settle = useCallback(() => setGraphSettled(true), []);
  const data = report.data;
  const finished = data?.investigation.status === "done";
  const ready = Boolean(data) && (!finished || graphSettled);

  // White behind the page too (overscroll, short reports), only while the report is open.
  useEffect(() => {
    document.documentElement.classList.add("report-root");
    return () => document.documentElement.classList.remove("report-root");
  }, []);

  useEffect(() => {
    if (!data) return;
    const previous = document.title;
    // Browsers use the title as the PDF file name.
    const date = data.investigation.created_at.slice(0, 10);
    document.title = `${data.investigation.domain} — ShadowSpace ${t("report.kicker")} ${date}`;
    return () => {
      document.title = previous;
    };
  }, [data, t]);

  return (
    <div className="report min-h-screen" data-report-ready={ready ? "true" : "false"}>
      <Toolbar id={id} lang={lang} onLang={onLang} ready={ready} />
      {report.isPending ? (
        <div
          className="mx-auto max-w-[52rem] space-y-6 px-6 py-10"
          role="status"
          aria-label={t("common.loading")}
        >
          <Skeleton className="h-10 w-2/3" />
          <Skeleton className="h-64" />
          <Skeleton className="h-96" />
        </div>
      ) : !data ? (
        <div className="mx-auto max-w-2xl px-6 py-16">
          <ErrorState
            title={
              report.error instanceof ApiError && report.error.status === 404
                ? t("errors.notFound")
                : undefined
            }
            onRetry={() => void report.refetch()}
          />
        </div>
      ) : !finished ? (
        <p className="mx-auto max-w-2xl px-6 py-16 text-center text-secondary">
          {t("report.notReady")}
        </p>
      ) : (
        <ReportDocument
          report={data}
          lang={lang}
          graph={
            <ReportGraph
              id={id}
              domain={data.investigation.domain}
              lang={lang}
              onSettled={settle}
            />
          }
        />
      )}
    </div>
  );
}

/**
 * The printable report. Its language is chosen here (`?lang=`), independent of the app's, by
 * giving the page its own i18n instance over the same translations.
 */
export default function ReportPage() {
  const { id = "" } = useParams();
  const appLanguage = useLanguage();
  const [params, setParams] = useSearchParams();
  const requested = params.get("lang");
  const lang: Language = requested === "en" || requested === "tr" ? requested : appLanguage;
  const instance = useMemo(() => i18n.cloneInstance({ lng: lang, initAsync: false }), [lang]);

  const onLang = (next: Language) => {
    const updated = new URLSearchParams(params);
    updated.set("lang", next);
    setParams(updated, { replace: true });
  };

  return (
    <I18nextProvider i18n={instance}>
      <ReportBody key={lang} id={id} lang={lang} onLang={onLang} />
    </I18nextProvider>
  );
}
