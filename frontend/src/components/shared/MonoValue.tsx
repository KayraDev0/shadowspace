import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { cn } from "@/lib/utils";

export function MonoValue({ value, className }: { value: string; className?: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);

  const copy = () => {
    // The clipboard API is unavailable on insecure origins.
    navigator.clipboard?.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };

  return (
    <span className={cn("group inline-flex max-w-full items-start gap-1.5", className)}>
      <span className="min-w-0 font-mono text-[13px] break-all">{value}</span>
      <button
        type="button"
        onClick={copy}
        aria-label={`${t(copied ? "common.copied" : "common.copy")}: ${value.slice(0, 80)}`}
        className="mt-0.5 shrink-0 rounded text-subtle hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring group-hover:text-secondary"
      >
        {copied ? <Check className="size-3.5 text-primary" /> : <Copy className="size-3.5" />}
      </button>
    </span>
  );
}
