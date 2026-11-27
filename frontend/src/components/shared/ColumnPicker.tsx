import { Columns3 } from "lucide-react";
import { useTranslation } from "react-i18next";

/** A disclosure with one checkbox per optional column. */
export function ColumnPicker<Id extends string>({
  options,
  visible,
  onToggle,
  onReset,
}: {
  options: { id: Id; label: string }[];
  visible: readonly Id[];
  onToggle: (id: Id) => void;
  onReset: () => void;
}) {
  const { t } = useTranslation();
  return (
    <details
      className="relative"
      onKeyDown={(event) => {
        if (event.key !== "Escape" || !event.currentTarget.open) return;
        event.currentTarget.open = false;
        event.currentTarget.querySelector("summary")?.focus();
      }}
      onBlur={(event) => {
        const next = event.relatedTarget;
        if (next && !event.currentTarget.contains(next)) event.currentTarget.open = false;
      }}
    >
      <summary className="flex h-8 cursor-pointer list-none items-center gap-2 rounded-md border px-3 text-sm font-medium hover:border-border-hover hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring">
        <Columns3 className="size-4" aria-hidden />
        {t("columns.choose")}
      </summary>
      <fieldset className="absolute left-0 z-20 mt-1 w-56 space-y-1 rounded-lg border bg-elevated p-3">
        <legend className="sr-only">{t("columns.choose")}</legend>
        {options.map((option) => (
          <label key={option.id} className="flex cursor-pointer items-center gap-2 py-1 text-sm">
            <input
              type="checkbox"
              checked={visible.includes(option.id)}
              onChange={() => onToggle(option.id)}
              className="size-4 accent-primary focus-visible:outline-2 focus-visible:outline-ring"
            />
            {option.label}
          </label>
        ))}
        <button
          type="button"
          onClick={onReset}
          className="mt-1 rounded text-xs text-secondary underline hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
        >
          {t("columns.reset")}
        </button>
      </fieldset>
    </details>
  );
}
