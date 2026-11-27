import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

const VIRTUALIZE_FROM = 100;
const ROW_HEIGHT = 44;

/**
 * Sortable, searchable table. Rows are divs in a CSS grid (with table roles) so that
 * lists of 100+ rows can be virtualised with variable row heights.
 */
export function DataTable<Row>({
  data,
  columns,
  template,
  label,
  onRowClick,
  toolbar,
  minWidth = "36rem",
  rowClassName,
}: {
  data: Row[];
  // Column value types differ per column, which TanStack types as `any`.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  columns: ColumnDef<Row, any>[];
  /** `grid-template-columns`, one track per column. */
  template: string;
  label: string;
  onRowClick?: (row: Row) => void;
  /** Shown next to the search box; receives the rows as currently searched and sorted. */
  toolbar?: (visible: Row[]) => ReactNode;
  minWidth?: string;
  rowClassName?: (row: Row) => string | undefined;
}) {
  const { t } = useTranslation();
  const [sorting, setSorting] = useState<SortingState>([]);
  const [globalFilter, setGlobalFilter] = useState("");
  const table = useReactTable({
    data,
    columns,
    state: { sorting, globalFilter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setGlobalFilter,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    globalFilterFn: "includesString",
  });
  const rows = table.getRowModel().rows;
  const virtual = rows.length >= VIRTUALIZE_FROM;
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: virtual ? rows.length : 0,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
  });

  const renderRow = (index: number, extra?: React.ComponentProps<"div">) => {
    const row = rows[index];
    if (!row) return null;
    return (
      <div
        key={row.id}
        role="row"
        {...extra}
        onClick={onRowClick ? () => onRowClick(row.original) : undefined}
        className={cn(
          "grid items-start gap-3 border-b px-4 py-3 text-sm last:border-b-0",
          onRowClick && "cursor-pointer hover:bg-elevated",
          rowClassName?.(row.original),
        )}
        style={{ gridTemplateColumns: template, ...extra?.style }}
      >
        {row.getVisibleCells().map((cell) => (
          <div role="cell" key={cell.id} className="min-w-0">
            {flexRender(cell.column.columnDef.cell, cell.getContext())}
          </div>
        ))}
      </div>
    );
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="search"
          value={globalFilter}
          onChange={(event) => setGlobalFilter(event.target.value)}
          placeholder={t("common.search")}
          aria-label={t("common.search")}
          className="max-w-xs"
        />
        {toolbar?.(rows.map((row) => row.original))}
      </div>
      <div className="overflow-x-auto rounded-lg border bg-surface">
        <div role="table" aria-label={label} aria-rowcount={rows.length + 1} style={{ minWidth }}>
          <div
            role="row"
            className="grid gap-3 border-b px-4 py-2.5 text-xs font-medium text-subtle uppercase"
            style={{ gridTemplateColumns: template }}
          >
            {table.getHeaderGroups()[0]?.headers.map((header) => {
              const sorted = header.column.getIsSorted();
              const Icon = sorted === "asc" ? ArrowUp : sorted === "desc" ? ArrowDown : ArrowUpDown;
              const content = flexRender(header.column.columnDef.header, header.getContext());
              return (
                <div
                  role="columnheader"
                  key={header.id}
                  aria-sort={
                    sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : undefined
                  }
                >
                  {header.column.getCanSort() ? (
                    <button
                      type="button"
                      onClick={header.column.getToggleSortingHandler()}
                      className="inline-flex items-center gap-1 rounded uppercase hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
                    >
                      {content}
                      <Icon className="size-3" aria-hidden />
                    </button>
                  ) : (
                    content
                  )}
                </div>
              );
            })}
          </div>
          {rows.length === 0 && (
            <p className="px-4 py-8 text-center text-sm text-secondary">{t("common.noResults")}</p>
          )}
          {virtual ? (
            <div ref={scrollRef} className="max-h-[32rem] overflow-y-auto" tabIndex={0}>
              <div className="relative" style={{ height: virtualizer.getTotalSize() }}>
                {virtualizer.getVirtualItems().map((item) =>
                  renderRow(item.index, {
                    ref: virtualizer.measureElement,
                    "data-index": item.index,
                    "aria-rowindex": item.index + 2,
                    style: {
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      transform: `translateY(${item.start}px)`,
                    },
                  } as React.ComponentProps<"div">),
                )}
              </div>
            </div>
          ) : (
            rows.map((_, index) => renderRow(index))
          )}
        </div>
      </div>
    </div>
  );
}
