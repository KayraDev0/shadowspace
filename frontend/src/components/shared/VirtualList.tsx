import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef, type ReactNode } from "react";

const VIRTUALIZE_FROM = 100;

/**
 * A plain `<ul>` for short lists; from 100 items on, a scrolling box that only renders the
 * rows in view (variable row heights are measured).
 */
export function VirtualList<Item>({
  items,
  itemKey,
  renderItem,
  label,
  estimate = 56,
  className = "divide-y",
}: {
  items: readonly Item[];
  itemKey: (item: Item) => string;
  renderItem: (item: Item) => ReactNode;
  label: string;
  estimate?: number;
  className?: string;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = items.length >= VIRTUALIZE_FROM;
  const virtualizer = useVirtualizer({
    count: virtual ? items.length : 0,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => estimate,
    overscan: 10,
  });

  if (!virtual) {
    return (
      <ul aria-label={label} className={className}>
        {items.map((item) => (
          <li key={itemKey(item)}>{renderItem(item)}</li>
        ))}
      </ul>
    );
  }

  return (
    <div ref={scrollRef} className="max-h-[36rem] overflow-y-auto">
      <ul
        aria-label={label}
        aria-rowcount={items.length}
        className="relative"
        style={{ height: virtualizer.getTotalSize() }}
      >
        {virtualizer.getVirtualItems().map((row) => {
          const item = items[row.index];
          if (item === undefined) return null;
          return (
            <li
              key={itemKey(item)}
              data-index={row.index}
              ref={virtualizer.measureElement}
              className="absolute inset-x-0 border-b last:border-b-0"
              style={{ transform: `translateY(${row.start}px)` }}
            >
              {renderItem(item)}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
