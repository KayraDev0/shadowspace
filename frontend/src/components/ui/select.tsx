import type { ComponentProps } from "react";

import { cn } from "@/lib/utils";

/** A native select: accessible and keyboard friendly without another dependency. */
export function Select({ className, ...props }: ComponentProps<"select">) {
  return (
    <select
      className={cn(
        "h-9 rounded-md border bg-surface px-2.5 text-sm hover:border-border-hover focus-visible:outline-2 focus-visible:outline-ring",
        className,
      )}
      {...props}
    />
  );
}
