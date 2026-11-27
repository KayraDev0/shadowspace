import { forwardRef, type ComponentProps } from "react";

import { cn } from "@/lib/utils";

export const Input = forwardRef<HTMLInputElement, ComponentProps<"input">>(function Input(
  { className, ...props },
  ref,
) {
  return (
    <input
      ref={ref}
      className={cn(
        "h-9 w-full rounded-md border bg-background px-3 text-sm placeholder:text-subtle hover:border-border-hover focus-visible:outline-2 focus-visible:outline-ring",
        className,
      )}
      {...props}
    />
  );
});
