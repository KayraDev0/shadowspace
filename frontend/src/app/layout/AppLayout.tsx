import { domAnimation, LazyMotion, m, MotionConfig } from "framer-motion";
import { lazy, Suspense, useEffect, useState, useSyncExternalStore } from "react";
import { Outlet, useLocation } from "react-router-dom";

import { Sidebar } from "@/app/layout/Sidebar";
import { TopBar } from "@/app/layout/TopBar";
import { PageSkeleton } from "@/components/shared/layout";

const CommandPalette = lazy(() => import("@/app/layout/CommandPalette"));
const WIDE = "(min-width: 1024px)";

function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (notify) => {
      const list = window.matchMedia(query);
      list.addEventListener("change", notify);
      return () => list.removeEventListener("change", notify);
    },
    () => window.matchMedia(query).matches,
  );
}

export function AppLayout() {
  const wide = useMediaQuery(WIDE);
  const [userCollapsed, setUserCollapsed] = useState(false);
  // `null` until first opened, so the palette chunk loads on demand.
  const [paletteOpen, setPaletteOpen] = useState<boolean | null>(null);
  const { pathname } = useLocation();

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() === "k" && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <LazyMotion features={domAnimation} strict>
      <MotionConfig reducedMotion="user">
        <div className="flex min-h-screen">
          <Sidebar
            collapsed={!wide || userCollapsed}
            canExpand={wide}
            onToggle={() => setUserCollapsed((value) => !value)}
          />
          <div className="min-w-0 flex-1">
            <TopBar onOpenPalette={() => setPaletteOpen(true)} />
            <m.main
              key={pathname}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.16 }}
              className="mx-auto max-w-[1400px] p-4 md:p-6 xl:p-8"
            >
              <Suspense fallback={<PageSkeleton />}>
                <Outlet />
              </Suspense>
            </m.main>
          </div>
        </div>
        {paletteOpen !== null && (
          <Suspense fallback={null}>
            <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
          </Suspense>
        )}
      </MotionConfig>
    </LazyMotion>
  );
}
