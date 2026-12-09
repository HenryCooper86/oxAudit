import { useCallback, useEffect, useLayoutEffect, useRef, useState, type JSX } from "react";
import {
  cacheNavigationHidden,
  readNavigationHidden,
  resolveNavigationHidden,
} from "../../lib/navigationPreference";
import { isMacDesktopHost } from "../../lib/platform";
import { useAppStore } from "../../lib/stores";
import { useAppTheme } from "../../lib/useTheme";
import { Sidebar } from "../Sidebar";
import { StatusBar } from "./StatusBar";
import { WorkbenchHeader } from "./WorkbenchHeader";

/**
 * The workbench frame, following oxFuzz's floating shell: a sidebar that is
 * either shown or hidden (no icon rail), and a column of top bar, workspace
 * and status bar. The sidebar, top bar and status bar float on the canvas as
 * inset, rounded panels (`shell-panel`); the workspace scrolls between them.
 * Below 900px the sidebar becomes a drawer.
 *
 * DOM contract (tests and overlay isolation depend on it):
 * `#root > div > section > footer`, `main#main-content` is the only vertical
 * scroller, the first `header` in the document is the shell header, and
 * overlays walk `main` → section → this grid to make the rest inert.
 */
export function AppShell({ children, onOpenCommands }: { children: React.ReactNode; onOpenCommands(): void }): JSX.Element {
  const [navigationOpen, setNavigationOpen] = useState(false);
  const page = useAppStore((state) => state.page);
  const settingsSection = useAppStore((state) => state.settingsSection);
  const mainRef = useRef<HTMLElement>(null);
  const [hiddenPreference, setHiddenPreference] = useState<boolean | null>(readNavigationHidden);
  const navigationHidden = resolveNavigationHidden(hiddenPreference);
  const [macDesktop] = useState(isMacDesktopHost);

  useAppTheme();

  // Tool navigation starts at its heading; result activation owns in-page scrolling.
  useLayoutEffect(() => {
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }, [page, settingsSection]);

  const closeNavigation = useCallback(() => {
    setNavigationOpen(false);
    requestAnimationFrame(() => {
      document.getElementById("navigation-menu-button")?.focus();
    });
  }, []);

  const toggleNavigationHidden = useCallback(() => {
    const next = !navigationHidden;
    setHiddenPreference(next);
    cacheNavigationHidden(next);
  }, [navigationHidden]);

  useEffect(() => {
    if (!navigationOpen) return;

    requestAnimationFrame(() => {
      document
        .querySelector<HTMLElement>('[aria-label="Primary navigation"] button')
        ?.focus();
    });

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        closeNavigation();
        return;
      }

      if (event.key !== "Tab") return;

      const navigation = document.querySelector<HTMLElement>(
        '[aria-label="Primary navigation"]',
      );
      const focusable = Array.from(
        navigation?.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ) ?? [],
      ).filter((element) => element.getClientRects().length > 0);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];

      if (!first || !last) return;

      if (
        event.shiftKey &&
        (document.activeElement === first || !navigation?.contains(document.activeElement))
      ) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [closeNavigation, navigationOpen]);

  return (
    <div
      data-navigation={navigationHidden ? "hidden" : "shown"}
      className={`relative grid h-full min-h-0 grid-rows-[minmax(0,1fr)] overflow-hidden bg-surface-primary max-[900px]:grid-cols-1 ${navigationHidden ? "grid-cols-[minmax(0,1fr)]" : "grid-cols-[240px_minmax(0,1fr)]"}`}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-surface-primary focus:px-4 focus:py-2 focus:text-text-primary"
        onClick={(event) => {
          event.preventDefault();
          document.getElementById("main-content")?.focus();
        }}
      >
        Skip to workspace
      </a>
      <Sidebar
        open={navigationOpen}
        onClose={closeNavigation}
        hidden={navigationHidden}
        onOpenCommands={onOpenCommands}
      />
      <section
        inert={navigationOpen}
        className="grid min-h-0 min-w-0 grid-cols-[minmax(0,1fr)] grid-rows-[auto_minmax(0,1fr)_auto] overflow-hidden"
      >
        <WorkbenchHeader
          onOpenNavigation={() => setNavigationOpen(true)}
          navigationHidden={navigationHidden}
          onToggleNavigation={toggleNavigationHidden}
          reserveTrafficLights={macDesktop && navigationHidden}
        />
        <main ref={mainRef} id="main-content" tabIndex={-1} className="relative min-h-0 min-w-0 overflow-y-auto overscroll-y-contain">
          {children}
        </main>
        <StatusBar />
      </section>
    </div>
  );
}
