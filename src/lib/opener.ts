/**
 * External link opening with a browser fallback: the desktop delegates to
 * the OS opener plugin; against the headless server a plain new tab is the
 * same user-visible outcome.
 */
import { openUrl as tauriOpenUrl } from "@tauri-apps/plugin-opener";
import { serverMode } from "./transport";

/** External schemes an advisory/reference link may open. Anything else never
 * reaches the OS opener or `window.open` — `javascript:`, `data:` and custom
 * schemes are refused before they can run in the app's origin. */
const SAFE_URL_SCHEMES: Record<string, true> = { "http:": true, "https:": true, "mailto:": true };

/** The parsed protocol when `url` may be opened, otherwise `null`. */
export function safeUrlScheme(url: string): string | null {
  if (typeof url !== "string") return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  return SAFE_URL_SCHEMES[parsed.protocol] ? parsed.protocol : null;
}

export async function openUrl(url: string): Promise<void> {
  if (!safeUrlScheme(url)) throw new Error("Refusing to open an unsupported URL scheme.");
  if (serverMode) {
    window.open(url, "_blank", "noopener,noreferrer");
    return;
  }
  await tauriOpenUrl(url);
}
