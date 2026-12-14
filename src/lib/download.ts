import type { ReportDownload } from "./types";

/**
 * Hand a finished report to the browser to save. The headless server's files
 * live on another machine, so this is how a browser user gets one.
 */
export function saveDownload(download: ReportDownload): void {
  const bytes = Uint8Array.from(atob(download.contentBase64), (character) => character.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: download.mediaType }));
  const link = document.createElement("a");
  link.href = url;
  link.download = download.fileName;
  document.body.append(link);
  link.click();
  link.remove();
  // The browser may read the blob after the click returns.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
