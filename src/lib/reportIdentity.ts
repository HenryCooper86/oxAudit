/**
 * The organization and author last typed into a report or an assessment, so
 * nobody has to type them again. Kept on this device only.
 */
export interface ReportIdentity {
  organization: string;
  preparedBy: string;
}

const KEY = "oxaudit.report-identity.v1";

export function readReportIdentity(): ReportIdentity {
  try {
    const value: unknown = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    const field = (name: keyof ReportIdentity) => {
      const text = (value as Partial<Record<string, unknown>> | null)?.[name];
      return typeof text === "string" ? text.slice(0, 160) : "";
    };
    return { organization: field("organization"), preparedBy: field("preparedBy") };
  } catch {
    return { organization: "", preparedBy: "" };
  }
}

export function cacheReportIdentity(identity: ReportIdentity): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(identity));
  } catch {
    /* private mode / quota: the fields simply start empty next time */
  }
}
