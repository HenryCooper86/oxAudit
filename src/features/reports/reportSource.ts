import { create } from "zustand";

/** Which report Report Studio shows. Other pages set it before opening it. */
export type ReportSource = "findings" | "compliance";

export const useReportSource = create<{ source: ReportSource; setSource(source: ReportSource): void }>((set) => ({
  source: "findings",
  setSource: (source) => set({ source }),
}));
