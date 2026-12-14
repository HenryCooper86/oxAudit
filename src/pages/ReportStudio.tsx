import type { JSX } from "react";
import { ToolPage } from "../components/workbench/ToolPage";
import { ComplianceReport } from "../features/reports/ComplianceReport";
import { FindingsReport } from "../features/reports/FindingsReport";
import { useReportSource, type ReportSource } from "../features/reports/reportSource";

const SOURCES: Array<{ id: ReportSource; label: string; description: string }> = [
  { id: "findings", label: "Security findings", description: "What is open in a project, what to fix first, and what was dismissed." },
  { id: "compliance", label: "Compliance readiness", description: "A saved Compliance Center assessment with its evidence and reviews." },
];

export function ReportStudioPage(): JSX.Element {
  const source = useReportSource((state) => state.source);
  const setSource = useReportSource((state) => state.setSource);
  return (
    <ToolPage title="Report Studio" description="Turn saved results into a document for someone who does not use oxAudit.">
      <div role="group" aria-label="Report type" className="grid gap-2 min-[700px]:grid-cols-2">
        {SOURCES.map((item) => (
          <button key={item.id} type="button" aria-pressed={source === item.id} onClick={() => setSource(item.id)} className={`rounded-sm border p-3 text-left ${source === item.id ? "border-accent bg-accent-subtle" : "border-border bg-surface-primary hover:bg-surface-hover"}`}>
            <strong className="block text-[12px] text-text-primary">{item.label}</strong>
            <span className="mt-1 block text-[12px] text-text-muted">{item.description}</span>
          </button>
        ))}
      </div>
      {source === "findings" ? <FindingsReport /> : <ComplianceReport />}
    </ToolPage>
  );
}
