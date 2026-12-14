import { Download, FileCode2, FileSpreadsheet, FileText } from "lucide-react";
import { useEffect, useRef, useState, type JSX } from "react";
import { FolderPicker } from "../../components/FolderPicker";
import { Button, Input, Switch, Textarea } from "../../components/ui";
import { InlineState } from "../../components/workbench/InlineState";
import { api } from "../../lib/api";
import { errorMessage } from "../../lib/commandError";
import { save } from "../../lib/dialog";
import { saveDownload } from "../../lib/download";
import { cacheReportIdentity, readReportIdentity } from "../../lib/reportIdentity";
import { useAppStore, useToastStore } from "../../lib/stores";
import { serverMode } from "../../lib/transport";
import type { ComplianceReportFormat, FindingsReportRequest, ProjectFindingsSummary } from "../../lib/types";
import { FixFirst, OpenFindingCounts, ScanCoverage } from "./ProjectSummary";

const FORMATS: Array<{ id: ComplianceReportFormat; extension: string; label: string; description: string; icon: typeof FileText }> = [
  { id: "pdf", extension: "pdf", label: "PDF", description: "A paginated document for a manager, client or auditor.", icon: FileText },
  { id: "html", extension: "html", label: "Web page", description: "One self-contained file that opens in any browser.", icon: FileCode2 },
  { id: "markdown", extension: "md", label: "Markdown", description: "For a repository, wiki or ticket.", icon: FileText },
  { id: "csv", extension: "csv", label: "Spreadsheet (CSV)", description: "One row per finding, all of them.", icon: FileSpreadsheet },
  { id: "json", extension: "json", label: "JSON", description: "Every field, for another program.", icon: FileCode2 },
];

const folderName = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() ?? "project";

export function FindingsReport(): JSX.Element {
  const push = useToastStore((state) => state.push);
  const activeProject = useAppStore((state) => state.activeProject);
  const [projectPath, setProjectPath] = useState(activeProject ?? "");
  const [known, setKnown] = useState<ProjectFindingsSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [format, setFormat] = useState<ComplianceReportFormat>("pdf");
  const [title, setTitle] = useState("");
  const [identity, setIdentity] = useState(readReportIdentity);
  const [classification, setClassification] = useState("Confidential");
  const [note, setNote] = useState("");
  const [includeEvidence, setIncludeEvidence] = useState(true);
  const [includeDismissed, setIncludeDismissed] = useState(true);
  const [working, setWorking] = useState(false);
  const request = useRef(0);

  const path = projectPath.trim();
  useEffect(() => {
    const token = ++request.current;
    setKnown(null);
    setError(null);
    setSaveError(null);
    setLoading(Boolean(path));
    if (!path) return;
    // A path typed by hand changes on every key; ask once it settles.
    const timer = setTimeout(() => {
      api.projectFindingsSummary(path)
        .then((loaded) => { if (token === request.current) setKnown(loaded); })
        .catch((cause) => { if (token === request.current) setError(errorMessage(cause)); })
        .finally(() => { if (token === request.current) setLoading(false); });
    }, 250);
    return () => { clearTimeout(timer); request.current += 1; };
  }, [path]);

  const name = known?.project ?? folderName(path);
  const selected = FORMATS.find((item) => item.id === format) ?? FORMATS[0];
  const scanned = (known?.summary.runs.length ?? 0) > 0;

  const create = async () => {
    const report: FindingsReportRequest = {
      projectPath: path,
      format,
      metadata: {
        title: title.trim() || `Security findings: ${name}`,
        organization: identity.organization,
        preparedBy: identity.preparedBy,
        classification,
        note,
        includeEvidence,
        includeDismissed,
      },
    };
    setWorking(true);
    setSaveError(null);
    try {
      let warnings: string[];
      if (serverMode) {
        const download = await api.downloadFindingsReport(report);
        saveDownload(download);
        warnings = download.warnings;
        push("success", `Downloaded ${download.fileName}`);
      } else {
        const destination = await save({
          defaultPath: `${name}-security-findings.${selected.extension}`,
          filters: [{ name: selected.label, extensions: [selected.extension] }],
        });
        if (!destination) return;
        const receipt = await api.writeFindingsReport(report, destination);
        warnings = receipt.warnings;
        push("success", `Saved ${receipt.outputPath}`);
      }
      cacheReportIdentity(identity);
      for (const warning of warnings) push("info", warning);
    } catch (cause) {
      setSaveError(errorMessage(cause));
    } finally {
      setWorking(false);
    }
  };

  return (
    <div className="grid gap-5 min-[1050px]:grid-cols-[minmax(0,1fr)_minmax(24rem,0.9fr)]">
      <div className="space-y-5">
        <section className="surface-card p-4">
          <h2 className="text-[13px] font-semibold text-text-primary">1. Project</h2>
          <p className="mt-1 text-[12px] text-text-muted">The report uses the latest completed scan of each kind saved for this folder.</p>
          <div className="mt-3"><FolderPicker value={projectPath} onChange={setProjectPath} inputLabel="Report project folder" /></div>
        </section>

        <section className="surface-card p-4">
          <h2 className="text-[13px] font-semibold text-text-primary">2. Format</h2>
          <div className="mt-3 grid gap-2 min-[700px]:grid-cols-2">
            {FORMATS.map((item) => {
              const Icon = item.icon;
              const active = format === item.id;
              return (
                <button key={item.id} type="button" aria-pressed={active} onClick={() => setFormat(item.id)} className={`flex items-start gap-3 rounded-sm border p-3 text-left ${active ? "border-accent bg-accent-subtle" : "border-border bg-surface-primary hover:bg-surface-hover"}`}>
                  <Icon size={15} aria-hidden="true" className={active ? "text-accent" : "text-text-muted"} />
                  <span><strong className="block text-[12px] text-text-primary">{item.label}</strong><span className="mt-1 block text-[11px] leading-relaxed text-text-muted">{item.description}</span></span>
                </button>
              );
            })}
          </div>
          <div className="mt-4 flex flex-wrap gap-x-5 gap-y-2 border-t border-border pt-4">
            <Switch checked={includeEvidence} onChange={setIncludeEvidence} label="Include matched code" />
            <Switch checked={includeDismissed} onChange={setIncludeDismissed} label="Include dismissed findings and reasons" />
          </div>
        </section>

        <section className="surface-card p-4">
          <h2 className="text-[13px] font-semibold text-text-primary">3. Cover details</h2>
          <p className="mt-1 text-[12px] text-text-muted">All optional. Empty fields are left out of the report.</p>
          <div className="mt-3 grid gap-3 min-[700px]:grid-cols-2">
            <label className="text-[12px] text-text-secondary min-[700px]:col-span-2">Report title<Input className="mt-1" value={title} onChange={(event) => setTitle(event.target.value)} maxLength={160} placeholder={path ? `Security findings: ${name}` : "Security findings"} /></label>
            <label className="text-[12px] text-text-secondary">Organization<Input className="mt-1" value={identity.organization} onChange={(event) => setIdentity({ ...identity, organization: event.target.value })} maxLength={160} /></label>
            <label className="text-[12px] text-text-secondary">Prepared by<Input className="mt-1" value={identity.preparedBy} onChange={(event) => setIdentity({ ...identity, preparedBy: event.target.value })} maxLength={160} /></label>
            <label className="text-[12px] text-text-secondary">Classification<Input className="mt-1" value={classification} onChange={(event) => setClassification(event.target.value)} maxLength={80} /></label>
            <label className="text-[12px] text-text-secondary min-[700px]:col-span-2">Note<Textarea className="mt-1 min-h-20 resize-y" value={note} onChange={(event) => setNote(event.target.value)} maxLength={8000} placeholder="Printed under the generated summary." /></label>
          </div>
        </section>
      </div>

      <section className="min-w-0 self-start overflow-hidden surface-card min-[1050px]:sticky min-[1050px]:top-5">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-3">
          <h2 className="text-[13px] font-semibold text-text-primary">What the report will say</h2>
          <Button variant="primary" disabled={!scanned || working} onClick={() => void create()}>
            <Download size={13} aria-hidden="true" />{working ? "Working…" : serverMode ? "Download report" : "Save report…"}
          </Button>
        </header>
        <div className="space-y-4 p-4">
          {saveError && <InlineState tone="error" compact title="The report could not be created" description={saveError} />}
          {error && <InlineState tone="error" compact title="This project could not be read" description={error} />}
          {loading && <InlineState tone="running" compact title="Reading saved scans" />}
          {!path && <InlineState tone="idle" title="Choose a project" description="Its open findings and what to fix first will appear here." />}
          {known && !scanned && <InlineState tone="empty" title="No completed scan is saved" description="Run a source or dependency scan of this folder, then come back." />}
          {known && scanned && (
            <>
              <OpenFindingCounts summary={known.summary} />
              <FixFirst summary={known.summary} />
              <ScanCoverage summary={known.summary} />
            </>
          )}
        </div>
      </section>
    </div>
  );
}
