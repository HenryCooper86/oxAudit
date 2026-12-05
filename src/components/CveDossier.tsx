import { AlertTriangle, Bot, Calendar, ExternalLink, Loader2 } from "lucide-react";
import { useEffect, useRef, useState, type JSX } from "react";
import { fmtDateTime } from "../lib/format";
import type { AiReadinessStatus } from "../lib/settingsRequests";
import { useAppStore } from "../lib/stores";
import type { CveDetail } from "../lib/types";
import { SafeMarkdown } from "./MarkdownLink";
import { SeverityBadge } from "./SeverityBadge";
import { InlineState } from "./workbench/InlineState";
import { Button } from "./ui";
import { errorMessage } from "../lib/commandError";
import { newId } from "../lib/ids";

/** Start of the warning `cve_detail` writes when the KEV catalog could not be checked. */
const KEV_UNAVAILABLE = "Known-exploited (KEV) signal unavailable:";

export function CveDossier({
  detail,
  loading,
  aiReadiness,
  onOpenUrl,
  onGenerateBriefing,
}: {
  detail: CveDetail | null;
  loading: boolean;
  aiReadiness: AiReadinessStatus;
  onOpenUrl: (url: string) => Promise<void>;
  onGenerateBriefing: () => Promise<string | null>;
}): JSX.Element {
  const openAssistant = useAppStore((state) => state.openAssistant);
  const [briefing, setBriefing] = useState<string | null>(null);
  const [briefingError, setBriefingError] = useState<string | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const briefingRequestRef = useRef(0);
  const aiReady = aiReadiness === "ready";
  const unavailableMessage = {
    loading: "Saved AI settings are still loading.",
    checking: "The newly persisted AI endpoint is still being checked.",
    unconfigured: "Configure an AI provider in Settings to generate a briefing.",
    offline: "The saved AI endpoint is offline. Review Settings before generating a briefing.",
    ready: "",
    unavailable: "AI readiness could not be loaded. Review Settings before generating a briefing.",
    unsupported: "AI briefings are available in the oxAudit desktop app.",
  }[aiReadiness];

  useEffect(() => {
    briefingRequestRef.current += 1;
    setBriefing(null);
    setBriefingError(null);
    setAiLoading(false);
  }, [detail?.item.id]);

  const generateBriefing = async () => {
    if (!aiReady || !detail || aiLoading) return;
    const requestId = ++briefingRequestRef.current;
    setAiLoading(true);
    setBriefingError(null);
    try {
      const generated = await onGenerateBriefing();
      if (requestId !== briefingRequestRef.current) return;
      if (generated) setBriefing(generated);
      else setBriefingError("The AI briefing could not be generated.");
    } catch (error) {
      if (requestId === briefingRequestRef.current)
        setBriefingError(errorMessage(error));
    } finally {
      if (requestId === briefingRequestRef.current) setAiLoading(false);
    }
  };

  if (loading) {
    return (
      <InlineState
        tone="running"
        compact
        title="Loading CVE details"
        description="Retrieving the selected NVD and OSV records."
      />
    );
  }

  if (!detail) {
    return (
      <InlineState
        tone="empty"
        compact
        title="Select a CVE result"
        description="Choose a result to inspect its dossier."
      />
    );
  }

  const { item } = detail;

  // A source that could not be checked must not reach the assistant as
  // "not in KEV": absence is only stated for a source that answered.
  const kevAnswered =
    item.knownExploited ||
    !detail.enrichmentWarnings.some((warning) => warning.startsWith(KEV_UNAVAILABLE));

  const discussCve = () => {
    openAssistant({
      id: newId(),
      label: `CVE dossier: ${item.id}`,
      content: [
        `CVE: ${item.id}`,
        `Severity: ${item.severity ?? "Unknown"}`,
        `CVSS: ${item.cvssScore?.toFixed(1) ?? "Not provided"}`,
        `Exploitation: ${
          item.knownExploited
            ? `In CISA KEV — exploited in the wild${item.ransomware ? " (ransomware campaigns)" : ""}`
            : kevAnswered
              ? "Not in CISA KEV"
              : "CISA KEV not evaluated"
        }${item.epss !== null ? `; EPSS ${(item.epss * 100).toFixed(1)}%` : ""}`,
        `Description:\n${item.description}`,
        `Affected products:\n${item.affectedProducts.length ? item.affectedProducts.join("\n") : "None provided"}`,
        `CWEs:\n${item.cwes.length ? item.cwes.join("\n") : "None provided"}`,
        `Source references:\n${item.references.length ? item.references.join("\n") : "None provided"}`,
        ...(detail.enrichmentWarnings.length > 0
          ? [`Exploitation signals not evaluated:\n${detail.enrichmentWarnings.join("\n")}`]
          : []),
      ].join("\n\n"),
      projectPath: null,
    });
  };

  return (
    <div className="p-4">
      <section
        aria-labelledby="cve-overview-heading"
        className="rounded-md border border-border bg-surface-secondary p-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2
              id="cve-overview-heading"
              className="font-mono text-[15px] font-semibold text-text-primary"
            >
              {item.id}
            </h2>
            <SeverityBadge severity={item.severity} />
            {item.cvssScore !== null && (
              <span className="rounded-sm border border-border px-1.5 py-0.5 font-mono text-[11px] text-text-secondary">
                CVSS {item.cvssScore.toFixed(1)}
              </span>
            )}
            {item.knownExploited && (
              <span
                title={
                  item.ransomware
                    ? "In CISA KEV — used in ransomware campaigns"
                    : "In CISA's Known Exploited Vulnerabilities catalog — exploited in the wild"
                }
                className="inline-flex items-center rounded-full bg-sev-critical px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-white"
              >
                {item.ransomware ? "KEV · ransomware" : "KEV · exploited"}
              </span>
            )}
            {item.epss !== null && (
              <span
                title={`EPSS: ${(item.epss * 100).toFixed(1)}% chance of exploitation in the next 30 days${item.epssPercentile !== null ? ` (${(item.epssPercentile * 100).toFixed(0)}th percentile)` : ""}`}
                className="rounded-sm border border-border px-1.5 py-0.5 font-mono text-[11px] text-text-secondary"
              >
                EPSS {(item.epss * 100).toFixed(1)}%
              </span>
            )}
          </div>
          <Button
            type="button"
            onClick={discussCve}
            variant="accent"
            size="sm"
          >
            <Bot size={12} aria-hidden="true" />
            Discuss in Assistant
          </Button>
        </div>
        {detail.enrichmentWarnings.length > 0 && (
          <div
            role="status"
            className="mt-3 flex items-start gap-2 rounded-md border border-warning-border bg-warning-subtle px-3 py-2 text-[12px] leading-relaxed text-text-secondary"
          >
            <AlertTriangle size={14} aria-hidden="true" className="mt-0.5 shrink-0 text-warning" />
            <div>
              <p className="font-medium text-text-primary">
                Exploitation signals not evaluated
              </p>
              <p className="mt-0.5">
                These sources could not be checked, so a missing signal is
                unknown rather than absent.
              </p>
              <ul className="mt-1 list-disc space-y-1 pl-4">
                {detail.enrichmentWarnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            </div>
          </div>
        )}
        <p className="mt-1 text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">
          Overview
        </p>
        <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-text-muted">
          <span className="inline-flex items-center gap-1">
            <Calendar size={11} aria-hidden="true" /> Published{" "}
            {fmtDateTime(item.published)}
          </span>
          <span className="inline-flex items-center gap-1">
            <Calendar size={11} aria-hidden="true" /> Modified{" "}
            {fmtDateTime(item.modified)}
          </span>
        </div>
        <p className="selectable mt-3 text-[13px] leading-relaxed text-text-primary">
          {item.description}
        </p>
        {item.cwes.length > 0 && (
          <MetadataChips label="CWEs" values={item.cwes} />
        )}
        {item.affectedProducts.length > 0 && (
          <MetadataChips
            label="Affected products"
            values={item.affectedProducts}
          />
        )}
      </section>

      <section
        aria-labelledby="nvd-record-heading"
        className="mt-3 rounded-md border border-border bg-surface-secondary p-4"
      >
        <div className="flex items-center justify-between gap-3">
          <h3
            id="nvd-record-heading"
            className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-secondary"
          >
            NVD record
          </h3>
          <button
            type="button"
            onClick={() =>
              void onOpenUrl(`https://nvd.nist.gov/vuln/detail/${item.id}`)
            }
            className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-surface-active px-2.5 py-1.5 text-[11px] text-info hover:border-info"
          >
            <ExternalLink size={11} aria-hidden="true" /> Open NVD
          </button>
        </div>
        <p className="mt-2 text-[13px] leading-relaxed text-text-secondary">
          Fields above are normalized from NVD records. The unmodified NVD
          response remains available for inspection.
        </p>
        <RawRecord label="Show raw NVD record" value={detail.raw} />
      </section>

      <section
        aria-labelledby="osv-record-heading"
        className="mt-3 rounded-md border border-border bg-surface-secondary p-4"
      >
        <div className="flex items-center justify-between gap-3">
          <h3
            id="osv-record-heading"
            className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-secondary"
          >
            OSV record
          </h3>
          <button
            type="button"
            disabled={!detail.osv}
            onClick={() => void onOpenUrl(`https://osv.dev/vulnerability/${item.id}`)}
            className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-surface-active px-2.5 py-1.5 text-[11px] text-info hover:border-info disabled:cursor-not-allowed disabled:text-text-muted disabled:hover:border-border"
          >
            <ExternalLink size={11} aria-hidden="true" /> Open OSV
          </button>
        </div>
        {detail.osv ? (
          <>
            <p className="mt-2 text-[13px] leading-relaxed text-text-secondary">
              Raw OSV data is source material and is not merged into the
              normalized CVE fields.
            </p>
            <RawRecord label="Show raw OSV record" value={detail.osv} />
          </>
        ) : (
          <p className="mt-2 text-[12px] text-text-muted">
            No OSV record is loaded for this dossier, so the OSV link is
            disabled. The source may not have a matching record, or OSV could
            not be reached.
          </p>
        )}
      </section>

      <section
        aria-labelledby="references-heading"
        className="mt-3 rounded-md border border-border bg-surface-secondary p-4"
      >
        <h3
          id="references-heading"
          className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-secondary"
        >
          References
        </h3>
        {item.references.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {item.references.map((reference) => (
              <button
                key={reference}
                type="button"
                onClick={() => void onOpenUrl(reference)}
                className="inline-flex max-w-full items-center gap-1 rounded-sm border border-border bg-surface-secondary px-2 py-1 text-[11px] text-info hover:border-info"
              >
                <ExternalLink size={10} aria-hidden="true" />
                <span className="truncate">
                  {reference.replace(/^https?:\/\//, "")}
                </span>
              </button>
            ))}
          </div>
        ) : (
          <p className="mt-2 text-[12px] text-text-muted">
            No external references were returned for this record.
          </p>
        )}
      </section>

      <section
        aria-labelledby="ai-briefing-heading"
        className="mt-3 rounded-md border border-border bg-surface-secondary p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3
            id="ai-briefing-heading"
            className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-secondary"
          >
            AI briefing
          </h3>
          <Button
            type="button"
            onClick={generateBriefing}
            disabled={!aiReady || aiLoading}
            variant="accent"
            size="sm"
          >
            {aiLoading ? (
              <Loader2 size={12} className="animate-spin" aria-hidden="true" />
            ) : (
              <Bot size={12} aria-hidden="true" />
            )}
            {aiLoading
              ? "Generating…"
              : briefing
                ? "Regenerate briefing"
                : "Generate briefing"}
          </Button>
        </div>
        {!aiReady && (
          <p className="mt-2 text-[12px] text-text-muted">
            {unavailableMessage}
          </p>
        )}
        {aiLoading && (
          <p aria-live="polite" className="mt-2 text-[12px] text-text-muted">
            Generating an AI briefing…
          </p>
        )}
        {briefingError && (
          <p role="alert" className="mt-2 text-[12px] text-error">
            {briefingError}
          </p>
        )}
        {briefing && (
          <div className="md-body selectable mt-3 text-[13px] leading-relaxed text-text-primary">
            <SafeMarkdown>{briefing}</SafeMarkdown>
          </div>
        )}
      </section>
    </div>
  );
}

function MetadataChips({
  label,
  values,
}: {
  label: string;
  values: string[];
}): JSX.Element {
  return (
    <div className="mt-3">
      <p className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">
        {label}
      </p>
      <div className="mt-1.5 flex flex-wrap gap-1.5">
        {values.map((value) => (
          <span
            key={value}
            className="rounded-sm border border-border bg-surface-secondary px-1.5 py-0.5 font-mono text-[11px] text-text-secondary"
          >
            {value}
          </span>
        ))}
      </div>
    </div>
  );
}

function RawRecord({
  label,
  value,
}: {
  label: string;
  value: unknown;
}): JSX.Element {
  return (
    <details className="mt-3">
      <summary className="cursor-pointer text-[12px] text-info hover:underline">
        {label}
      </summary>
      <pre className="selectable mt-2 max-h-72 overflow-auto rounded-md border border-border bg-surface-primary p-3 font-mono text-[13px] leading-relaxed text-text-secondary">
        {JSON.stringify(value, null, 2) ?? "No raw data was returned."}
      </pre>
    </details>
  );
}
