import { useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { Finding, Severity } from "../types";
import {
  CATEGORY_LABELS,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_DOT_CLASSES,
  SEVERITY_LABELS,
  SEVERITY_ORDER,
  SEVERITY_TAB_ACTIVE_CLASSES,
} from "../lib/findings";
import { errorMessage, truncate } from "../lib/utils";

interface FindingsListProps {
  findings: Finding[];
  isScanning: boolean;
  onFix: (finding: Finding) => void;
  onSnoozed: (id: string, snoozed: boolean) => void;
}

/**
 * Severity-grouped findings dashboard.
 *
 * Rows only ever render `masked_preview` and a truncated SHA-256
 * `fingerprint`: raw secret values are never part of the IPC contract.
 */
export default function FindingsList({
  findings,
  isScanning,
  onFix,
  onSnoozed,
}: FindingsListProps) {
  const [activeTab, setActiveTab] = useState<Severity>("high");
  const [showSnoozed, setShowSnoozed] = useState(false);
  const [pendingIds, setPendingIds] = useState<Set<string>>(new Set());
  const [snoozeError, setSnoozeError] = useState<string | null>(null);

  const visibleFindings = useMemo(
    () => findings.filter((finding) => showSnoozed || !finding.snoozed),
    [findings, showSnoozed],
  );

  const counts = useMemo(() => {
    const next: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
    for (const finding of visibleFindings) {
      next[finding.severity] += 1;
    }
    return next;
  }, [visibleFindings]);

  const activeFindings = useMemo(
    () => visibleFindings.filter((finding) => finding.severity === activeTab),
    [visibleFindings, activeTab],
  );

  const snoozedCount = useMemo(
    () => findings.filter((finding) => finding.snoozed).length,
    [findings],
  );

  const hiddenSnoozedInTab = useMemo(
    () =>
      findings.filter(
        (finding) => finding.snoozed && finding.severity === activeTab,
      ).length,
    [findings, activeTab],
  );

  async function toggleSnooze(finding: Finding) {
    const nextSnoozed = !finding.snoozed;
    setSnoozeError(null);
    setPendingIds((current) => new Set(current).add(finding.id));

    try {
      await invoke("snooze_finding", {
        id: finding.id,
        fingerprint: finding.fingerprint,
        snoozed: nextSnoozed,
      });
      onSnoozed(finding.id, nextSnoozed);
    } catch (cause) {
      setSnoozeError(
        `Could not ${nextSnoozed ? "snooze" : "unsnooze"} this finding: ${errorMessage(cause)}`,
      );
    } finally {
      setPendingIds((current) => {
        const next = new Set(current);
        next.delete(finding.id);
        return next;
      });
    }
  }

  return (
    <section className="overflow-hidden rounded-2xl border border-neutral-800 bg-neutral-900/60">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-800 px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-neutral-100">Findings</h2>
          <p className="mt-0.5 text-xs text-neutral-400">
            {isScanning
              ? "Streaming results as the scan runs."
              : findings.length === 0
                ? "No findings in this scan yet."
                : `${findings.length} finding${findings.length === 1 ? "" : "s"} in this scan${
                    snoozedCount > 0 ? ` · ${snoozedCount} snoozed` : ""
                  }.`}
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs text-neutral-400">
          <span>Show snoozed</span>
          <button
            type="button"
            role="switch"
            aria-checked={showSnoozed}
            aria-label="Show snoozed findings"
            onClick={() => setShowSnoozed((current) => !current)}
            className={[
              "relative inline-flex h-5 w-9 items-center rounded-full border transition-colors",
              showSnoozed
                ? "border-emerald-500/60 bg-emerald-500/80"
                : "border-neutral-700 bg-neutral-800",
            ].join(" ")}
          >
            <span
              className={[
                "inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform",
                showSnoozed ? "translate-x-[18px]" : "translate-x-[3px]",
              ].join(" ")}
            />
          </button>
        </div>
      </header>

      <div className="flex gap-1 overflow-x-auto border-b border-neutral-800 px-3 py-2">
        {SEVERITY_ORDER.map((severity) => {
          const active = activeTab === severity;
          return (
            <button
              key={severity}
              type="button"
              onClick={() => setActiveTab(severity)}
              aria-pressed={active}
              className={[
                "flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors",
                active
                  ? SEVERITY_TAB_ACTIVE_CLASSES[severity]
                  : "border-transparent text-neutral-400 hover:bg-neutral-800/60 hover:text-neutral-200",
              ].join(" ")}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_CLASSES[severity]}`}
              />
              {SEVERITY_LABELS[severity]}
              <span
                className={[
                  "rounded-full px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
                  active
                    ? "bg-black/20 text-current"
                    : "bg-neutral-800 text-neutral-400",
                ].join(" ")}
              >
                {counts[severity]}
              </span>
            </button>
          );
        })}
      </div>

      {snoozeError && (
        <div
          role="alert"
          className="mx-4 mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300"
        >
          {snoozeError}
        </div>
      )}

      <div className="space-y-2 p-4">
        {activeFindings.length === 0 ? (
          <EmptyState
            tab={activeTab}
            isScanning={isScanning}
            hasAnyFindings={findings.length > 0}
            hiddenSnoozed={showSnoozed ? 0 : hiddenSnoozedInTab}
          />
        ) : (
          activeFindings.map((finding) => (
            <FindingRow
              key={finding.id}
              finding={finding}
              pending={pendingIds.has(finding.id)}
              onFix={onFix}
              onSnooze={toggleSnooze}
            />
          ))
        )}
      </div>
    </section>
  );
}

interface FindingRowProps {
  finding: Finding;
  pending: boolean;
  onFix: (finding: Finding) => void;
  onSnooze: (finding: Finding) => void;
}

function FindingRow({ finding, pending, onFix, onSnooze }: FindingRowProps) {
  return (
    <article className="rounded-xl border border-neutral-800 bg-neutral-950/70 p-4 transition-colors hover:border-neutral-700">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={[
            "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide",
            SEVERITY_BADGE_CLASSES[finding.severity],
          ].join(" ")}
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT_CLASSES[finding.severity]}`}
          />
          {SEVERITY_LABELS[finding.severity]}
        </span>
        <span className="text-xs font-medium text-neutral-300">
          {CATEGORY_LABELS[finding.category]}
        </span>
        <span className="rounded bg-neutral-900 px-1.5 py-0.5 font-mono text-[10px] text-neutral-500">
          {finding.rule_id}
        </span>
        {finding.is_git_tracked && (
          <span className="inline-flex items-center gap-1 rounded-full border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-[10px] font-medium text-red-300">
            <WarningIcon />
            Tracked in Git
          </span>
        )}
        {!finding.is_git_ignored && (
          <span className="inline-flex items-center gap-1 rounded-full border border-orange-500/40 bg-orange-500/10 px-2 py-0.5 text-[10px] font-medium text-orange-300">
            <WarningIcon />
            Not git-ignored
          </span>
        )}
        {finding.snoozed && (
          <span className="rounded-full border border-neutral-700 bg-neutral-900 px-2 py-0.5 text-[10px] font-medium text-neutral-400">
            Snoozed
          </span>
        )}
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
        <span
          className="break-all font-mono text-neutral-300"
          title={finding.file_path}
        >
          {finding.file_path}
          {finding.line_number !== null && (
            <span className="text-neutral-500">:{finding.line_number}</span>
          )}
        </span>
        {finding.key_name && (
          <span className="rounded bg-neutral-900 px-1.5 py-0.5 font-mono text-[11px] text-neutral-400">
            {finding.key_name}
          </span>
        )}
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <code
            className="rounded-md border border-neutral-800 bg-neutral-900 px-2 py-1 font-mono text-xs text-emerald-300/90"
            title="Masked preview — raw secret values are never stored"
          >
            {finding.masked_preview}
          </code>
          <span
            className="font-mono text-[10px] text-neutral-600"
            title="SHA-256 fingerprint (truncated)"
          >
            fp {truncate(finding.fingerprint, 12)}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onSnooze(finding)}
            disabled={pending}
            className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {pending ? "Saving…" : finding.snoozed ? "Unsnooze" : "Snooze"}
          </button>
          <button
            type="button"
            onClick={() => onFix(finding)}
            className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/20"
          >
            Fix
          </button>
        </div>
      </div>
    </article>
  );
}

interface EmptyStateProps {
  tab: Severity;
  isScanning: boolean;
  hasAnyFindings: boolean;
  hiddenSnoozed: number;
}

function EmptyState({
  tab,
  isScanning,
  hasAnyFindings,
  hiddenSnoozed,
}: EmptyStateProps) {
  const message = isScanning
    ? "The scan is still running — findings appear here the moment they are found."
    : hiddenSnoozed > 0
      ? `${hiddenSnoozed} snoozed finding${hiddenSnoozed === 1 ? "" : "s"} hidden. Turn on “Show snoozed” to review them.`
      : hasAnyFindings
        ? "Nothing matched this severity in the selected folders."
        : "Choose a folder above and run a scan to look for exposed secrets.";

  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-full border border-neutral-800 bg-neutral-900 text-neutral-500">
        <ShieldIcon />
      </div>
      <h3 className="mt-3 text-sm font-medium text-neutral-200">
        No {SEVERITY_LABELS[tab].toLowerCase()} findings
      </h3>
      <p className="mt-1 max-w-sm text-xs text-neutral-500">{message}</p>
    </div>
  );
}

function WarningIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3 w-3"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M8 1.8 14.5 13.5h-13L8 1.8Z" />
      <path d="M8 6.2v3.2" />
      <circle cx="8" cy="11.4" r="0.4" fill="currentColor" stroke="none" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="h-5 w-5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 3 5 6v5c0 4.4 2.9 8 7 10 4.1-2 7-5.6 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}
