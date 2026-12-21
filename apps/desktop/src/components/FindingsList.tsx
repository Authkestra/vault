import { useEffect, useRef } from "react";
import type { Finding, Severity } from "../types";
import {
  CATEGORY_SHORT_LABELS,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_DOT_CLASSES,
  SEVERITY_LABELS,
} from "../lib/findings";
import { fileName, relativeFindingPath } from "../lib/utils";

export type SeverityFilter = "all" | Severity;

interface FindingsListProps {
  findings: Finding[];
  filteredFindings: Finding[];
  counts: { all: number; high: number; medium: number; low: number };
  snoozedCount: number;
  severityFilter: SeverityFilter;
  onSeverityFilterChange: (filter: SeverityFilter) => void;
  searchQuery: string;
  onSearchQueryChange: (query: string) => void;
  showSnoozed: boolean;
  onToggleShowSnoozed: () => void;
  selectedFindingId: string | null;
  keyboardFocusSeq: number;
  onSelectFinding: (finding: Finding) => void;
  isScanning: boolean;
  hasCompletedScan: boolean;
  canScan: boolean;
  onScan: () => void;
  roots: string[];
  homeDir: string | null;
}

const FILTER_OPTIONS: ReadonlyArray<{ value: SeverityFilter; label: string }> = [
  { value: "all", label: "All" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

/**
 * Edge-to-edge center findings list with a slim toolbar.
 *
 * Rows only ever render `key_name`, relative paths, severity, and category
 * badges. Masked previews and fingerprints appear in the docked inspector.
 */
export default function FindingsList({
  findings,
  filteredFindings,
  counts,
  snoozedCount,
  severityFilter,
  onSeverityFilterChange,
  searchQuery,
  onSearchQueryChange,
  showSnoozed,
  onToggleShowSnoozed,
  selectedFindingId,
  keyboardFocusSeq,
  onSelectFinding,
  isScanning,
  hasCompletedScan,
  canScan,
  onScan,
  roots,
  homeDir,
}: FindingsListProps) {
  const rowRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!selectedFindingId) {
      return;
    }
    const node = rowRefs.current.get(selectedFindingId);
    node?.scrollIntoView({ block: "nearest" });
  }, [selectedFindingId]);

  useEffect(() => {
    if (keyboardFocusSeq === 0 || !selectedFindingId) {
      return;
    }
    const node = rowRefs.current.get(selectedFindingId);
    node?.focus({ preventScroll: true });
  }, [keyboardFocusSeq, selectedFindingId]);

  const hasActiveFilter =
    severityFilter !== "all" || searchQuery.trim().length > 0;

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-[#0e0f12]">
      <header className="flex min-h-11 shrink-0 flex-wrap items-center gap-x-2 gap-y-1.5 border-b border-[#22252d] px-2.5 py-1.5">
        <div
          role="group"
          aria-label="Filter findings by severity"
          className="flex min-h-7 flex-wrap items-center rounded-md border border-[#242833] bg-[#14161a] p-0.5"
        >
          {FILTER_OPTIONS.map((option) => {
            const active = severityFilter === option.value;
            const count = counts[option.value];
            return (
              <button
                key={option.value}
                type="button"
                aria-pressed={active}
                onClick={() => onSeverityFilterChange(option.value)}
                className={[
                  "inline-flex h-6 items-center gap-1 rounded px-1.5 text-[11px] font-medium transition-colors",
                  active
                    ? "bg-[#232834] text-[#f3f4f6] shadow-xs"
                    : "text-[#8b92a1] hover:text-[#d1d5db]",
                ].join(" ")}
              >
                <span>{option.label}</span>
                <span className="tabular-nums opacity-75">({count})</span>
              </button>
            );
          })}
        </div>

        {(snoozedCount > 0 || showSnoozed) && (
          <button
            type="button"
            aria-pressed={showSnoozed}
            onClick={onToggleShowSnoozed}
            className={[
              "h-7 shrink-0 rounded-md border px-2 text-[11px] font-medium transition-colors",
              showSnoozed
                ? "border-emerald-500/40 bg-emerald-500/12 text-emerald-300"
                : "border-[#242833] bg-[#14161a] text-[#8b92a1] hover:text-[#eceef2]",
            ].join(" ")}
          >
            Snoozed ({snoozedCount})
          </button>
        )}

        <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-1.5">
          <div className="relative min-w-[130px] flex-1 sm:max-w-[260px]">
            <span className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-[#5c6373]">
              <SearchIcon />
            </span>
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(event) => onSearchQueryChange(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.stopPropagation();
                  if (searchQuery.length > 0) {
                    onSearchQueryChange("");
                  } else {
                    searchInputRef.current?.blur();
                  }
                }
              }}
              placeholder="Filter findings..."
              aria-label="Filter findings"
              spellCheck={false}
              autoComplete="off"
              className="h-7 w-full select-text rounded-md border border-[#242833] bg-[#14161a] pl-7 pr-6 text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/50 focus:outline-none"
            />
            {searchQuery.length > 0 && (
              <button
                type="button"
                onClick={() => onSearchQueryChange("")}
                aria-label="Clear search"
                className="absolute right-1.5 top-1/2 flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded text-[#666d7d] hover:bg-white/[0.08] hover:text-[#eceef2]"
              >
                <ClearIcon />
              </button>
            )}
          </div>

          <button
            type="button"
            disabled={!canScan}
            onClick={onScan}
            title="Run scan (Ctrl+R / ⌘R)"
            className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-[#2a2f3d] bg-[#14161a] px-2.5 text-[12px] font-medium text-[#eceef2] transition-colors hover:border-emerald-500/50 hover:bg-[#1a1f28] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {isScanning ? <SpinnerIcon /> : <PlayIcon />}
            <span>{isScanning ? "Scanning…" : "Scan"}</span>
          </button>
        </div>
      </header>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {filteredFindings.length === 0 ? (
          <EmptyState
            isScanning={isScanning}
            hasCompletedScan={hasCompletedScan}
            hasAnyFindings={findings.length > 0}
            hasActiveFilter={hasActiveFilter}
            hiddenSnoozed={!showSnoozed && snoozedCount > 0}
            snoozedCount={snoozedCount}
            canScan={canScan}
            onScan={onScan}
            onResetFilters={() => {
              onSeverityFilterChange("all");
              onSearchQueryChange("");
            }}
            onShowSnoozed={onToggleShowSnoozed}
          />
        ) : (
          <div
            role="listbox"
            aria-label="Scan findings"
            className="divide-y divide-[#1e2129]"
          >
            {filteredFindings.map((finding) => {
              const isSelected =
                selectedFindingId !== null && finding.id === selectedFindingId;
              const title = finding.key_name ?? fileName(finding.file_path);
              const relativePath = relativeFindingPath(
                finding.file_path,
                roots,
                homeDir,
              );
              const pathWithLine =
                finding.line_number !== null
                  ? `${relativePath}:${finding.line_number}`
                  : relativePath;

              return (
                <button
                  key={finding.id}
                  ref={(node) => {
                    if (node) {
                      rowRefs.current.set(finding.id, node);
                    } else {
                      rowRefs.current.delete(finding.id);
                    }
                  }}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onClick={() => onSelectFinding(finding)}
                  className={[
                    "flex w-full items-center justify-between gap-3 border-l-2 px-3.5 py-2.5 text-left transition-colors",
                    isSelected
                      ? "border-l-[#10b981] bg-[#17202b]"
                      : "border-l-transparent bg-transparent hover:bg-[#14161a]",
                  ].join(" ")}
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT_CLASSES[finding.severity]}`}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-mono text-[12px] font-medium text-[#f3f4f6]">
                          {title}
                        </span>
                        {finding.snoozed && (
                          <span className="shrink-0 rounded border border-[#2a2f3d] bg-[#14161a] px-1.5 py-px font-mono text-[9.5px] text-[#7c8496]">
                            Snoozed
                          </span>
                        )}
                      </div>
                      <span
                        className="block select-text truncate font-mono text-[11px] text-[#7c8496]"
                        title={finding.file_path}
                      >
                        {pathWithLine}
                      </span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {finding.is_git_tracked && (
                      <span className="rounded border border-red-500/35 bg-red-500/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-red-300">
                        Tracked in Git
                      </span>
                    )}
                    <span
                      className={[
                        "rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase",
                        SEVERITY_BADGE_CLASSES[finding.severity],
                      ].join(" ")}
                    >
                      {SEVERITY_LABELS[finding.severity]}
                    </span>
                    {!finding.is_git_tracked && (
                      <span className="rounded border border-[#2a2f3d] bg-[#14161a] px-1.5 py-0.5 font-mono text-[10px] text-[#9ca3af]">
                        {CATEGORY_SHORT_LABELS[finding.category]}
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}

interface EmptyStateProps {
  isScanning: boolean;
  hasCompletedScan: boolean;
  hasAnyFindings: boolean;
  hasActiveFilter: boolean;
  hiddenSnoozed: boolean;
  snoozedCount: number;
  canScan: boolean;
  onScan: () => void;
  onResetFilters: () => void;
  onShowSnoozed: () => void;
}

function EmptyState({
  isScanning,
  hasCompletedScan,
  hasAnyFindings,
  hasActiveFilter,
  hiddenSnoozed,
  snoozedCount,
  canScan,
  onScan,
  onResetFilters,
  onShowSnoozed,
}: EmptyStateProps) {
  let title = "No scan results yet";
  let description = "Select scan scopes in the sidebar and run a scan.";
  let action: React.ReactNode = null;

  if (isScanning) {
    title = "Scanning selected folders…";
    description = "Findings stream here as they are detected.";
  } else if (hasActiveFilter && hasAnyFindings) {
    title = "No matching findings";
    description = "Adjust the severity filter or search query.";
    action = (
      <button
        type="button"
        onClick={onResetFilters}
        className="mt-3 h-7 rounded-md border border-[#2a2f3d] bg-[#14161a] px-3 text-[12px] font-medium text-[#d1d5db] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6]"
      >
        Reset filters
      </button>
    );
  } else if (hiddenSnoozed && hasAnyFindings) {
    title = "All findings are snoozed";
    description = `${snoozedCount} snoozed finding${snoozedCount === 1 ? "" : "s"} hidden from view.`;
    action = (
      <button
        type="button"
        onClick={onShowSnoozed}
        className="mt-3 h-7 rounded-md border border-[#2a2f3d] bg-[#14161a] px-3 text-[12px] font-medium text-[#d1d5db] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6]"
      >
        Show snoozed
      </button>
    );
  } else if (hasCompletedScan && !hasAnyFindings) {
    title = "No secrets found";
    description =
      "Scan complete — no exposed secrets were detected in the selected scopes.";
    if (canScan) {
      action = (
        <button
          type="button"
          onClick={onScan}
          className="mt-3 inline-flex h-7 items-center gap-1.5 rounded-md border border-[#2a2f3d] bg-[#14161a] px-3 text-[12px] font-medium text-[#d1d5db] transition-colors hover:border-emerald-500/50 hover:text-[#f3f4f6]"
        >
          <PlayIcon />
          <span>Scan again</span>
        </button>
      );
    }
  } else if (canScan) {
    action = (
      <button
        type="button"
        onClick={onScan}
        className="mt-3 inline-flex h-7 items-center gap-1.5 rounded-md bg-[#10b981] px-3 text-[12px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400"
      >
        <PlayIcon />
        <span>Scan now</span>
      </button>
    );
  }

  return (
    <div className="flex h-full flex-col items-center justify-center px-6 py-12 text-center">
      <div className="flex h-9 w-9 items-center justify-center rounded-md border border-[#22252d] bg-[#14161a] text-[#5c6373]">
        <ShieldIcon />
      </div>
      <h3 className="mt-3 text-[13px] font-medium text-[#d1d5db]">{title}</h3>
      <p className="mt-1 max-w-xs text-[12px] text-[#666d7d]">{description}</p>
      {action}
    </div>
  );
}

function SearchIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3.5 w-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
    >
      <circle cx="7" cy="7" r="4.25" />
      <path d="m10.2 10.2 3 3" />
    </svg>
  );
}

function ClearIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3 w-3"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
    >
      <path d="m4.5 4.5 7 7M11.5 4.5l-7 7" />
    </svg>
  );
}

function PlayIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3 w-3"
      fill="currentColor"
    >
      <path d="M4.5 3.2v9.6L12.5 8 4.5 3.2Z" />
    </svg>
  );
}

function SpinnerIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3 w-3 animate-spin text-emerald-400"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
    >
      <path d="M13.5 8a5.5 5.5 0 1 1-3.8-5.2" strokeLinecap="round" />
    </svg>
  );
}

function ShieldIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="h-4 w-4"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 3 5 6v5c0 4.4 2.9 8 7 10 4.1-2 7-5.6 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}
