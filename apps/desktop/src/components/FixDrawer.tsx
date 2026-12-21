import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type {
  ApplyFixResult,
  Finding,
  FixKind,
  FixPreview,
  FixRequest,
  PendingVaultMeta,
} from "../types";
import { pendingMetaKey, type PendingMetadataRecovery } from "../App";
import { buildUnifiedDiff, type UnifiedDiff } from "../lib/diff";
import {
  CATEGORY_LABELS,
  SEVERITY_BADGE_CLASSES,
  SEVERITY_DOT_CLASSES,
  SEVERITY_LABELS,
} from "../lib/findings";
import { errorMessage, truncate } from "../lib/utils";

interface FixDrawerProps {
  finding: Finding | null;
  onClose: () => void;
  /** Called after `apply_fix` succeeds so the parent can drop the finding. */
  onResolved: (id: string) => void;
  onPendingVaultMeta: (meta: PendingVaultMeta, warning: string) => void;
  pendingMetadata: PendingMetadataRecovery[];
  retryingMetaKeys: Set<string>;
  onRetryVaultMeta: (meta: PendingVaultMeta) => Promise<void>;
}

const ACTION_TITLES: Record<FixKind, string> = {
  add_to_gitignore: "Add to .gitignore",
  add_claude_deny_rule: "Add Claude Code deny rule",
  move_to_keyring: "Move to OS keyring",
};

type PreviewMode = "diff" | "full";

/**
 * Slide-over that previews and applies a reversible fix for one finding.
 *
 * `preview_fix` is called automatically for the selected action; `apply_fix`
 * only runs when the user confirms, and backend failures are shown inline.
 */
export default function FixDrawer({
  finding,
  onClose,
  onResolved,
  onPendingVaultMeta,
  pendingMetadata,
  retryingMetaKeys,
  onRetryVaultMeta,
}: FixDrawerProps) {
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [preview, setPreview] = useState<FixPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewMode, setPreviewMode] = useState<PreviewMode>("diff");
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState<string | null>(null);
  const [applied, setApplied] = useState(false);
  const [appliedPendingKey, setAppliedPendingKey] = useState<string | null>(
    null,
  );
  const [denyRuleApplied, setDenyRuleApplied] = useState(false);
  const userSelectedAction = useRef(false);
  const selectedIndexRef = useRef(selectedIndex);
  selectedIndexRef.current = selectedIndex;

  const actions = useMemo<FixRequest[]>(() => {
    if (!finding) {
      return [];
    }

    const next: FixRequest[] = [];

    // `is_git_ignored` is the only gate for this action: every category
    // (including a HardcodedSecret inside an env file) still offers it.
    if (!finding.is_git_ignored) {
      next.push({ finding_id: finding.id, kind: "add_to_gitignore" });
    }

    next.push({ finding_id: finding.id, kind: "add_claude_deny_rule" });
    if (finding.category !== "private_key_file") {
      next.push({ finding_id: finding.id, kind: "move_to_keyring" });
    }

    return next;
  }, [finding]);

  const selectedAction = actions[selectedIndex] ?? null;
  const denyAction = useMemo(
    () => actions.find((action) => action.kind === "add_claude_deny_rule") ?? null,
    [actions],
  );
  const previewUnchanged =
    preview !== null && preview.before_snippet === preview.after_snippet;
  const unifiedDiff = useMemo(
    () =>
      preview
        ? buildUnifiedDiff(preview.before_snippet, preview.after_snippet, 3)
        : null,
    [preview],
  );

  useEffect(() => {
    if (!denyAction) {
      setDenyRuleApplied(false);
      return;
    }

    let cancelled = false;
    setDenyRuleApplied(false);

    invoke<FixPreview>("preview_fix", { request: denyAction })
      .then((result) => {
        if (cancelled) {
          return;
        }
        const alreadyApplied = result.before_snippet === result.after_snippet;
        setDenyRuleApplied(alreadyApplied);

        if (alreadyApplied && !userSelectedAction.current) {
          const nextIndex = actions.findIndex(
            (action) => action.kind !== "add_claude_deny_rule",
          );
          if (
            nextIndex !== -1 &&
            nextIndex !== selectedIndexRef.current
          ) {
            setSelectedIndex(nextIndex);
            setPreview(null);
            setPreviewError(null);
            setPreviewLoading(true);
            setPreviewMode("diff");
            setApplied(false);
            setApplyError(null);
          }
        }
      })
      .catch(() => {
        // Ignore probe failures: the deny card stays available and the
        // regular preview path surfaces any actionable error.
      });

    return () => {
      cancelled = true;
    };
  }, [actions, denyAction]);

  useEffect(() => {
    if (!selectedAction) {
      setPreview(null);
      setPreviewLoading(false);
      setPreviewError(null);
      return;
    }

    let cancelled = false;
    setPreview(null);
    setPreviewError(null);
    setPreviewLoading(true);

    invoke<FixPreview>("preview_fix", { request: selectedAction })
      .then((result) => {
        if (!cancelled) {
          setPreview(result);
        }
      })
      .catch((cause) => {
        if (!cancelled) {
          setPreviewError(errorMessage(cause));
        }
      })
      .finally(() => {
        if (!cancelled) {
          setPreviewLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [selectedAction]);

  useEffect(() => {
    if (!finding) {
      return;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [finding, onClose]);

  if (!finding) {
    return null;
  }

  function selectAction(index: number) {
    userSelectedAction.current = true;
    if (index === selectedIndex) {
      return;
    }
    setSelectedIndex(index);
    setPreview(null);
    setPreviewError(null);
    setPreviewLoading(true);
    setPreviewMode("diff");
    setApplied(false);
    setApplyError(null);
  }

  async function handleApply() {
    const findingId = finding?.id;
    if (!selectedAction || !findingId || previewUnchanged) {
      return;
    }

    setApplying(true);
    setApplyError(null);
    setAppliedPendingKey(null);

    try {
      const result = await invoke<ApplyFixResult>("apply_fix", {
        request: selectedAction,
      });
      setApplied(true);
      if (result?.pending_vault_meta) {
        const warning =
          result.warning ??
          `Secret moved to keyring://${result.pending_vault_meta.service}/${result.pending_vault_meta.account}, but Vault metadata could not be saved.`;
        setAppliedPendingKey(pendingMetaKey(result.pending_vault_meta));
        onPendingVaultMeta(result.pending_vault_meta, warning);
      }
      onResolved(findingId);
    } catch (cause) {
      setApplyError(errorMessage(cause));
    } finally {
      setApplying(false);
    }
  }

  const activePending = appliedPendingKey
    ? (pendingMetadata.find(
        (item) => pendingMetaKey(item.meta) === appliedPendingKey,
      ) ?? null)
    : null;
  const retryingActivePending = activePending
    ? retryingMetaKeys.has(pendingMetaKey(activePending.meta))
    : false;

  const lineSuffix =
    finding.line_number !== null ? `:${finding.line_number}` : "";

  return (
    <div className="fixed inset-0 z-50">
      <div
        className="authkestra-fade-in absolute inset-0 bg-black/60 backdrop-blur-sm"
        aria-hidden="true"
        onClick={onClose}
      />

      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="fix-drawer-title"
        className="authkestra-drawer-in absolute right-0 top-0 flex h-full w-full max-w-xl flex-col border-l border-neutral-800 bg-neutral-900 shadow-2xl"
      >
        <header className="flex items-start justify-between gap-4 border-b border-neutral-800 px-5 py-4">
          <div className="min-w-0">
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
              <span className="rounded bg-neutral-950 px-1.5 py-0.5 font-mono text-[10px] text-neutral-500">
                {finding.rule_id}
              </span>
            </div>

            <h2
              id="fix-drawer-title"
              className="mt-2 break-all font-mono text-sm font-medium text-neutral-100"
              title={finding.file_path}
            >
              {finding.file_path}
              <span className="text-neutral-500">{lineSuffix}</span>
            </h2>

            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
              <code className="rounded border border-neutral-800 bg-neutral-950 px-1.5 py-0.5 font-mono text-emerald-300">
                {finding.masked_preview}
              </code>
              {finding.key_name && (
                <span className="font-mono text-[11px] text-neutral-400">
                  {finding.key_name}
                </span>
              )}
              <span
                className="font-mono text-[10px] text-neutral-600"
                title="SHA-256 fingerprint (truncated)"
              >
                fp {truncate(finding.fingerprint, 12)}
              </span>
              {!finding.is_git_ignored && (
                <span className="rounded-full border border-orange-500/40 bg-orange-500/10 px-2 py-0.5 text-[10px] font-medium text-orange-300">
                  Not git-ignored
                </span>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close fix drawer"
            className="shrink-0 rounded-lg border border-neutral-700 bg-neutral-900 p-1.5 text-neutral-400 transition-colors hover:border-neutral-600 hover:text-neutral-100"
          >
            <svg
              viewBox="0 0 16 16"
              aria-hidden="true"
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.7"
              strokeLinecap="round"
            >
              <path d="m4 4 8 8M12 4l-8 8" />
            </svg>
          </button>
        </header>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4">
          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-neutral-500">
              Choose a fix
            </h3>
            <div className="mt-2 space-y-2">
              {actions.map((action, index) => {
                const selected = index === selectedIndex;
                return (
                  <button
                    key={action.kind}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => selectAction(index)}
                    className={[
                      "w-full rounded-xl border p-3 text-left transition-colors",
                      selected
                        ? "border-emerald-500/50 bg-emerald-500/5"
                        : "border-neutral-800 bg-neutral-950/60 hover:border-neutral-700",
                    ].join(" ")}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={[
                          "flex h-3.5 w-3.5 items-center justify-center rounded-full border",
                          selected
                            ? "border-emerald-400"
                            : "border-neutral-600",
                        ].join(" ")}
                      >
                        {selected && (
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                        )}
                      </span>
                      <span className="text-sm font-medium text-neutral-100">
                        {ACTION_TITLES[action.kind]}
                      </span>
                      {action.kind === "add_claude_deny_rule" &&
                        denyRuleApplied && (
                          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                            Applied
                          </span>
                        )}
                    </div>
                    <p className="mt-1 pl-5 text-xs text-neutral-400">
                      {describeAction(action)}
                    </p>
                  </button>
                );
              })}
            </div>
          </section>

          <section>
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-neutral-500">
                Preview
              </h3>
              {preview && (
                <PreviewModeToggle mode={previewMode} onChange={setPreviewMode} />
              )}
            </div>

            {previewLoading ? (
              <div className="mt-2 space-y-2 rounded-xl border border-neutral-800 bg-neutral-950/60 p-3">
                <div className="h-3 w-1/3 animate-pulse rounded bg-neutral-800" />
                <div className="h-20 animate-pulse rounded bg-neutral-800/70" />
              </div>
            ) : previewError ? (
              <div
                role="alert"
                className="mt-2 rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300"
              >
                <p className="font-semibold">Could not build a preview</p>
                <p className="mt-0.5 break-words">{previewError}</p>
              </div>
            ) : preview && selectedAction ? (
              <div className="mt-2 overflow-hidden rounded-xl border border-neutral-800">
                <div className="flex items-center justify-between gap-2 border-b border-neutral-800 bg-neutral-950/80 px-3 py-2">
                  <span
                    className="truncate font-mono text-[11px] text-neutral-400"
                    title={preview.target_file}
                  >
                    {preview.target_file}
                  </span>
                  <span className="shrink-0 rounded bg-neutral-800 px-1.5 py-0.5 font-mono text-[10px] text-neutral-400">
                    {previewUnchanged || !unifiedDiff
                      ? "already applied"
                      : `+${unifiedDiff.additions} −${unifiedDiff.deletions}`}
                  </span>
                </div>

                <ChangeSummaryBanner
                  text={changeSummary(selectedAction, previewUnchanged)}
                  unchanged={previewUnchanged}
                />

                {previewMode === "diff" && unifiedDiff ? (
                  <UnifiedDiffView diff={unifiedDiff} />
                ) : (
                  <SplitBeforeAfterPreview preview={preview} />
                )}
              </div>
            ) : (
              <p className="mt-2 text-xs text-neutral-500">
                Select a fix to see exactly what will change.
              </p>
            )}
          </section>

          {applied && (
            <div
              role="status"
              className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300"
            >
              <p className="font-semibold">Fix applied</p>
              <p className="mt-0.5 text-emerald-200/80">
                A <code className="font-mono">.bak</code> backup was created next
                to the modified file. This finding has been marked resolved.
              </p>
            </div>
          )}

          {activePending && (
            <div
              role="alert"
              className="space-y-2 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
            >
              <p className="font-semibold">Vault metadata needs retry</p>
              <p className="break-words text-amber-200/90">
                {activePending.warning}
              </p>
              <button
                type="button"
                onClick={() => void onRetryVaultMeta(activePending.meta)}
                disabled={retryingActivePending}
                className="rounded-lg border border-amber-400/50 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-100 transition-colors hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {retryingActivePending ? "Retrying…" : "Retry saving metadata"}
              </button>
            </div>
          )}

          {applyError && (
            <div
              role="alert"
              className="rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300"
            >
              <p className="font-semibold">Could not apply the fix</p>
              <p className="mt-0.5 break-words">{applyError}</p>
            </div>
          )}
        </div>

        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-neutral-800 bg-neutral-950/60 px-5 py-3">
          <p className="text-[11px] text-neutral-500">
            Changes are previewed first and backed up as{" "}
            <code className="font-mono">.bak</code>.
          </p>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-2 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100"
            >
              Close
            </button>
            <button
              type="button"
              onClick={handleApply}
              disabled={
                !selectedAction ||
                !preview ||
                previewLoading ||
                applying ||
                applied ||
                previewUnchanged
              }
              title={
                previewUnchanged
                  ? "No changes needed — this fix is already applied"
                  : undefined
              }
              className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-neutral-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-neutral-700 disabled:text-neutral-400"
            >
              {applied
                ? "Applied"
                : applying
                  ? "Applying…"
                  : previewUnchanged
                    ? "Already Applied"
                    : "Apply Fix"}
            </button>
          </div>
        </footer>
      </aside>
    </div>
  );
}

function describeAction(action: FixRequest): string {
  switch (action.kind) {
    case "add_to_gitignore":
      return "Append this file’s pattern to the repository’s .gitignore so it cannot be committed.";
    case "add_claude_deny_rule":
      return "Add a matching deny rule to ~/.claude/settings.json so Claude Code cannot read this file.";
    case "move_to_keyring":
      return "Store this secret in the OS keyring under akv and replace it with a keyring://akv/ reference for akv run.";
  }
}

function changeSummary(action: FixRequest, unchanged: boolean): string {
  if (unchanged) {
    switch (action.kind) {
      case "add_to_gitignore":
        return ".gitignore already lists this file";
      case "add_claude_deny_rule":
        return "permissions.deny already blocks this file";
      case "move_to_keyring":
        return "This secret is already stored in the OS keyring";
    }
  }

  switch (action.kind) {
    case "add_to_gitignore":
      return "Appends this file’s pattern to .gitignore";
    case "add_claude_deny_rule":
      return "Adds a deny rule to permissions.deny";
    case "move_to_keyring":
      return "Moves this secret to the OS keyring and replaces it with a keyring://akv/ reference";
  }
}

const PREVIEW_MODES: Array<{ value: PreviewMode; label: string }> = [
  { value: "diff", label: "Diff" },
  { value: "full", label: "Full Before/After" },
];

interface PreviewModeToggleProps {
  mode: PreviewMode;
  onChange: (mode: PreviewMode) => void;
}

function PreviewModeToggle({ mode, onChange }: PreviewModeToggleProps) {
  return (
    <div
      role="group"
      aria-label="Preview display mode"
      className="inline-flex shrink-0 rounded-lg border border-neutral-800 bg-neutral-950 p-0.5"
    >
      {PREVIEW_MODES.map((option) => {
        const active = mode === option.value;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(option.value)}
            className={[
              "rounded-md px-2 py-0.5 text-[10px] font-medium transition-colors",
              active
                ? "bg-neutral-800 text-neutral-100"
                : "text-neutral-500 hover:text-neutral-300",
            ].join(" ")}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

interface ChangeSummaryBannerProps {
  text: string;
  unchanged: boolean;
}

function ChangeSummaryBanner({ text, unchanged }: ChangeSummaryBannerProps) {
  return (
    <div
      aria-label="Change summary"
      className="flex items-center gap-2 border-b border-neutral-800 bg-neutral-900/70 px-3 py-2 text-xs text-neutral-200"
    >
      <span
        className={[
          "h-1.5 w-1.5 shrink-0 rounded-full",
          unchanged ? "bg-neutral-500" : "bg-emerald-400",
        ].join(" ")}
      />
      <p className="min-w-0 flex-1 truncate font-medium" title={text}>
        {text}
      </p>
    </div>
  );
}

function UnifiedDiffView({ diff }: { diff: UnifiedDiff }) {
  if (!diff.changed) {
    return (
      <div className="px-4 py-6 text-center text-xs text-neutral-500">
        No changes to preview — this fix is already applied.
      </div>
    );
  }

  return (
    <div className="max-h-72 overflow-auto bg-neutral-950/50 py-1 font-mono text-[11px] leading-5">
      <div className="w-max min-w-full">
        {diff.rows.map((row, index) => {
          if (row.type === "hunk") {
            return (
              <div
                key={index}
                className="bg-neutral-900/70 px-3 py-0.5 text-[10px] text-neutral-500"
              >
                {row.header}
              </div>
            );
          }

          if (row.type === "ellipsis") {
            return (
              <div
                key={index}
                className="flex items-center gap-2 bg-neutral-950 px-3 py-0.5 text-[10px] text-neutral-600"
              >
                <span className="select-none tracking-widest">...</span>
                <span>
                  {row.hiddenLines} unchanged line
                  {row.hiddenLines === 1 ? "" : "s"}
                </span>
              </div>
            );
          }

          const lineClass =
            row.type === "added"
              ? "bg-emerald-500/15 text-emerald-300"
              : row.type === "removed"
                ? "bg-rose-500/15 text-rose-300"
                : "text-neutral-500";

          return (
            <div
              key={index}
              className={["flex items-stretch px-3", lineClass].join(" ")}
            >
              <span className="w-8 shrink-0 select-none pr-2 text-right text-[10px] tabular-nums opacity-40">
                {row.oldLine ?? ""}
              </span>
              <span className="w-8 shrink-0 select-none pr-2 text-right text-[10px] tabular-nums opacity-40">
                {row.newLine ?? ""}
              </span>
              <span className="w-4 shrink-0 select-none text-center font-semibold">
                {row.type === "added" ? "+" : row.type === "removed" ? "-" : " "}
              </span>
              <span className="whitespace-pre pr-2">{row.text || " "}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function SplitBeforeAfterPreview({ preview }: { preview: FixPreview }) {
  return (
    <div className="grid grid-cols-1 divide-y divide-neutral-800 md:grid-cols-2 md:divide-x md:divide-y-0">
      <div>
        <div className="flex items-center gap-1.5 border-b border-neutral-800/70 bg-red-500/5 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wide text-red-300">
          <span className="h-1.5 w-1.5 rounded-full bg-red-400" />
          Before
        </div>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed text-neutral-300">
          {preview.before_snippet.length > 0 ? (
            preview.before_snippet
          ) : (
            <span className="text-neutral-600">(file does not exist yet)</span>
          )}
        </pre>
      </div>
      <div>
        <div className="flex items-center gap-1.5 border-b border-neutral-800/70 bg-emerald-500/5 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          After
        </div>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed text-neutral-300">
          {preview.after_snippet.length > 0 ? (
            preview.after_snippet
          ) : (
            <span className="text-neutral-600">(no changes)</span>
          )}
        </pre>
      </div>
    </div>
  );
}
