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
  SEVERITY_LABELS,
} from "../lib/findings";
import {
  claudeDenyRule,
  errorMessage,
  fileName,
  gitignorePattern,
  truncate,
} from "../lib/utils";

interface FixDrawerProps {
  finding: Finding | null;
  onClose: () => void;
  /** Called after `apply_fix` succeeds so the parent can drop the finding. */
  onResolved: (id: string) => void;
  onSnoozed: (id: string, snoozed: boolean) => void;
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
 * Permanently docked right inspector pane for a selected finding.
 *
 * `preview_fix` runs automatically for the selected action. Raw secrets are
 * never rendered in the preview: keyring migrations construct a masked diff
 * strictly from `finding.masked_preview` and the returned `keyring://` URI.
 */
export default function FixDrawer({
  finding,
  onClose,
  onResolved,
  onSnoozed,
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
  const [appliedKinds, setAppliedKinds] = useState<Set<FixKind>>(
    () => new Set(),
  );
  const [copiedFp, setCopiedFp] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const [snoozing, setSnoozing] = useState(false);
  const [snoozeError, setSnoozeError] = useState<string | null>(null);

  const userSelectedAction = useRef(false);
  const selectedIndexRef = useRef(selectedIndex);
  selectedIndexRef.current = selectedIndex;

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const actions = useMemo<FixRequest[]>(() => {
    if (!finding) {
      return [];
    }

    const next: FixRequest[] = [];

    if (!finding.is_git_ignored) {
      next.push({ finding_id: finding.id, kind: "add_to_gitignore" });
    }

    next.push({ finding_id: finding.id, kind: "add_claude_deny_rule" });
    if (finding.category !== "private_key_file") {
      next.push({ finding_id: finding.id, kind: "move_to_keyring" });
    }

    return next;
  }, [finding]);

  const probeActions = useMemo(
    () => actions.filter((action) => action.kind !== "move_to_keyring"),
    [actions],
  );

  const selectedAction = actions[selectedIndex] ?? null;

  const previewUnchanged =
    preview !== null && preview.before_snippet === preview.after_snippet;

  // Never render raw secrets in the diff preview: for `move_to_keyring`, build
  // the snippet strictly from `finding.masked_preview` and the keyring URI.
  const displayPreview = useMemo<FixPreview | null>(() => {
    if (!preview || !selectedAction || !finding) {
      return preview;
    }
    if (
      selectedAction.kind === "move_to_keyring" &&
      preview.target_file.startsWith("keyring://")
    ) {
      const beforeLine = finding.key_name
        ? `${finding.key_name}=${finding.masked_preview}`
        : finding.masked_preview;
      const afterLine = finding.key_name
        ? `${finding.key_name}=${preview.target_file}`
        : preview.target_file;
      return {
        target_file: finding.file_path,
        before_snippet: beforeLine,
        after_snippet: afterLine,
      };
    }
    return preview;
  }, [preview, selectedAction, finding]);

  const diffLineOffset = useMemo(() => {
    if (
      selectedAction?.kind === "move_to_keyring" &&
      finding?.line_number !== null &&
      finding?.line_number !== undefined &&
      finding.line_number > 0
    ) {
      return finding.line_number - 1;
    }
    return 0;
  }, [selectedAction, finding]);

  const unifiedDiff = useMemo(
    () =>
      displayPreview
        ? buildUnifiedDiff(
            displayPreview.before_snippet,
            displayPreview.after_snippet,
            3,
            diffLineOffset,
          )
        : null,
    [displayPreview, diffLineOffset],
  );

  useEffect(() => {
    if (probeActions.length === 0) {
      setAppliedKinds(new Set());
      return;
    }

    let cancelled = false;
    setAppliedKinds(new Set());

    Promise.allSettled(
      probeActions.map((action) =>
        invoke<FixPreview>("preview_fix", { request: action }).then(
          (result) => ({
            kind: action.kind,
            alreadyApplied: result.before_snippet === result.after_snippet,
          }),
        ),
      ),
    ).then((results) => {
      if (cancelled) {
        return;
      }
      const nextApplied = new Set<FixKind>();
      for (const entry of results) {
        if (entry.status === "fulfilled" && entry.value.alreadyApplied) {
          nextApplied.add(entry.value.kind);
        }
      }
      setAppliedKinds(nextApplied);

      if (!userSelectedAction.current && nextApplied.size > 0) {
        const nextIndex = actions.findIndex(
          (action) => !nextApplied.has(action.kind),
        );
        if (nextIndex !== -1 && nextIndex !== selectedIndexRef.current) {
          setSelectedIndex(nextIndex);
          setPreview(null);
          setPreviewError(null);
          setPreviewLoading(true);
          setPreviewMode("diff");
          setApplied(false);
          setApplyError(null);
        }
      }
    });

    return () => {
      cancelled = true;
    };
  }, [actions, probeActions]);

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

  if (!finding) {
    return (
      <aside
        aria-label="Finding inspector"
        className="flex h-full w-[420px] max-w-[44%] shrink-0 flex-col items-center justify-center border-l border-[#22252d] bg-[#14161a] px-8 text-center"
      >
        <div className="flex h-9 w-9 items-center justify-center rounded-md border border-[#242833] bg-[#0e0f12] text-[#5c6373]">
          <InspectorIcon />
        </div>
        <h2 className="mt-3 text-[13px] font-medium text-[#d1d5db]">
          No finding selected
        </h2>
        <p className="mt-1 max-w-[240px] text-[12px] text-[#666d7d]">
          Select a finding or use ↑ / ↓ to inspect details and preview fixes.
        </p>
      </aside>
    );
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

  async function handleCopyFingerprint() {
    if (!finding) {
      return;
    }
    try {
      await navigator.clipboard.writeText(finding.fingerprint);
      setCopiedFp(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedFp(false);
        copyTimerRef.current = null;
      }, 1500);
    } catch {
      // Clipboard may be unavailable in restricted environments.
    }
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

  async function handleToggleSnooze() {
    if (!finding || snoozing) {
      return;
    }
    const nextSnoozed = !finding.snoozed;
    setSnoozing(true);
    setSnoozeError(null);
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
      setSnoozing(false);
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

  const title = finding.key_name ?? fileName(finding.file_path);
  const lineSuffix =
    finding.line_number !== null ? `:${finding.line_number}` : "";

  return (
    <aside
      aria-label="Finding inspector"
      className="flex h-full w-[420px] max-w-[44%] shrink-0 flex-col border-l border-[#22252d] bg-[#14161a]"
    >
      <header className="shrink-0 border-b border-[#22252d] px-4 py-3.5">
        <h2
          className="break-all font-mono text-[14px] font-semibold leading-snug text-[#f3f4f6]"
          title={title}
        >
          {title}
        </h2>
        <p
          className="mt-1 select-text break-all font-mono text-[11px] text-[#7c8496]"
          title={finding.file_path}
        >
          {finding.file_path}
          {lineSuffix}
        </p>

        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          <span
            className={[
              "inline-flex items-center rounded border px-2 py-0.5 font-mono text-[10.5px] font-medium",
              SEVERITY_BADGE_CLASSES[finding.severity],
            ].join(" ")}
          >
            {SEVERITY_LABELS[finding.severity].toUpperCase()} ·{" "}
            {CATEGORY_LABELS[finding.category]}
          </span>

          <code
            className="select-text rounded border border-[#2a2f3d] bg-[#0e0f12] px-2 py-0.5 font-mono text-[11px] text-[#d1d5db]"
            title="Masked preview — raw secret values are never stored"
          >
            {finding.masked_preview}
          </code>

          <span className="inline-flex items-center gap-1 rounded border border-[#242833] bg-[#0e0f12] px-1.5 py-0.5 font-mono text-[10.5px] text-[#8b92a1]">
            <span
              className="select-text"
              title={`SHA-256 fingerprint: ${finding.fingerprint}`}
            >
              fp {truncate(finding.fingerprint, 10)}
            </span>
            <button
              type="button"
              onClick={() => void handleCopyFingerprint()}
              aria-label="Copy SHA-256 fingerprint"
              title={copiedFp ? "Copied!" : "Copy SHA-256 fingerprint"}
              className={[
                "inline-flex h-4 w-4 items-center justify-center rounded transition-colors",
                copiedFp
                  ? "text-emerald-400"
                  : "text-[#666d7d] hover:bg-white/[0.08] hover:text-[#eceef2]",
              ].join(" ")}
            >
              {copiedFp ? <CheckIcon /> : <CopyIcon />}
            </button>
          </span>

          {finding.is_git_tracked && (
            <span className="rounded border border-red-500/35 bg-red-500/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-red-300">
              Tracked in Git
            </span>
          )}
          {finding.snoozed && (
            <span className="rounded border border-[#2a2f3d] bg-[#0e0f12] px-1.5 py-0.5 font-mono text-[10px] text-[#8b92a1]">
              Snoozed
            </span>
          )}
        </div>
      </header>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-3.5">
        <section>
          <h3 className="text-[10px] font-semibold uppercase tracking-wider text-[#666d7d]">
            Choose a fix
          </h3>
          <div className="mt-2 space-y-1.5">
            {actions.map((action, index) => {
              const selected = index === selectedIndex;
              const isApplied = appliedKinds.has(action.kind);
              return (
                <button
                  key={action.kind}
                  type="button"
                  aria-pressed={selected}
                  onClick={() => selectAction(index)}
                  className={[
                    "w-full rounded-lg border px-3 py-2.5 text-left transition-colors",
                    selected
                      ? "border-[#10b981]/60 bg-[#10b981]/[0.09]"
                      : "border-[#242833] bg-[#0e0f12]/70 hover:border-[#323846]",
                  ].join(" ")}
                >
                  <div className="flex items-center gap-2">
                    <span
                      className={[
                        "flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border",
                        selected ? "border-[#10b981]" : "border-[#464c5a]",
                      ].join(" ")}
                    >
                      {selected && (
                        <span className="h-1.5 w-1.5 rounded-full bg-[#10b981]" />
                      )}
                    </span>
                    <span className="text-[12.5px] font-medium text-[#f3f4f6]">
                      {ACTION_TITLES[action.kind]}
                    </span>
                    {isApplied && (
                      <span className="ml-auto rounded border border-emerald-500/35 bg-emerald-500/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-400">
                        Applied
                      </span>
                    )}
                  </div>
                  <p className="mt-1 pl-[22px] text-[11.5px] leading-snug text-[#7c8496]">
                    {describeAction(action, finding.file_path)}
                  </p>
                </button>
              );
            })}
          </div>
        </section>

        <section>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[10px] font-semibold uppercase tracking-wider text-[#666d7d]">
              Preview
            </h3>
            {displayPreview && (
              <PreviewModeToggle mode={previewMode} onChange={setPreviewMode} />
            )}
          </div>

          {previewLoading ? (
            <div className="mt-2 space-y-2 rounded-lg border border-[#242833] bg-[#0e0f12] p-3">
              <div className="h-3 w-1/3 animate-pulse rounded bg-[#1f232c]" />
              <div className="h-16 animate-pulse rounded bg-[#1a1d26]" />
            </div>
          ) : previewError ? (
            <div
              role="alert"
              className="mt-2 rounded-lg border border-red-500/35 bg-red-500/[0.08] p-3 text-[12px] text-red-300"
            >
              <p className="font-semibold">Could not build a preview</p>
              <p className="mt-0.5 break-words text-[11.5px] text-red-200/90">
                {previewError}
              </p>
            </div>
          ) : displayPreview && selectedAction ? (
            <div className="mt-2 overflow-hidden rounded-lg border border-[#242833] bg-[#0e0f12]">
              <div className="flex items-center justify-between gap-2 border-b border-[#1e2129] bg-[#111318] px-3 py-1.5">
                <span
                  className="select-text truncate font-mono text-[11px] text-[#8b92a1]"
                  title={displayPreview.target_file}
                >
                  {displayPreview.target_file}
                </span>
                <span className="shrink-0 rounded border border-[#242833] bg-[#14161a] px-1.5 py-0.5 font-mono text-[10px] text-[#8b92a1]">
                  {previewUnchanged || !unifiedDiff
                    ? "already applied"
                    : `+${unifiedDiff.additions} −${unifiedDiff.deletions}`}
                </span>
              </div>

              {previewMode === "diff" && unifiedDiff ? (
                <UnifiedDiffView diff={unifiedDiff} />
              ) : (
                <StackedBeforeAfterPreview preview={displayPreview} />
              )}
            </div>
          ) : (
            <p className="mt-2 text-[12px] text-[#5c6373]">
              Select a fix to preview what will change.
            </p>
          )}
        </section>

        {applied && (
          <div
            role="status"
            className="rounded-lg border border-emerald-500/35 bg-emerald-500/[0.08] p-3 text-[12px] text-emerald-300"
          >
            <p className="font-semibold">Fix applied</p>
            <p className="mt-0.5 text-[11.5px] text-emerald-200/80">
              A <code className="font-mono">.bak</code> backup was created next
              to the modified file.
            </p>
          </div>
        )}

        {activePending && (
          <div
            role="alert"
            className="space-y-2 rounded-lg border border-amber-500/35 bg-amber-500/[0.08] p-3 text-[12px] text-amber-200"
          >
            <p className="font-semibold">Vault metadata needs retry</p>
            <p className="break-words text-[11.5px] text-amber-200/90">
              {activePending.warning}
            </p>
            <button
              type="button"
              onClick={() => void onRetryVaultMeta(activePending.meta)}
              disabled={retryingActivePending}
              className="h-7 rounded-md border border-amber-400/45 bg-amber-500/15 px-2.5 text-[11.5px] font-medium text-amber-100 transition-colors hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {retryingActivePending ? "Retrying…" : "Retry saving metadata"}
            </button>
          </div>
        )}

        {applyError && (
          <div
            role="alert"
            className="rounded-lg border border-red-500/35 bg-red-500/[0.08] p-3 text-[12px] text-red-300"
          >
            <p className="font-semibold">Could not apply the fix</p>
            <p className="mt-0.5 break-words text-[11.5px] text-red-200/90">
              {applyError}
            </p>
          </div>
        )}

        {snoozeError && (
          <div
            role="alert"
            className="rounded-lg border border-red-500/35 bg-red-500/[0.08] p-3 text-[11.5px] text-red-300"
          >
            {snoozeError}
          </div>
        )}
      </div>

      <footer className="shrink-0 border-t border-[#22252d] bg-[#111318] px-4 py-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleApply()}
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
            className="h-8 rounded-md bg-[#10b981] px-3.5 text-[12px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-[#242833] disabled:text-[#5c6373]"
          >
            {applied
              ? "Applied"
              : applying
                ? "Applying…"
                : previewUnchanged
                  ? "Already Applied"
                  : "Apply Fix"}
          </button>

          <button
            type="button"
            onClick={onClose}
            className="h-8 rounded-md border border-[#2a2f3d] bg-[#14161a] px-3 text-[12px] font-medium text-[#c7cdd8] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6]"
          >
            Close
          </button>

          <button
            type="button"
            onClick={() => void handleToggleSnooze()}
            disabled={snoozing}
            className="ml-auto h-8 rounded-md border border-[#242833] bg-transparent px-2.5 text-[12px] font-medium text-[#8b92a1] transition-colors hover:border-[#323846] hover:text-[#eceef2] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {snoozing ? "Saving…" : finding.snoozed ? "Unsnooze" : "Snooze"}
          </button>
        </div>

        <p className="mt-2 text-[11px] text-[#5c6373]">
          A <code className="font-mono">.bak</code> backup will be created next
          to the modified file.
        </p>
      </footer>
    </aside>
  );
}

function describeAction(action: FixRequest, filePath: string): string {
  switch (action.kind) {
    case "add_to_gitignore":
      return `Append "${gitignorePattern(filePath)}" to repository .gitignore.`;
    case "add_claude_deny_rule":
      return `Add "${claudeDenyRule(filePath)}" to permissions.deny in ~/.claude/settings.json.`;
    case "move_to_keyring":
      return "Store this secret in the OS keyring and replace it with a keyring reference.";
  }
}

const PREVIEW_MODES: ReadonlyArray<{ value: PreviewMode; label: string }> = [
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
      className="inline-flex shrink-0 rounded-md border border-[#242833] bg-[#0e0f12] p-0.5"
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
              "rounded px-2 py-0.5 text-[10.5px] font-medium transition-colors",
              active
                ? "bg-[#232834] text-[#f3f4f6]"
                : "text-[#666d7d] hover:text-[#c7cdd8]",
            ].join(" ")}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

function UnifiedDiffView({ diff }: { diff: UnifiedDiff }) {
  if (!diff.changed) {
    return (
      <div className="px-3 py-5 text-center text-[11.5px] text-[#666d7d]">
        No changes to preview — this fix is already applied.
      </div>
    );
  }

  return (
    <div className="max-h-60 overflow-auto py-1 font-mono text-[11px] leading-5">
      <div className="w-max min-w-full">
        {diff.rows.map((row, index) => {
          if (row.type === "hunk") {
            return (
              <div
                key={index}
                className="select-none bg-[#14161a] px-3 py-0.5 text-[10px] text-[#5c6373]"
              >
                {row.header}
              </div>
            );
          }

          if (row.type === "ellipsis") {
            return (
              <div
                key={index}
                className="flex select-none items-center gap-2 px-3 py-0.5 text-[10px] text-[#464c5a]"
              >
                <span className="tracking-widest">...</span>
                <span>
                  {row.hiddenLines} unchanged line
                  {row.hiddenLines === 1 ? "" : "s"}
                </span>
              </div>
            );
          }

          const lineClass =
            row.type === "added"
              ? "bg-emerald-500/[0.14] text-emerald-300"
              : row.type === "removed"
                ? "bg-red-500/[0.14] text-red-300"
                : "text-[#7c8496]";

          return (
            <div
              key={index}
              className={["flex items-stretch px-2.5", lineClass].join(" ")}
            >
              <span className="w-7 shrink-0 select-none pr-1.5 text-right text-[10px] tabular-nums opacity-45">
                {row.oldLine ?? ""}
              </span>
              <span className="w-7 shrink-0 select-none pr-1.5 text-right text-[10px] tabular-nums opacity-45">
                {row.newLine ?? ""}
              </span>
              <span className="w-4 shrink-0 select-none text-center font-semibold">
                {row.type === "added" ? "+" : row.type === "removed" ? "-" : " "}
              </span>
              <span className="select-text whitespace-pre pr-2">
                {row.text || " "}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function StackedBeforeAfterPreview({ preview }: { preview: FixPreview }) {
  return (
    <div className="divide-y divide-[#1e2129]">
      <div>
        <div className="flex items-center gap-1.5 border-b border-[#1e2129] bg-red-500/[0.06] px-3 py-1 text-[10px] font-semibold uppercase tracking-wide text-red-300">
          <span className="h-1.5 w-1.5 rounded-full bg-red-500" />
          Before
        </div>
        <pre className="max-h-40 select-text overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed text-[#c7cdd8]">
          {preview.before_snippet.length > 0 ? (
            preview.before_snippet
          ) : (
            <span className="text-[#5c6373]">(file does not exist yet)</span>
          )}
        </pre>
      </div>
      <div>
        <div className="flex items-center gap-1.5 border-b border-[#1e2129] bg-emerald-500/[0.06] px-3 py-1 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          After
        </div>
        <pre className="max-h-40 select-text overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-relaxed text-[#c7cdd8]">
          {preview.after_snippet.length > 0 ? (
            preview.after_snippet
          ) : (
            <span className="text-[#5c6373]">(no changes)</span>
          )}
        </pre>
      </div>
    </div>
  );
}

function CopyIcon() {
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
      <rect x="5.5" y="5.5" width="7.5" height="7.5" rx="1.2" />
      <path d="M10.5 5.5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v5.5a1 1 0 0 0 1 1h1.5" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3 w-3"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="m3.5 8.5 3 3 6-6.5" />
    </svg>
  );
}

function InspectorIcon() {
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
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="M14 4v16" />
    </svg>
  );
}
