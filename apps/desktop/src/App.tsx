import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { getVersion } from "@tauri-apps/api/app";
import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  Finding,
  KeyringStatus,
  PendingVaultMeta,
  ScanEvent,
} from "./types";
import ScopeSelector from "./components/ScopeSelector";
import FindingsList, { type SeverityFilter } from "./components/FindingsList";
import FixDrawer from "./components/FixDrawer";
import VaultManager from "./components/VaultManager";
import { CATEGORY_LABELS, CATEGORY_SHORT_LABELS } from "./lib/findings";
import { errorMessage, expandTildePath, inferHomeDir } from "./lib/utils";

type AppView = "scanner" | "vault";

export interface PendingMetadataRecovery {
  meta: PendingVaultMeta;
  warning: string;
}

export function pendingMetaKey(meta: PendingVaultMeta): string {
  return `${meta.service}\0${meta.account}`;
}

const APP_TABS: ReadonlyArray<{ id: AppView; label: string }> = [
  { id: "scanner", label: "Scanner" },
  { id: "vault", label: "Vault" },
];

/**
 * akv edge-to-edge 3-pane desktop utility shell.
 *
 * Left sidebar: brand mark, navigation, and scan scopes.
 * Center pane: Scanner findings list or dense Vault table.
 * Right inspector: permanently docked finding details & fix preview.
 * Bottom bar: keyring/scan status and finding summary.
 */
export default function App() {
  const [activeView, setActiveView] = useState<AppView>("scanner");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [hasCompletedScan, setHasCompletedScan] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [keyboardFocusSeq, setKeyboardFocusSeq] = useState(0);
  const [snoozingIds, setSnoozingIds] = useState<Set<string>>(() => new Set());
  const snoozingIdsRef = useRef<Set<string>>(new Set());
  const [snoozeErrors, setSnoozeErrors] = useState<Record<string, string>>({});
  const [keyringState, setKeyringState] = useState<{
    status: "checking" | "connected" | "unavailable";
    detail?: string;
  }>({ status: "checking" });
  const [homeDir, setHomeDir] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string | null>(null);
  const [pendingMetadata, setPendingMetadata] = useState<
    PendingMetadataRecovery[]
  >([]);
  const [retryingMetaKeys, setRetryingMetaKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const retryingMetaKeysRef = useRef<Set<string>>(new Set());
  const [vaultRefreshToken, setVaultRefreshToken] = useState(0);

  // Scan scope state lifted from ScopeSelector so the center toolbar and
  // Ctrl+R / Cmd+R shortcut can trigger scans directly.
  const [roots, setRoots] = useState<string[]>([]);
  const [selectedRoots, setSelectedRoots] = useState<Set<string>>(
    () => new Set(),
  );
  const [isLoadingRoots, setIsLoadingRoots] = useState(true);
  const [rootsError, setRootsError] = useState<string | null>(null);

  // Scanner filter state.
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [showSnoozed, setShowSnoozed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getVersion()
      .then((version) => {
        if (!cancelled && version) {
          setAppVersion(version);
        }
      })
      .catch(() => {
        // Non-Tauri browser preview falls back to omitting the version suffix.
      });

    invoke<string | null>("get_home_dir")
      .then((resolved) => {
        if (!cancelled && resolved) {
          setHomeDir(resolved);
        }
      })
      .catch(() => {
        // Fallback uses the initial default scan roots response below.
      });

    invoke<KeyringStatus>("check_keyring_status")
      .then((result) => {
        if (cancelled) {
          return;
        }
        if (result.available) {
          setKeyringState({ status: "connected" });
        } else {
          setKeyringState({ status: "unavailable", detail: result.detail });
        }
      })
      .catch((cause) => {
        if (!cancelled) {
          setKeyringState({
            status: "unavailable",
            detail: errorMessage(cause),
          });
        }
      });

    invoke<string[]>("get_default_scan_roots")
      .then((defaults) => {
        if (cancelled) {
          return;
        }
        setRoots(defaults);
        setSelectedRoots(new Set(defaults));
        setHomeDir((current) => current ?? inferHomeDir(defaults));
      })
      .catch((cause) => {
        if (cancelled) {
          return;
        }
        setRootsError(`Could not load default folders: ${errorMessage(cause)}`);
      })
      .finally(() => {
        if (!cancelled) {
          setIsLoadingRoots(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const activeRoots = useMemo(
    () => roots.filter((root) => selectedRoots.has(root)),
    [roots, selectedRoots],
  );
  const canScan = !isScanning && activeRoots.length > 0;

  const visibleBySnooze = useMemo(
    () => findings.filter((finding) => showSnoozed || !finding.snoozed),
    [findings, showSnoozed],
  );

  const counts = useMemo(() => {
    const next = { all: 0, high: 0, medium: 0, low: 0 };
    for (const finding of visibleBySnooze) {
      next.all += 1;
      next[finding.severity] += 1;
    }
    return next;
  }, [visibleBySnooze]);

  const snoozedCount = useMemo(
    () => findings.filter((finding) => finding.snoozed).length,
    [findings],
  );

  const filteredFindings = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return visibleBySnooze.filter((finding) => {
      if (severityFilter !== "all" && finding.severity !== severityFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      return (
        (finding.key_name?.toLowerCase().includes(query) ?? false) ||
        finding.file_path.toLowerCase().includes(query) ||
        finding.rule_id.toLowerCase().includes(query) ||
        finding.masked_preview.toLowerCase().includes(query) ||
        CATEGORY_LABELS[finding.category].toLowerCase().includes(query) ||
        CATEGORY_SHORT_LABELS[finding.category].toLowerCase().includes(query)
      );
    });
  }, [visibleBySnooze, severityFilter, searchQuery]);

  const handleToggleRoot = useCallback((root: string) => {
    setSelectedRoots((current) => {
      const next = new Set(current);
      if (next.has(root)) {
        next.delete(root);
      } else {
        next.add(root);
      }
      return next;
    });
  }, []);

  const handleAddRoot = useCallback(
    (rawPath: string) => {
      const resolved = expandTildePath(rawPath, homeDir);
      if (!resolved) {
        return;
      }
      setRoots((current) =>
        current.includes(resolved) ? current : [...current, resolved],
      );
      setSelectedRoots((current) => new Set(current).add(resolved));
    },
    [homeDir],
  );

  const handleRemoveRoot = useCallback((root: string) => {
    setRoots((current) => current.filter((item) => item !== root));
    setSelectedRoots((current) => {
      const next = new Set(current);
      next.delete(root);
      return next;
    });
  }, []);

  const handleScan = useCallback(async (scanRoots: string[]) => {
    setFindings([]);
    setHasCompletedScan(false);
    setSnoozeErrors({});
    setError(null);
    setSelectedFinding(null);
    setIsScanning(true);

    const onEvent = new Channel<ScanEvent>();
    onEvent.onmessage = (message) => {
      if (message.event === "finding") {
        setFindings((current) => [...current, message.data]);
      } else if (message.event === "finished") {
        setIsScanning(false);
        setHasCompletedScan(true);
      }
    };

    try {
      await invoke("start_scan", { config: { roots: scanRoots }, onEvent });
      // `start_scan` resolves after the `finished` event; safety net if the
      // channel closes early.
      setIsScanning(false);
    } catch (cause) {
      setError(errorMessage(cause));
      setHasCompletedScan(false);
      setIsScanning(false);
    }
  }, []);

  const handleSnoozed = useCallback((id: string, snoozed: boolean) => {
    setFindings((current) =>
      current.map((finding) =>
        finding.id === id ? { ...finding, snoozed } : finding,
      ),
    );
    setSelectedFinding((current) =>
      current && current.id === id ? { ...current, snoozed } : current,
    );
  }, []);

  const handleToggleSnooze = useCallback(
    async (finding: Finding) => {
      if (snoozingIdsRef.current.has(finding.id)) {
        return;
      }
      const nextSnoozed = !finding.snoozed;
      snoozingIdsRef.current.add(finding.id);
      setSnoozingIds((current) => new Set(current).add(finding.id));
      setSnoozeErrors((current) => {
        if (!(finding.id in current)) {
          return current;
        }
        const next = { ...current };
        delete next[finding.id];
        return next;
      });
      try {
        await invoke("snooze_finding", {
          id: finding.id,
          fingerprint: finding.fingerprint,
          snoozed: nextSnoozed,
        });
        handleSnoozed(finding.id, nextSnoozed);
      } catch (cause) {
        const message = `Could not ${nextSnoozed ? "snooze" : "unsnooze"} this finding: ${errorMessage(cause)}`;
        setSnoozeErrors((current) => ({ ...current, [finding.id]: message }));
      } finally {
        snoozingIdsRef.current.delete(finding.id);
        setSnoozingIds((current) => {
          const next = new Set(current);
          next.delete(finding.id);
          return next;
        });
      }
    },
    [handleSnoozed],
  );

  const handleResolved = useCallback((id: string) => {
    setFindings((current) => current.filter((finding) => finding.id !== id));
    setSnoozeErrors((current) => {
      if (!(id in current)) {
        return current;
      }
      const next = { ...current };
      delete next[id];
      return next;
    });
  }, []);

  const handleSelectFinding = useCallback((finding: Finding) => {
    setSelectedFinding((current) =>
      current?.id === finding.id ? null : finding,
    );
  }, []);

  const handleCloseDrawer = useCallback(() => {
    setSelectedFinding(null);
  }, []);

  const handlePendingVaultMeta = useCallback(
    (meta: PendingVaultMeta, warning: string) => {
      const key = pendingMetaKey(meta);
      setPendingMetadata((current) => [
        ...current.filter((item) => pendingMetaKey(item.meta) !== key),
        { meta, warning },
      ]);
    },
    [],
  );

  const handleRetryVaultMeta = useCallback(async (meta: PendingVaultMeta) => {
    const key = pendingMetaKey(meta);
    if (retryingMetaKeysRef.current.has(key)) {
      return;
    }
    retryingMetaKeysRef.current.add(key);
    setRetryingMetaKeys((current) => new Set(current).add(key));
    try {
      await invoke("record_vault_secret_meta", { meta });
      setPendingMetadata((current) =>
        current.filter((item) => pendingMetaKey(item.meta) !== key),
      );
      setVaultRefreshToken((current) => current + 1);
    } catch (cause) {
      const warning = `Secret is stored in keyring://${meta.service}/${meta.account}, but Vault metadata could not be saved: ${errorMessage(cause)}`;
      setPendingMetadata((current) =>
        current.map((item) =>
          pendingMetaKey(item.meta) === key ? { meta, warning } : item,
        ),
      );
    } finally {
      retryingMetaKeysRef.current.delete(key);
      setRetryingMetaKeys((current) => {
        const next = new Set(current);
        next.delete(key);
        return next;
      });
    }
  }, []);

  const handleViewChange = useCallback((view: AppView) => {
    setActiveView(view);
    if (view === "vault") {
      setSelectedFinding(null);
    }
  }, []);

  // Global Scanner keyboard navigation: ArrowUp / ArrowDown / Escape / Ctrl+R / Cmd+R.
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (activeView !== "scanner") {
        return;
      }
      if (document.querySelector("dialog[open]")) {
        return;
      }

      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "r") {
        event.preventDefault();
        if (!isScanning && activeRoots.length > 0) {
          void handleScan(activeRoots);
        }
        return;
      }

      const target = event.target;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        (target instanceof HTMLElement && target.isContentEditable)
      ) {
        return;
      }

      if (event.key === "ArrowDown") {
        if (filteredFindings.length === 0) {
          return;
        }
        event.preventDefault();
        const currentIndex = selectedFinding
          ? filteredFindings.findIndex((item) => item.id === selectedFinding.id)
          : -1;
        const nextIndex =
          currentIndex === -1
            ? 0
            : Math.min(filteredFindings.length - 1, currentIndex + 1);
        setSelectedFinding(filteredFindings[nextIndex]);
        setKeyboardFocusSeq((seq) => seq + 1);
      } else if (event.key === "ArrowUp") {
        if (filteredFindings.length === 0) {
          return;
        }
        event.preventDefault();
        const currentIndex = selectedFinding
          ? filteredFindings.findIndex((item) => item.id === selectedFinding.id)
          : -1;
        const nextIndex =
          currentIndex === -1
            ? filteredFindings.length - 1
            : Math.max(0, currentIndex - 1);
        setSelectedFinding(filteredFindings[nextIndex]);
        setKeyboardFocusSeq((seq) => seq + 1);
      } else if (event.key === "Escape") {
        if (selectedFinding !== null) {
          event.preventDefault();
          setSelectedFinding(null);
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [
    activeView,
    activeRoots,
    filteredFindings,
    handleScan,
    isScanning,
    selectedFinding,
  ]);

  const tabRefs = useRef<Record<AppView, HTMLButtonElement | null>>({
    scanner: null,
    vault: null,
  });

  const handleTabKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
      let nextIndex: number | null = null;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIndex = (currentIndex + 1) % APP_TABS.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIndex = (currentIndex - 1 + APP_TABS.length) % APP_TABS.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = APP_TABS.length - 1;
      }
      if (nextIndex === null) {
        return;
      }
      event.preventDefault();
      const target = APP_TABS[nextIndex];
      handleViewChange(target.id);
      tabRefs.current[target.id]?.focus();
    },
    [handleViewChange],
  );

  return (
    <div className="flex h-screen w-screen select-none flex-col overflow-hidden bg-[#0e0f12] text-[13px] text-[#eceef2]">
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left Sidebar */}
        <aside className="flex w-[210px] shrink-0 flex-col border-r border-[#22252d] bg-[#0e0f12]">
          <div className="flex shrink-0 items-center gap-2.5 px-3.5 py-3">
            <AuthkestraLogo />
            <div className="min-w-0">
              <h1 className="text-[13px] font-semibold leading-tight tracking-tight text-[#f3f4f6]">
                akv
              </h1>
              <p className="truncate text-[11px] leading-tight text-[#7c8496]">
                Authkestra Vault
              </p>
            </div>
          </div>

          <nav
            role="tablist"
            aria-label="Workspace view"
            aria-orientation="vertical"
            className="shrink-0 space-y-0.5 px-2 py-2"
          >
            {APP_TABS.map((tab, index) => {
              const active = activeView === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={(node) => {
                    tabRefs.current[tab.id] = node;
                  }}
                  id={`tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-controls={`panel-${tab.id}`}
                  tabIndex={active ? 0 : -1}
                  onClick={() => handleViewChange(tab.id)}
                  onKeyDown={(event) => handleTabKeyDown(event, index)}
                  className={[
                    "flex h-8 w-full items-center gap-2.5 rounded-r-md border-l-2 px-2.5 text-[13px] font-medium transition-colors",
                    active
                      ? "border-l-[#10b981] bg-[#10b981]/[0.10] text-emerald-300"
                      : "border-l-transparent text-[#8b92a1] hover:bg-white/[0.03] hover:text-[#eceef2]",
                  ].join(" ")}
                >
                  {tab.id === "scanner" ? <ScannerNavIcon /> : <VaultNavIcon />}
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="flex min-h-0 flex-1 flex-col border-t border-[#22252d]">
            <ScopeSelector
              roots={roots}
              selectedRoots={selectedRoots}
              homeDir={homeDir}
              isLoading={isLoadingRoots}
              error={rootsError}
              onToggleRoot={handleToggleRoot}
              onAddRoot={handleAddRoot}
              onRemoveRoot={handleRemoveRoot}
            />
          </div>
        </aside>

        {/* Center Pane */}
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden bg-[#0e0f12]">
          {pendingMetadata.length > 0 && (
            <div
              role="alert"
              className="shrink-0 space-y-1.5 border-b border-amber-500/35 bg-amber-500/[0.08] px-3.5 py-2 text-[11.5px] text-amber-200"
            >
              <p className="font-semibold">
                Vault metadata needs retry ({pendingMetadata.length})
              </p>
              <div className="space-y-1.5">
                {pendingMetadata.map((item) => {
                  const key = pendingMetaKey(item.meta);
                  const retrying = retryingMetaKeys.has(key);
                  return (
                    <div
                      key={key}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-500/25 bg-[#0e0f12]/50 px-2.5 py-1.5"
                    >
                      <p className="min-w-0 flex-1 break-words text-amber-100/90">
                        <code className="mr-1.5 select-text font-mono text-amber-200">
                          keyring://{item.meta.service}/{item.meta.account}
                        </code>
                        {item.warning}
                      </p>
                      <button
                        type="button"
                        onClick={() => void handleRetryVaultMeta(item.meta)}
                        disabled={retrying}
                        className="h-6 shrink-0 rounded border border-amber-400/45 bg-amber-500/15 px-2 text-[11px] font-medium text-amber-100 transition-colors hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {retrying ? "Retrying…" : "Retry saving metadata"}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <div
            id="panel-scanner"
            role="tabpanel"
            aria-labelledby="tab-scanner"
            hidden={activeView !== "scanner"}
            className={
              activeView === "scanner"
                ? "flex min-h-0 flex-1 flex-col"
                : "hidden"
            }
          >
            {error && (
              <div
                role="alert"
                className="flex shrink-0 items-center justify-between gap-3 border-b border-red-500/35 bg-red-500/[0.08] px-3.5 py-2 text-[12px] text-red-300"
              >
                <p className="min-w-0 flex-1 break-words">
                  <span className="font-semibold">Scan failed.</span> {error}
                </p>
                <button
                  type="button"
                  onClick={() => setError(null)}
                  className="shrink-0 rounded px-2 py-0.5 text-[11px] text-red-200 transition-colors hover:bg-red-500/20"
                >
                  Dismiss
                </button>
              </div>
            )}

            <FindingsList
              findings={findings}
              filteredFindings={filteredFindings}
              counts={counts}
              snoozedCount={snoozedCount}
              severityFilter={severityFilter}
              onSeverityFilterChange={setSeverityFilter}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
              showSnoozed={showSnoozed}
              onToggleShowSnoozed={() => setShowSnoozed((current) => !current)}
              selectedFindingId={selectedFinding?.id ?? null}
              keyboardFocusSeq={keyboardFocusSeq}
              onSelectFinding={handleSelectFinding}
              isScanning={isScanning}
              hasCompletedScan={hasCompletedScan}
              canScan={canScan}
              onScan={() => void handleScan(activeRoots)}
              roots={roots}
              homeDir={homeDir}
            />
          </div>

          <div
            id="panel-vault"
            role="tabpanel"
            aria-labelledby="tab-vault"
            hidden={activeView !== "vault"}
            className={
              activeView === "vault" ? "flex min-h-0 flex-1 flex-col" : "hidden"
            }
          >
            {activeView === "vault" && (
              <VaultManager refreshToken={vaultRefreshToken} />
            )}
          </div>
        </main>

        {/* Right Docked Inspector Pane (Scanner view, shown when a finding is selected) */}
        {activeView === "scanner" && selectedFinding !== null && (
          <FixDrawer
            key={selectedFinding.id}
            finding={selectedFinding}
            onClose={handleCloseDrawer}
            onResolved={handleResolved}
            isSnoozing={snoozingIds.has(selectedFinding.id)}
            snoozeError={snoozeErrors[selectedFinding.id] ?? null}
            onToggleSnooze={handleToggleSnooze}
            onPendingVaultMeta={handlePendingVaultMeta}
            pendingMetadata={pendingMetadata}
            retryingMetaKeys={retryingMetaKeys}
            onRetryVaultMeta={handleRetryVaultMeta}
          />
        )}
      </div>

      {/* Bottom Status Bar (24px) */}
      <footer className="flex h-6 shrink-0 items-center justify-between border-t border-[#22252d] bg-[#0e0f12] px-3 text-[11px] text-[#7c8496]">
        <div className="flex items-center gap-2">
          {isScanning ? (
            <>
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#10b981]" />
              <span className="text-emerald-300">
                Scanning… ({findings.length} found)
              </span>
            </>
          ) : keyringState.status === "connected" ? (
            <>
              <span className="h-1.5 w-1.5 rounded-full bg-[#10b981]" />
              <span>Keyring: Connected</span>
            </>
          ) : keyringState.status === "checking" ? (
            <>
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#5c6373]" />
              <span>Keyring: Checking…</span>
            </>
          ) : (
            <span
              className="inline-flex items-center gap-2 text-amber-300"
              title={keyringState.detail ?? "OS keyring is unavailable"}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              <span>Keyring: Unavailable</span>
            </span>
          )}
        </div>
        <span className="font-mono tabular-nums text-[#666d7d]">
          {findings.length} finding{findings.length === 1 ? "" : "s"} · akv
          {appVersion ? ` v${appVersion}` : ""}
        </span>
      </footer>
    </div>
  );
}

/**
 * akv emerald diamond keyhole mark.
 */
function AuthkestraLogo() {
  return (
    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-emerald-500/25 bg-[#14161a]">
      <svg
        viewBox="0 0 32 32"
        aria-hidden="true"
        className="h-[18px] w-[18px]"
        fill="none"
      >
        <path
          d="M16 3.5 28.5 16 16 28.5 3.5 16 16 3.5Z"
          fill="#10b981"
        />
        <circle cx="16" cy="14.2" r="3.2" fill="#0e0f12" />
        <path
          d="M14.1 15.8h3.8l.4 6.5h-4.6l.4-6.5Z"
          fill="#0e0f12"
        />
      </svg>
    </span>
  );
}

function ScannerNavIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-4 w-4 shrink-0"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <circle cx="8" cy="8" r="5.5" />
      <circle cx="8" cy="8" r="2.2" />
      <path d="M8 8l3.2-3.2" />
    </svg>
  );
}

function VaultNavIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-4 w-4 shrink-0"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <rect x="2.2" y="3" width="11.6" height="10" rx="1.6" />
      <circle cx="8" cy="8" r="2" />
      <path d="M10 8h1.5" />
    </svg>
  );
}
