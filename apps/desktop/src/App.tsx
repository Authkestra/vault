import { useCallback, useRef, useState, type KeyboardEvent } from "react";
import { Channel, invoke } from "@tauri-apps/api/core";
import type { Finding, PendingVaultMeta, ScanEvent } from "./types";
import ScopeSelector from "./components/ScopeSelector";
import FindingsList from "./components/FindingsList";
import FixDrawer from "./components/FixDrawer";
import VaultManager from "./components/VaultManager";
import { errorMessage } from "./lib/utils";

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
 * akv dashboard.
 *
 * A scan streams `ScanEvent`s through a typed Tauri `Channel`: findings are
 * appended to state as they arrive and the scan is marked complete when the
 * backend sends `Finished`.
 */
export default function App() {
  const [activeView, setActiveView] = useState<AppView>("scanner");
  const [findings, setFindings] = useState<Finding[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanTotal, setScanTotal] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [pendingMetadata, setPendingMetadata] = useState<
    PendingMetadataRecovery[]
  >([]);
  const [retryingMetaKeys, setRetryingMetaKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const retryingMetaKeysRef = useRef<Set<string>>(new Set());
  const [vaultRefreshToken, setVaultRefreshToken] = useState(0);

  const handleScan = useCallback(async (roots: string[]) => {
    setFindings([]);
    setScanTotal(null);
    setError(null);
    setSelectedFinding(null);
    setIsScanning(true);

    const onEvent = new Channel<ScanEvent>();
    onEvent.onmessage = (message) => {
      if (message.event === "finding") {
        setFindings((current) => [...current, message.data]);
      } else if (message.event === "finished") {
        setIsScanning(false);
        setScanTotal(message.data.total);
      }
    };

    try {
      await invoke("start_scan", { config: { roots }, onEvent });
      // `start_scan` resolves after the `finished` event; this is a safety net
      // in case the channel closes early.
      setIsScanning(false);
    } catch (cause) {
      setError(errorMessage(cause));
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

  const handleResolved = useCallback((id: string) => {
    setFindings((current) => current.filter((finding) => finding.id !== id));
  }, []);

  const handleFix = useCallback((finding: Finding) => {
    setSelectedFinding(finding);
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

  const tabRefs = useRef<Record<AppView, HTMLButtonElement | null>>({
    scanner: null,
    vault: null,
  });

  const handleTabKeyDown = useCallback(
    (event: KeyboardEvent<HTMLButtonElement>, currentIndex: number) => {
      let nextIndex: number | null = null;
      if (event.key === "ArrowRight") {
        nextIndex = (currentIndex + 1) % APP_TABS.length;
      } else if (event.key === "ArrowLeft") {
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
    <div className="min-h-screen bg-neutral-950 text-neutral-100">
      <header className="sticky top-0 z-10 border-b border-neutral-800 bg-neutral-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-5 py-3">
          <div className="flex items-center gap-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldIcon />
            </span>
            <div>
              <h1 className="text-sm font-semibold tracking-tight">
                akv
              </h1>
              <p className="text-[11px] text-neutral-500">
                Local Secret Manager
              </p>
            </div>
          </div>

          <div
            role="tablist"
            aria-label="Workspace view"
            className="inline-flex items-center rounded-xl border border-neutral-800 bg-neutral-900 p-1"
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
                    "rounded-lg px-3 py-1 text-xs font-medium transition-colors",
                    active
                      ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                      : "border border-transparent text-neutral-400 hover:text-neutral-200",
                  ].join(" ")}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <ScanStatus
            isScanning={isScanning}
            count={findings.length}
            total={scanTotal}
          />
        </div>
      </header>

      <main className="mx-auto w-full max-w-5xl space-y-4 px-5 py-5">
        {pendingMetadata.length > 0 && (
          <div
            role="alert"
            className="space-y-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200"
          >
            <p className="font-semibold">
              Vault metadata needs retry ({pendingMetadata.length})
            </p>
            <div className="space-y-2">
              {pendingMetadata.map((item) => {
                const key = pendingMetaKey(item.meta);
                const retrying = retryingMetaKeys.has(key);
                return (
                  <div
                    key={key}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-neutral-950/40 px-3 py-2"
                  >
                    <p className="min-w-0 flex-1 break-words text-amber-100/90">
                      <code className="mr-1.5 font-mono text-amber-200">
                        keyring://{item.meta.service}/{item.meta.account}
                      </code>
                      {item.warning}
                    </p>
                    <button
                      type="button"
                      onClick={() => void handleRetryVaultMeta(item.meta)}
                      disabled={retrying}
                      className="shrink-0 rounded-lg border border-amber-400/50 bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-100 transition-colors hover:bg-amber-500/25 disabled:cursor-not-allowed disabled:opacity-50"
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
          className="space-y-4"
        >
          <ScopeSelector isScanning={isScanning} onScan={handleScan} />

          {error && (
            <div
              role="alert"
              className="flex items-start justify-between gap-3 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-300"
            >
              <p className="break-words">
                <span className="font-semibold">Scan failed.</span> {error}
              </p>
              <button
                type="button"
                onClick={() => setError(null)}
                className="shrink-0 rounded px-2 py-0.5 text-red-200 transition-colors hover:bg-red-500/20"
              >
                Dismiss
              </button>
            </div>
          )}

          <FindingsList
            findings={findings}
            isScanning={isScanning}
            onFix={handleFix}
            onSnoozed={handleSnoozed}
          />

          <p className="pb-2 text-center text-[11px] text-neutral-600">
            akv keeps secrets on this machine. Findings store only masked
            previews and SHA-256 fingerprints.
          </p>
        </div>

        <div
          id="panel-vault"
          role="tabpanel"
          aria-labelledby="tab-vault"
          hidden={activeView !== "vault"}
        >
          {activeView === "vault" && (
            <VaultManager refreshToken={vaultRefreshToken} />
          )}
        </div>
      </main>

      <FixDrawer
        key={selectedFinding?.id ?? "closed"}
        finding={selectedFinding}
        onClose={handleCloseDrawer}
        onResolved={handleResolved}
        onPendingVaultMeta={handlePendingVaultMeta}
        pendingMetadata={pendingMetadata}
        retryingMetaKeys={retryingMetaKeys}
        onRetryVaultMeta={handleRetryVaultMeta}
      />
    </div>
  );
}

interface ScanStatusProps {
  isScanning: boolean;
  count: number;
  total: number | null;
}

function ScanStatus({ isScanning, count, total }: ScanStatusProps) {
  if (isScanning) {
    return (
      <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300">
        <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />
        Scanning… {count} found
      </span>
    );
  }

  if (total !== null) {
    return (
      <span className="inline-flex items-center gap-2 rounded-full border border-neutral-800 bg-neutral-900 px-3 py-1 text-[11px] text-neutral-400">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
        Scan complete · {total} finding{total === 1 ? "" : "s"}
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-2 rounded-full border border-neutral-800 bg-neutral-900 px-3 py-1 text-[11px] text-neutral-500">
      <span className="h-1.5 w-1.5 rounded-full bg-neutral-600" />
      Idle
    </span>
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
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M12 3 5 6v5c0 4.4 2.9 8 7 10 4.1-2 7-5.6 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}
