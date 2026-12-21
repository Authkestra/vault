import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import type { VaultSecretMeta } from "../types";
import { errorMessage } from "../lib/utils";

const DEFAULT_SERVICE = "akv";

function entryKey(service: string, account: string): string {
  return `${service}\0${account}`;
}

function keyringUri(service: string, account: string): string {
  return `keyring://${service}/${account}`;
}

function sortSecrets(entries: VaultSecretMeta[]): VaultSecretMeta[] {
  return [...entries].sort((a, b) => {
    if (a.updated_at !== b.updated_at) {
      return b.updated_at.localeCompare(a.updated_at);
    }
    if (a.service !== b.service) {
      return a.service.localeCompare(b.service);
    }
    return a.account.localeCompare(b.account);
  });
}

function formatUpdatedAt(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Dense, edge-to-edge Secret & Env Manager backed by the OS keyring.
 *
 * Zero-Leakage invariant: this component only ever displays metadata returned
 * by SQLite (`service`, `account`, `description`, `source_file`, `updated_at`).
 * Secret values entered for Add or Rotate are masked inputs sent straight to
 * the backend IPC command and cleared from component state immediately.
 */
interface VaultManagerProps {
  refreshToken?: number;
}

export default function VaultManager({ refreshToken = 0 }: VaultManagerProps) {
  const [secrets, setSecrets] = useState<VaultSecretMeta[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const [addOpen, setAddOpen] = useState(false);
  const headerAddButtonRef = useRef<HTMLButtonElement | null>(null);
  const addOpenerRef = useRef<HTMLElement | null>(null);
  const wasAddOpenRef = useRef(false);

  const [rotatingKey, setRotatingKey] = useState<string | null>(null);
  const [rotateSecret, setRotateSecret] = useState("");
  const rotateInputRef = useRef<HTMLInputElement | null>(null);
  const shouldFocusRotateRef = useRef(false);
  const [pendingRotateKeys, setPendingRotateKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const pendingRotateKeysRef = useRef<Set<string>>(new Set());
  const [rotateError, setRotateError] = useState<string | null>(null);
  const activeRotateKeyRef = useRef<string | null>(null);
  const rotateRequestIdRef = useRef(0);

  const [confirmDeleteKey, setConfirmDeleteKey] = useState<string | null>(null);
  const [pendingDeleteKeys, setPendingDeleteKeys] = useState<Set<string>>(
    () => new Set(),
  );
  const pendingDeleteKeysRef = useRef<Set<string>>(new Set());

  const filteredSecrets = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!query) {
      return secrets;
    }
    return secrets.filter((entry) => {
      return (
        entry.account.toLowerCase().includes(query) ||
        entry.service.toLowerCase().includes(query) ||
        (entry.description?.toLowerCase().includes(query) ?? false) ||
        (entry.source_file?.toLowerCase().includes(query) ?? false)
      );
    });
  }, [secrets, searchQuery]);

  function openAddModal(trigger?: HTMLElement | null) {
    addOpenerRef.current =
      trigger ??
      (document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null);
    setAddOpen(true);
  }

  const closeAddModal = useCallback(() => {
    setAddOpen(false);
  }, []);

  useEffect(() => {
    if (wasAddOpenRef.current && !addOpen) {
      const opener = addOpenerRef.current;
      addOpenerRef.current = null;
      if (opener && opener.isConnected) {
        opener.focus();
      } else {
        headerAddButtonRef.current?.focus();
      }
    }
    wasAddOpenRef.current = addOpen;
  }, [addOpen]);

  const loadSecrets = useCallback(async (isCancelled?: () => boolean) => {
    setIsLoading(true);
    setError(null);
    try {
      const items = await invoke<VaultSecretMeta[]>("list_vault_secrets");
      if (!isCancelled?.()) {
        setSecrets(sortSecrets(items));
      }
    } catch (cause) {
      if (!isCancelled?.()) {
        setError(`Could not load vault secrets: ${errorMessage(cause)}`);
      }
    } finally {
      if (!isCancelled?.()) {
        setIsLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    void loadSecrets(() => cancelled);
    return () => {
      cancelled = true;
    };
  }, [loadSecrets, refreshToken]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  function upsertInState(saved: VaultSecretMeta) {
    const key = entryKey(saved.service, saved.account);
    setSecrets((current) =>
      sortSecrets([
        saved,
        ...current.filter(
          (item) => entryKey(item.service, item.account) !== key,
        ),
      ]),
    );
  }

  async function handleCopy(entry: VaultSecretMeta) {
    const uri = keyringUri(entry.service, entry.account);
    const key = entryKey(entry.service, entry.account);
    try {
      await navigator.clipboard.writeText(uri);
      setCopiedKey(key);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
        copyTimerRef.current = null;
      }, 1800);
    } catch (cause) {
      setError(`Could not copy reference: ${errorMessage(cause)}`);
    }
  }

  useEffect(() => {
    if (rotatingKey !== null && shouldFocusRotateRef.current) {
      shouldFocusRotateRef.current = false;
      rotateInputRef.current?.focus();
    }
  }, [rotatingKey]);

  function startRotate(key: string) {
    setConfirmDeleteKey(null);
    setRotateError(null);
    setRotateSecret("");
    activeRotateKeyRef.current = key;
    rotateRequestIdRef.current += 1;
    shouldFocusRotateRef.current = true;
    setRotatingKey(key);
  }

  function cancelRotate() {
    shouldFocusRotateRef.current = false;
    activeRotateKeyRef.current = null;
    rotateRequestIdRef.current += 1;
    setRotatingKey(null);
    setRotateSecret("");
    setRotateError(null);
  }

  async function submitRotate(
    event: FormEvent<HTMLFormElement>,
    entry: VaultSecretMeta,
  ) {
    event.preventDefault();
    const secretPayload = rotateSecret;
    if (secretPayload.trim().length === 0) {
      setRotateError("Enter a new secret value.");
      return;
    }

    const targetKey = entryKey(entry.service, entry.account);
    if (pendingRotateKeysRef.current.has(targetKey)) {
      return;
    }
    const requestId = ++rotateRequestIdRef.current;
    // Clear submitted secret from component state before awaiting IPC.
    setRotateSecret("");
    pendingRotateKeysRef.current.add(targetKey);
    setPendingRotateKeys((current) => new Set(current).add(targetKey));
    setRotateError(null);
    try {
      const saved = await invoke<VaultSecretMeta>("upsert_vault_secret", {
        service: entry.service,
        account: entry.account,
        secret: secretPayload,
        description: null,
      });
      upsertInState(saved);
      if (
        rotateRequestIdRef.current === requestId &&
        activeRotateKeyRef.current === targetKey
      ) {
        activeRotateKeyRef.current = null;
        setRotatingKey((current) => (current === targetKey ? null : current));
      }
    } catch (cause) {
      const message = errorMessage(cause);
      if (
        rotateRequestIdRef.current === requestId &&
        activeRotateKeyRef.current === targetKey
      ) {
        setRotateError(message);
      } else {
        setError(`Could not rotate ${entry.account}: ${message}`);
      }
    } finally {
      pendingRotateKeysRef.current.delete(targetKey);
      setPendingRotateKeys((current) => {
        const next = new Set(current);
        next.delete(targetKey);
        return next;
      });
    }
  }

  async function handleDelete(entry: VaultSecretMeta) {
    const key = entryKey(entry.service, entry.account);
    if (pendingDeleteKeysRef.current.has(key)) {
      return;
    }
    pendingDeleteKeysRef.current.add(key);
    setPendingDeleteKeys((current) => new Set(current).add(key));
    setError(null);
    try {
      await invoke("delete_vault_secret", {
        service: entry.service,
        account: entry.account,
      });
      setSecrets((current) =>
        current.filter((item) => entryKey(item.service, item.account) !== key),
      );
      setConfirmDeleteKey((current) => (current === key ? null : current));
      if (activeRotateKeyRef.current === key) {
        cancelRotate();
      } else {
        setRotatingKey((current) => (current === key ? null : current));
      }
    } catch (cause) {
      setError(`Could not delete secret: ${errorMessage(cause)}`);
    } finally {
      pendingDeleteKeysRef.current.delete(key);
      setPendingDeleteKeys((current) => {
        const next = new Set(current);
        next.delete(key);
        return next;
      });
    }
  }

  return (
    <section className="flex h-full min-h-0 flex-col bg-[#0e0f12]">
      <header className="flex h-11 shrink-0 items-center justify-between gap-2 border-b border-[#22252d] px-3.5">
        <div className="flex min-w-0 items-center gap-2.5">
          <h2 className="text-[13px] font-semibold text-[#f3f4f6]">Vault</h2>
          <span className="rounded border border-[#242833] bg-[#14161a] px-1.5 py-0.5 font-mono text-[10.5px] tabular-nums text-[#8b92a1]">
            {secrets.length}
          </span>
          <div className="relative ml-1 w-48 sm:w-56">
            <span className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-[#5c6373]">
              <SearchIcon />
            </span>
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(event) => setSearchQuery(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape") {
                  event.stopPropagation();
                  if (searchQuery.length > 0) {
                    setSearchQuery("");
                  } else {
                    searchInputRef.current?.blur();
                  }
                }
              }}
              placeholder="Filter secrets..."
              aria-label="Filter vault secrets"
              spellCheck={false}
              autoComplete="off"
              className="h-7 w-full select-text rounded-md border border-[#242833] bg-[#14161a] pl-7 pr-6 text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/50 focus:outline-none"
            />
            {searchQuery.length > 0 && (
              <button
                type="button"
                onClick={() => setSearchQuery("")}
                aria-label="Clear filter"
                className="absolute right-1.5 top-1/2 flex h-4 w-4 -translate-y-1/2 items-center justify-center rounded text-[#666d7d] hover:bg-white/[0.08] hover:text-[#eceef2]"
              >
                <ClearIcon />
              </button>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={() => void loadSecrets()}
            disabled={isLoading}
            className="h-7 rounded-md border border-[#2a2f3d] bg-[#14161a] px-2.5 text-[12px] font-medium text-[#c7cdd8] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isLoading ? "Loading…" : "Refresh"}
          </button>
          <button
            ref={headerAddButtonRef}
            type="button"
            onClick={(event) => openAddModal(event.currentTarget)}
            className="inline-flex h-7 items-center gap-1 rounded-md bg-[#10b981] px-2.5 text-[12px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400"
          >
            <PlusIcon />
            <span>Add Secret</span>
          </button>
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="flex shrink-0 items-center justify-between gap-3 border-b border-red-500/30 bg-red-500/[0.08] px-3.5 py-2 text-[12px] text-red-300"
        >
          <p className="min-w-0 flex-1 break-words">{error}</p>
          <button
            type="button"
            onClick={() => setError(null)}
            className="shrink-0 rounded px-2 py-0.5 text-[11px] text-red-200 transition-colors hover:bg-red-500/20"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto">
        {isLoading && secrets.length === 0 ? (
          <div className="flex h-full items-center justify-center text-[12px] text-[#666d7d]">
            Loading keyring metadata…
          </div>
        ) : secrets.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 py-12 text-center">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-[#22252d] bg-[#14161a] text-[#5c6373]">
              <KeyIcon />
            </div>
            <h3 className="mt-3 text-[13px] font-medium text-[#d1d5db]">
              No secrets stored yet
            </h3>
            <p className="mt-1 max-w-sm text-[12px] text-[#666d7d]">
              Add a secret directly to the OS keyring or migrate a finding from
              Scanner.
            </p>
            <button
              type="button"
              onClick={(event) => openAddModal(event.currentTarget)}
              className="mt-3 inline-flex h-7 items-center gap-1 rounded-md bg-[#10b981] px-3 text-[12px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400"
            >
              <PlusIcon />
              <span>Add Secret</span>
            </button>
          </div>
        ) : filteredSecrets.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center px-6 py-12 text-center">
            <h3 className="text-[13px] font-medium text-[#d1d5db]">
              No matching secrets
            </h3>
            <p className="mt-1 text-[12px] text-[#666d7d]">
              Nothing in the vault matched your filter.
            </p>
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="mt-3 h-7 rounded-md border border-[#2a2f3d] bg-[#14161a] px-3 text-[12px] font-medium text-[#d1d5db] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6]"
            >
              Clear filter
            </button>
          </div>
        ) : (
          <div>
            <div className="sticky top-0 z-10 grid grid-cols-[minmax(0,1.2fr)_minmax(0,1.4fr)_130px_136px] gap-3 border-b border-[#22252d] bg-[#14161a] px-3.5 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-[#666d7d]">
              <span>Account</span>
              <span>Reference</span>
              <span>Updated</span>
              <span className="text-right">Actions</span>
            </div>

            <div className="divide-y divide-[#1e2129]">
              {filteredSecrets.map((entry) => {
                const key = entryKey(entry.service, entry.account);
                const uri = keyringUri(entry.service, entry.account);
                const isCopied = copiedKey === key;
                const isRotating = rotatingKey === key;
                const isRotateBusy = pendingRotateKeys.has(key);
                const isConfirmingDelete = confirmDeleteKey === key;
                const isDeleting = pendingDeleteKeys.has(key);

                return (
                  <div
                    key={key}
                    className="px-3.5 py-2.5 transition-colors hover:bg-[#14161a]/80"
                  >
                    <div className="grid grid-cols-[minmax(0,1.2fr)_minmax(0,1.4fr)_130px_136px] items-center gap-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="select-text truncate font-mono text-[12px] font-medium text-[#f3f4f6]">
                            {entry.account}
                          </span>
                          <span className="shrink-0 rounded border border-[#242833] bg-[#14161a] px-1.5 py-px font-mono text-[10px] text-[#8b92a1]">
                            {entry.service}
                          </span>
                        </div>
                        {entry.description && (
                          <p
                            className="mt-0.5 truncate text-[11px] text-[#8b92a1]"
                            title={entry.description}
                          >
                            {entry.description}
                          </p>
                        )}
                        {entry.source_file && (
                          <p
                            className="mt-0.5 select-text truncate font-mono text-[10.5px] text-[#5c6373]"
                            title={entry.source_file}
                          >
                            {entry.source_file}
                          </p>
                        )}
                      </div>

                      <div className="min-w-0">
                        <span className="inline-flex max-w-full items-center gap-1.5 rounded border border-emerald-500/25 bg-emerald-500/[0.06] px-2 py-0.5">
                          <code
                            className="select-text truncate font-mono text-[11px] text-emerald-400"
                            title={uri}
                          >
                            {uri}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(entry)}
                            aria-label={`Copy ${uri}`}
                            className="h-5 shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 text-[10px] font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20"
                          >
                            {isCopied ? "Copied" : "Copy"}
                          </button>
                        </span>
                      </div>

                      <span
                        className="truncate font-mono text-[11px] tabular-nums text-[#7c8496]"
                        title={entry.updated_at}
                      >
                        {formatUpdatedAt(entry.updated_at)}
                      </span>

                      <div className="flex items-center justify-end gap-1.5">
                        {isConfirmingDelete ? (
                          <div className="inline-flex items-center gap-1 rounded border border-red-500/35 bg-red-500/[0.08] px-1.5 py-0.5">
                            <span className="text-[10.5px] text-red-200">
                              Delete?
                            </span>
                            <button
                              type="button"
                              onClick={() => void handleDelete(entry)}
                              disabled={isDeleting}
                              className="h-5 rounded bg-red-500/80 px-1.5 text-[10.5px] font-semibold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              {isDeleting ? "…" : "Yes"}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteKey(null)}
                              disabled={isDeleting}
                              className="h-5 rounded px-1 text-[10.5px] text-red-200 transition-colors hover:bg-red-500/20"
                            >
                              No
                            </button>
                          </div>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() =>
                                isRotating ? cancelRotate() : startRotate(key)
                              }
                              disabled={isDeleting}
                              className="h-7 rounded-md border border-[#2a2f3d] bg-[#14161a] px-2 text-[11.5px] font-medium text-[#c7cdd8] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6] disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              {isRotating ? "Close" : "Rotate"}
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                cancelRotate();
                                setConfirmDeleteKey(key);
                              }}
                              disabled={isDeleting || isRotateBusy}
                              className="h-7 rounded-md border border-red-500/30 bg-red-500/[0.08] px-2 text-[11.5px] font-medium text-red-300 transition-colors hover:border-red-400/50 hover:bg-red-500/15 disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {isRotating && (
                      <form
                        onSubmit={(event) => void submitRotate(event, entry)}
                        className="mt-2.5 space-y-2 rounded-md border border-[#242833] bg-[#14161a] p-2.5"
                      >
                        <label className="block text-[11px] text-[#8b92a1]">
                          New secret value for{" "}
                          <span className="select-text font-mono text-[#eceef2]">
                            {uri}
                          </span>
                        </label>
                        <div className="flex flex-wrap items-center gap-2">
                          <input
                            ref={rotateInputRef}
                            type="password"
                            autoComplete="new-password"
                            spellCheck={false}
                            value={rotateSecret}
                            onChange={(event) =>
                              setRotateSecret(event.target.value)
                            }
                            placeholder="Paste new secret value"
                            className="h-7 min-w-[200px] flex-1 select-text rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 font-mono text-[11.5px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
                          />
                          <button
                            type="submit"
                            disabled={
                              isRotateBusy || rotateSecret.trim().length === 0
                            }
                            className="h-7 rounded-md bg-[#10b981] px-2.5 text-[11.5px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-[#242833] disabled:text-[#5c6373]"
                          >
                            {isRotateBusy ? "Saving…" : "Save"}
                          </button>
                          <button
                            type="button"
                            onClick={cancelRotate}
                            disabled={isRotateBusy}
                            className="h-7 rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 text-[11.5px] font-medium text-[#c7cdd8] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6]"
                          >
                            Cancel
                          </button>
                        </div>
                        {rotateError && (
                          <p
                            role="alert"
                            className="text-[11.5px] text-red-300"
                          >
                            {rotateError}
                          </p>
                        )}
                      </form>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      <div className="shrink-0 border-t border-[#22252d] bg-[#111318] px-3.5 py-1.5 text-[11px] text-[#7c8496]">
        Run apps with:{" "}
        <code className="select-text font-mono text-emerald-400">
          akv run -- &lt;command&gt;
        </code>
      </div>

      {addOpen && (
        <AddSecretModal
          onClose={closeAddModal}
          onSaved={(saved) => {
            upsertInState(saved);
            setAddOpen(false);
          }}
        />
      )}
    </section>
  );
}

interface AddSecretModalProps {
  onClose: () => void;
  onSaved: (meta: VaultSecretMeta) => void;
}

function AddSecretModal({ onClose, onSaved }: AddSecretModalProps) {
  const [account, setAccount] = useState("");
  const [service, setService] = useState(DEFAULT_SERVICE);
  const [secret, setSecret] = useState("");
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const accountInputRef = useRef<HTMLInputElement | null>(null);
  const savingRef = useRef(saving);
  savingRef.current = saving;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) {
      return;
    }
    if (!dialog.open) {
      dialog.showModal();
    }
    accountInputRef.current?.focus();

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Tab" || !dialogRef.current) {
        return;
      }
      const focusable = Array.from(
        dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      if (event.shiftKey) {
        if (
          !(active instanceof Node) ||
          !dialogRef.current.contains(active) ||
          active === first
        ) {
          event.preventDefault();
          last.focus();
        }
      } else if (
        !(active instanceof Node) ||
        !dialogRef.current.contains(active) ||
        active === last
      ) {
        event.preventDefault();
        first.focus();
      }
    };
    dialog.addEventListener("keydown", handleKeyDown);
    return () => {
      dialog.removeEventListener("keydown", handleKeyDown);
      if (dialog.open) {
        dialog.close();
      }
    };
  }, [onClose]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedAccount = account.trim();
    const trimmedService = service.trim();
    const secretPayload = secret;
    if (trimmedAccount.length === 0 || trimmedService.length === 0) {
      setError("Both service and account are required.");
      return;
    }
    if (secretPayload.trim().length === 0) {
      setError("Secret value cannot be empty.");
      return;
    }

    // Clear submitted secret from component state before awaiting IPC.
    setSecret("");
    setSaving(true);
    setError(null);
    try {
      const saved = await invoke<VaultSecretMeta>("upsert_vault_secret", {
        service: trimmedService,
        account: trimmedAccount,
        secret: secretPayload,
        description: description.trim() || null,
      });
      onSaved(saved);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  const previewService = service.trim() || DEFAULT_SERVICE;
  const previewAccount = account.trim() || "<account>";

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby="add-secret-modal-title"
      onCancel={(event) => {
        event.preventDefault();
        if (!savingRef.current) {
          onClose();
        }
      }}
      onClick={(event) => {
        if (event.target === dialogRef.current && !savingRef.current) {
          onClose();
        }
      }}
      className="m-auto w-[calc(100%-2rem)] max-w-md overflow-hidden rounded-lg border border-[#242833] bg-[#14161a] p-0 text-[#eceef2] shadow-2xl backdrop:bg-black/65"
    >
      <div>
        <header className="flex items-center justify-between border-b border-[#22252d] px-4 py-3">
          <div>
            <h3
              id="add-secret-modal-title"
              className="text-[13px] font-semibold text-[#f3f4f6]"
            >
              Add Secret
            </h3>
            <p className="mt-0.5 text-[11px] text-[#7c8496]">
              Written straight to the OS keyring; never saved to SQLite.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            aria-label="Close add secret dialog"
            className="flex h-7 w-7 items-center justify-center rounded-md border border-[#2a2f3d] bg-[#0e0f12] text-[#8b92a1] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6] disabled:opacity-50"
          >
            <ClearIcon />
          </button>
        </header>

        <form
          onSubmit={(event) => void handleSubmit(event)}
          className="space-y-3 p-4"
        >
          <div className="space-y-1">
            <label
              htmlFor="vault-account"
              className="block text-[11.5px] font-medium text-[#c7cdd8]"
            >
              Account
            </label>
            <input
              ref={accountInputRef}
              id="vault-account"
              type="text"
              required
              spellCheck={false}
              value={account}
              onChange={(event) => setAccount(event.target.value)}
              placeholder="OPENAI_API_KEY"
              className="h-8 w-full select-text rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 font-mono text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1">
            <label
              htmlFor="vault-service"
              className="block text-[11.5px] font-medium text-[#c7cdd8]"
            >
              Service
            </label>
            <input
              id="vault-service"
              type="text"
              required
              spellCheck={false}
              value={service}
              onChange={(event) => setService(event.target.value)}
              placeholder={DEFAULT_SERVICE}
              className="h-8 w-full select-text rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 font-mono text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1">
            <label
              htmlFor="vault-secret"
              className="block text-[11.5px] font-medium text-[#c7cdd8]"
            >
              Secret value
            </label>
            <input
              id="vault-secret"
              type="password"
              required
              autoComplete="new-password"
              spellCheck={false}
              value={secret}
              onChange={(event) => setSecret(event.target.value)}
              placeholder="Enter secret value"
              className="h-8 w-full select-text rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 font-mono text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1">
            <label
              htmlFor="vault-description"
              className="block text-[11.5px] font-medium text-[#c7cdd8]"
            >
              Description{" "}
              <span className="font-normal text-[#666d7d]">(optional)</span>
            </label>
            <input
              id="vault-description"
              type="text"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder="e.g. Local dev OpenAI key"
              className="h-8 w-full select-text rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-2.5 text-[12px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="rounded-md border border-[#242833] bg-[#0e0f12] px-2.5 py-2 text-[11px] text-[#7c8496]">
            Reference:{" "}
            <code className="select-text break-all font-mono text-emerald-400">
              {keyringUri(previewService, previewAccount)}
            </code>
          </div>

          {error && (
            <p
              role="alert"
              className="rounded-md border border-red-500/35 bg-red-500/[0.08] px-2.5 py-2 text-[11.5px] text-red-300"
            >
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={saving}
              className="h-8 rounded-md border border-[#2a2f3d] bg-[#0e0f12] px-3 text-[12px] font-medium text-[#c7cdd8] transition-colors hover:border-[#3b4254] hover:text-[#f3f4f6] disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="h-8 rounded-md bg-[#10b981] px-3.5 text-[12px] font-semibold text-[#06130e] transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-[#242833] disabled:text-[#5c6373]"
            >
              {saving ? "Saving…" : "Save Secret"}
            </button>
          </div>
        </form>
      </div>
    </dialog>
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
      className="h-3.5 w-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
    >
      <path d="m4.5 4.5 7 7M11.5 4.5l-7 7" />
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3.5 w-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
    >
      <path d="M8 3.2v9.6M3.2 8h9.6" />
    </svg>
  );
}

function KeyIcon() {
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
      <circle cx="8" cy="14" r="4" />
      <path d="M11 11 19 3" />
      <path d="m16 6 2 2" />
      <path d="m19 3 2 2" />
    </svg>
  );
}
