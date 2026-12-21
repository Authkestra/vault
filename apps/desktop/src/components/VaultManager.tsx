import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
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
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/**
 * Secret & Env Manager backed by the OS keyring.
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
        ...current.filter((item) => entryKey(item.service, item.account) !== key),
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

  function startRotate(key: string) {
    setConfirmDeleteKey(null);
    setRotateError(null);
    setRotateSecret("");
    activeRotateKeyRef.current = key;
    rotateRequestIdRef.current += 1;
    setRotatingKey(key);
  }

  function cancelRotate() {
    activeRotateKeyRef.current = null;
    rotateRequestIdRef.current += 1;
    setRotatingKey(null);
    setRotateSecret("");
    setRotateError(null);
  }

  async function submitRotate(event: FormEvent<HTMLFormElement>, entry: VaultSecretMeta) {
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
    <div className="space-y-4">
      <section className="overflow-hidden rounded-2xl border border-neutral-800 bg-neutral-900/60">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-neutral-800 px-5 py-4">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-neutral-100">Vault</h2>
              <span className="rounded-full border border-neutral-800 bg-neutral-950 px-2 py-0.5 text-[10px] font-medium tabular-nums text-neutral-400">
                {secrets.length}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-neutral-400">
              Secret values are stored exclusively in the OS keyring. This list
              contains metadata only.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadSecrets()}
              disabled={isLoading}
              className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isLoading ? "Loading…" : "Refresh"}
            </button>
            <button
              ref={headerAddButtonRef}
              type="button"
              onClick={(event) => openAddModal(event.currentTarget)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/20"
            >
              <PlusIcon />
              Add Secret
            </button>
          </div>
        </header>

        {error && (
          <div
            role="alert"
            className="mx-4 mt-3 flex items-start justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300"
          >
            <p className="break-words">{error}</p>
            <button
              type="button"
              onClick={() => setError(null)}
              className="shrink-0 rounded px-2 py-0.5 text-red-200 transition-colors hover:bg-red-500/20"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="space-y-2 p-4">
          {isLoading && secrets.length === 0 ? (
            <div className="py-12 text-center text-xs text-neutral-500">
              Loading keyring metadata…
            </div>
          ) : secrets.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
              <div className="flex h-11 w-11 items-center justify-center rounded-full border border-neutral-800 bg-neutral-900 text-neutral-500">
                <KeyIcon />
              </div>
              <h3 className="mt-3 text-sm font-medium text-neutral-200">
                No secrets stored yet
              </h3>
              <p className="mt-1 max-w-sm text-xs text-neutral-500">
                Add a secret directly to the OS keyring or migrate a finding
                from the Scanner tab.
              </p>
              <button
                type="button"
                onClick={(event) => openAddModal(event.currentTarget)}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/20"
              >
                <PlusIcon />
                Add Secret
              </button>
            </div>
          ) : (
            secrets.map((entry) => {
              const key = entryKey(entry.service, entry.account);
              const uri = keyringUri(entry.service, entry.account);
              const isCopied = copiedKey === key;
              const isRotating = rotatingKey === key;
              const isRotateBusy = pendingRotateKeys.has(key);
              const isConfirmingDelete = confirmDeleteKey === key;
              const isDeleting = pendingDeleteKeys.has(key);

              return (
                <article
                  key={key}
                  className="rounded-xl border border-neutral-800 bg-neutral-950/70 p-4 transition-colors hover:border-neutral-700"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-mono text-sm font-semibold text-neutral-100">
                          {entry.account}
                        </span>
                        <span className="rounded-full border border-neutral-700 bg-neutral-900 px-2 py-0.5 font-mono text-[10px] font-medium text-neutral-400">
                          {entry.service}
                        </span>
                        <span
                          className="text-[11px] text-neutral-500"
                          title={entry.updated_at}
                        >
                          Updated {formatUpdatedAt(entry.updated_at)}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex max-w-full items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/5 px-2.5 py-1">
                          <code className="break-all font-mono text-[11px] text-emerald-300">
                            {uri}
                          </code>
                          <button
                            type="button"
                            onClick={() => void handleCopy(entry)}
                            aria-label={`Copy ${uri}`}
                            className="shrink-0 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-medium text-emerald-200 transition-colors hover:bg-emerald-500/20"
                          >
                            {isCopied ? "Copied" : "Copy"}
                          </button>
                        </span>
                      </div>

                      {(entry.description || entry.source_file) && (
                        <div className="space-y-1 text-xs">
                          {entry.description && (
                            <p className="text-neutral-300">{entry.description}</p>
                          )}
                          {entry.source_file && (
                            <p
                              className="break-all font-mono text-[11px] text-neutral-500"
                              title={entry.source_file}
                            >
                              Source: {entry.source_file}
                            </p>
                          )}
                        </div>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        onClick={() => (isRotating ? cancelRotate() : startRotate(key))}
                        disabled={isDeleting}
                        className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isRotating ? "Close" : "Rotate"}
                      </button>

                      {isConfirmingDelete ? (
                        <div className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-red-500/10 px-2 py-1">
                          <span className="text-[11px] text-red-200">Delete?</span>
                          <button
                            type="button"
                            onClick={() => void handleDelete(entry)}
                            disabled={isDeleting}
                            className="rounded bg-red-500/80 px-2 py-0.5 text-[11px] font-semibold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            {isDeleting ? "Removing…" : "Confirm"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteKey(null)}
                            disabled={isDeleting}
                            className="rounded px-1.5 py-0.5 text-[11px] text-red-200 transition-colors hover:bg-red-500/20"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            cancelRotate();
                            setConfirmDeleteKey(key);
                          }}
                          disabled={isDeleting || isRotateBusy}
                          className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-300 transition-colors hover:border-red-400/50 hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </div>

                  {isRotating && (
                    <form
                      onSubmit={(event) => void submitRotate(event, entry)}
                      className="mt-3 space-y-2 rounded-lg border border-neutral-800 bg-neutral-900/70 p-3"
                    >
                      <label className="block text-[11px] font-medium text-neutral-400">
                        New secret value for{" "}
                        <span className="font-mono text-neutral-200">{uri}</span>
                      </label>
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="password"
                          autoComplete="new-password"
                          spellCheck={false}
                          autoFocus
                          value={rotateSecret}
                          onChange={(event) => setRotateSecret(event.target.value)}
                          placeholder="Paste new secret value"
                          className="min-w-[200px] flex-1 rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-1.5 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none"
                        />
                        <button
                          type="submit"
                          disabled={isRotateBusy || rotateSecret.trim().length === 0}
                          className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {isRotateBusy ? "Saving…" : "Save"}
                        </button>
                        <button
                          type="button"
                          onClick={cancelRotate}
                          disabled={isRotateBusy}
                          className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100"
                        >
                          Cancel
                        </button>
                      </div>
                      {rotateError && (
                        <p role="alert" className="text-xs text-red-300">
                          {rotateError}
                        </p>
                      )}
                    </form>
                  )}
                </article>
              );
            })
          )}
        </div>
      </section>

      <div className="rounded-xl border border-neutral-800/80 bg-neutral-900/40 px-4 py-2.5 text-center text-xs text-neutral-400">
        Run apps with:{" "}
        <code className="rounded bg-neutral-950 px-1.5 py-0.5 font-mono text-[11px] text-emerald-300">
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
    </div>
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
      className="m-auto w-[calc(100%-2rem)] max-w-md overflow-hidden rounded-2xl border border-neutral-800 bg-neutral-900 p-0 text-neutral-100 shadow-2xl backdrop:bg-black/65 backdrop:backdrop-blur-sm"
    >
      <div>
        <header className="flex items-center justify-between border-b border-neutral-800 px-5 py-4">
          <div>
            <h3
              id="add-secret-modal-title"
              className="text-sm font-semibold text-neutral-100"
            >
              Add Secret
            </h3>
            <p className="mt-0.5 text-[11px] text-neutral-400">
              Written straight to the OS keyring; never saved to SQLite.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={saving}
            aria-label="Close add secret dialog"
            className="rounded-lg border border-neutral-700 bg-neutral-900 p-1.5 text-neutral-400 transition-colors hover:border-neutral-600 hover:text-neutral-100 disabled:opacity-50"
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

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-4 p-5">
          <div className="space-y-1.5">
            <label
              htmlFor="vault-account"
              className="block text-xs font-medium text-neutral-300"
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
              className="w-full rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="vault-service"
              className="block text-xs font-medium text-neutral-300"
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
              className="w-full rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="vault-secret"
              className="block text-xs font-medium text-neutral-300"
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
              className="w-full rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="vault-description"
              className="block text-xs font-medium text-neutral-300"
            >
              Description{" "}
              <span className="font-normal text-neutral-500">(optional)</span>
            </label>
            <input
              id="vault-description"
              type="text"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              placeholder="e.g. Local dev OpenAI key"
              className="w-full rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none"
            />
          </div>

          <div className="rounded-lg border border-neutral-800 bg-neutral-950/70 px-3 py-2 text-[11px] text-neutral-400">
            Reference:{" "}
            <code className="break-all font-mono text-emerald-300">
              {keyringUri(previewService, previewAccount)}
            </code>
          </div>

          {error && (
            <p
              role="alert"
              className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300"
            >
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              disabled={saving}
              className="rounded-lg border border-neutral-700 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:text-neutral-100 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {saving ? "Saving…" : "Save Secret"}
            </button>
          </div>
        </form>
      </div>
    </dialog>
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
      strokeWidth="1.8"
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
      className="h-5 w-5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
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
