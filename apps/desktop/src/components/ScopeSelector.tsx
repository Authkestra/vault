import { useEffect, useRef, useState, type FormEvent } from "react";
import { shortenHomePath } from "../lib/utils";

interface ScopeSelectorProps {
  roots: string[];
  selectedRoots: Set<string>;
  homeDir: string | null;
  isLoading: boolean;
  error: string | null;
  onToggleRoot: (root: string) => void;
  onAddRoot: (rawPath: string) => void;
  onRemoveRoot: (root: string) => void;
}

/**
 * Compact left-sidebar list of configured scan roots.
 *
 * Users can toggle roots on/off, add a custom folder inline with `+`, or
 * remove a root via its hover button.
 */
export default function ScopeSelector({
  roots,
  selectedRoots,
  homeDir,
  isLoading,
  error,
  onToggleRoot,
  onAddRoot,
  onRemoveRoot,
}: ScopeSelectorProps) {
  const [adding, setAdding] = useState(false);
  const [customPath, setCustomPath] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (adding) {
      inputRef.current?.focus();
    }
  }, [adding]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = customPath.trim();
    if (trimmed.length === 0) {
      return;
    }
    onAddRoot(trimmed);
    setCustomPath("");
    setAdding(false);
  }

  function closeInput() {
    setAdding(false);
    setCustomPath("");
  }

  return (
    <section aria-label="Scan scopes" className="flex min-h-0 flex-1 flex-col">
      <div className="flex shrink-0 items-center justify-between px-3 pb-1.5 pt-3">
        <span className="text-[10px] font-semibold uppercase tracking-wider text-[#666d7d]">
          Scopes
        </span>
        <button
          type="button"
          onClick={() => (adding ? closeInput() : setAdding(true))}
          aria-label="Add scan scope"
          aria-expanded={adding}
          title="Add folder"
          className="flex h-5 w-5 items-center justify-center rounded text-[#8b92a1] transition-colors hover:bg-white/[0.06] hover:text-[#eceef2]"
        >
          <PlusIcon />
        </button>
      </div>

      {adding && (
        <form onSubmit={handleSubmit} className="shrink-0 px-2 pb-2">
          <label htmlFor="custom-scope-input" className="sr-only">
            Add folder path
          </label>
          <input
            ref={inputRef}
            id="custom-scope-input"
            type="text"
            value={customPath}
            onChange={(event) => setCustomPath(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                event.stopPropagation();
                closeInput();
              }
            }}
            placeholder="~/Projects or /path"
            spellCheck={false}
            autoComplete="off"
            className="h-7 w-full select-text rounded border border-[#2a2f3d] bg-[#14161a] px-2 font-mono text-[11px] text-[#eceef2] placeholder:text-[#5c6373] focus:border-emerald-500/60 focus:outline-none"
          />
        </form>
      )}

      <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-1.5 pb-2">
        {isLoading ? (
          <p className="px-2 py-1 text-[11px] text-[#5c6373]">Loading…</p>
        ) : roots.length === 0 ? (
          <p className="px-2 py-1 text-[11px] text-[#5c6373]">
            No folders. Click + to add one.
          </p>
        ) : (
          roots.map((root) => {
            const active = selectedRoots.has(root);
            const displayPath = shortenHomePath(root, homeDir);
            return (
              <div
                key={root}
                className="group flex h-7 items-center gap-1 rounded px-1.5 transition-colors hover:bg-white/[0.04]"
              >
                <button
                  type="button"
                  aria-pressed={active}
                  onClick={() => onToggleRoot(root)}
                  title={root}
                  className={[
                    "flex min-w-0 flex-1 items-center gap-2 text-left transition-colors",
                    active
                      ? "text-[#d1d5db]"
                      : "text-[#5c6373] line-through hover:text-[#8b92a1]",
                  ].join(" ")}
                >
                  <span
                    className={[
                      "shrink-0",
                      active ? "text-[#7c8496]" : "text-[#464c5a]",
                    ].join(" ")}
                  >
                    <FolderIcon />
                  </span>
                  <span className="truncate font-mono text-[11.5px]">
                    {displayPath}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => onRemoveRoot(root)}
                  aria-label={`Remove ${displayPath}`}
                  title="Remove folder"
                  className="flex h-5 w-5 shrink-0 items-center justify-center rounded text-[#666d7d] opacity-0 transition-opacity hover:bg-white/[0.08] hover:text-red-300 focus:opacity-100 group-hover:opacity-100"
                >
                  <CloseIcon />
                </button>
              </div>
            );
          })
        )}

        {error && (
          <p
            role="alert"
            className="break-words px-2 pt-1 text-[11px] text-red-400"
          >
            {error}
          </p>
        )}
      </div>
    </section>
  );
}

function FolderIcon() {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className="h-3.5 w-3.5"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M2 4.2A1.2 1.2 0 0 1 3.2 3h2.9l1.3 1.5h5.4A1.2 1.2 0 0 1 14 5.7v6.1a1.2 1.2 0 0 1-1.2 1.2H3.2A1.2 1.2 0 0 1 2 11.8V4.2Z" />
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
      strokeWidth="1.7"
      strokeLinecap="round"
    >
      <path d="M8 3.5v9M3.5 8h9" />
    </svg>
  );
}

function CloseIcon() {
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
