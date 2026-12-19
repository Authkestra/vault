import { useEffect, useState, type FormEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import { errorMessage } from "../lib/utils";

interface ScopeSelectorProps {
  isScanning: boolean;
  onScan: (roots: string[]) => void;
}

/**
 * Pick the folders the scanner is allowed to inspect.
 *
 * Default roots come from the backend and are selected on mount; users can
 * toggle them off or add custom directories before starting a scan.
 */
export default function ScopeSelector({ isScanning, onScan }: ScopeSelectorProps) {
  const [roots, setRoots] = useState<string[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [customPath, setCustomPath] = useState("");
  const [isLoadingRoots, setIsLoadingRoots] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    invoke<string[]>("get_default_scan_roots")
      .then((defaults) => {
        if (cancelled) {
          return;
        }
        setRoots(defaults);
        setSelected(new Set(defaults));
      })
      .catch((cause) => {
        if (cancelled) {
          return;
        }
        setError(`Could not load default folders: ${errorMessage(cause)}`);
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

  const selectedRoots = roots.filter((root) => selected.has(root));
  const canScan = !isScanning && selectedRoots.length > 0;

  function toggleRoot(root: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(root)) {
        next.delete(root);
      } else {
        next.add(root);
      }
      return next;
    });
  }

  function addPath(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const path = customPath.trim();
    if (path.length === 0) {
      return;
    }

    setRoots((current) => (current.includes(path) ? current : [...current, path]));
    setSelected((current) => new Set(current).add(path));
    setCustomPath("");
  }

  return (
    <section className="rounded-2xl border border-neutral-800 bg-neutral-900/60 p-5 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-neutral-100">Scan scope</h2>
          <p className="mt-1 text-xs text-neutral-400">
            Pick the folders to inspect. Hidden files such as{" "}
            <code className="rounded bg-neutral-950 px-1 py-0.5 font-mono text-[11px] text-neutral-300">
              .env
            </code>{" "}
            and{" "}
            <code className="rounded bg-neutral-950 px-1 py-0.5 font-mono text-[11px] text-neutral-300">
              .claude
            </code>{" "}
            are included.
          </p>
        </div>
        <span className="rounded-full border border-neutral-800 bg-neutral-950 px-2.5 py-1 text-[11px] font-medium text-neutral-400">
          {selectedRoots.length} selected
        </span>
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        {isLoadingRoots ? (
          <span className="text-xs text-neutral-500">Detecting common folders…</span>
        ) : roots.length === 0 ? (
          <span className="text-xs text-neutral-500">
            No default folders found — add one below.
          </span>
        ) : (
          roots.map((root) => {
            const active = selected.has(root);
            return (
              <button
                key={root}
                type="button"
                aria-pressed={active}
                onClick={() => toggleRoot(root)}
                title={root}
                className={[
                  "flex max-w-full items-center gap-2 rounded-full border px-3 py-1.5 font-mono text-xs transition-colors",
                  active
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-neutral-700 bg-neutral-950 text-neutral-400 hover:border-neutral-600 hover:text-neutral-200",
                ].join(" ")}
              >
                <span
                  className={[
                    "flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border",
                    active
                      ? "border-emerald-400 bg-emerald-400 text-neutral-950"
                      : "border-neutral-600",
                  ].join(" ")}
                >
                  {active && (
                    <svg viewBox="0 0 12 12" aria-hidden="true" className="h-2.5 w-2.5">
                      <path
                        d="M2.5 6.2 4.8 8.5 9.5 3.8"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.8"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  )}
                </span>
                <span className="truncate">{root}</span>
              </button>
            );
          })
        )}
      </div>

      <form onSubmit={addPath} className="mt-4 flex flex-col gap-2 sm:flex-row">
        <label htmlFor="custom-root" className="sr-only">
          Custom folder path
        </label>
        <input
          id="custom-root"
          value={customPath}
          onChange={(event) => setCustomPath(event.target.value)}
          placeholder="/tmp/test-workspace"
          spellCheck={false}
          autoComplete="off"
          className="min-w-0 flex-1 rounded-lg border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-200 placeholder:text-neutral-600 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
        />
        <button
          type="submit"
          disabled={customPath.trim().length === 0}
          className="rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs font-medium text-neutral-200 transition-colors hover:border-neutral-600 hover:bg-neutral-700 disabled:cursor-not-allowed disabled:opacity-40"
        >
          Add Path
        </button>
      </form>

      {error && (
        <p className="mt-3 break-words text-xs text-red-400" role="alert">
          {error}
        </p>
      )}

      <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-neutral-800 pt-4">
        <p className="text-xs text-neutral-500">
          Nothing leaves your machine. Only masked previews are shown.
        </p>
        <button
          type="button"
          disabled={!canScan}
          onClick={() => onScan(selectedRoots)}
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-neutral-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-neutral-700 disabled:text-neutral-400"
        >
          {isScanning ? (
            <>
              <svg
                viewBox="0 0 24 24"
                aria-hidden="true"
                className="h-4 w-4 animate-spin"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.5"
              >
                <path d="M21 12a9 9 0 1 1-6.2-8.56" strokeLinecap="round" />
              </svg>
              Scanning…
            </>
          ) : (
            <>
              <svg
                viewBox="0 0 24 24"
                aria-hidden="true"
                className="h-4 w-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
              >
                <circle cx="11" cy="11" r="6.5" />
                <path d="m16 16 4.5 4.5" strokeLinecap="round" />
              </svg>
              Scan Now
            </>
          )}
        </button>
      </div>
    </section>
  );
}
