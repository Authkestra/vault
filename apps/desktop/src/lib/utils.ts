/** Small, dependency-free helpers shared by the dashboard components. */

/** Turn an unknown IPC rejection into a readable message without logging it. */
export function errorMessage(error: unknown): string {
  if (typeof error === "string") {
    return error;
  }
  if (error instanceof Error) {
    return error.message;
  }
  try {
    return JSON.stringify(error);
  } catch {
    return "Unknown error";
  }
}

/** Last segment of a Unix or Windows path. */
export function fileName(path: string): string {
  const trimmed = path.replace(/[\\/]+$/, "");
  const separator = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
  return separator === -1 ? trimmed : trimmed.slice(separator + 1);
}

/** Parent directory of a Unix or Windows path, or `.` when there is none. */
export function parentDirectory(path: string): string {
  const trimmed = path.replace(/[\\/]+$/, "");
  const separator = Math.max(trimmed.lastIndexOf("/"), trimmed.lastIndexOf("\\"));
  if (separator === -1) {
    return ".";
  }
  if (separator === 0) {
    return trimmed.slice(0, 1);
  }
  // Keep the separator on Windows drive roots (`C:\`).
  if (separator === 2 && /^[A-Za-z]:$/.test(trimmed.slice(0, 2))) {
    return trimmed.slice(0, 3);
  }
  return trimmed.slice(0, separator);
}

/** Join path segments with the separator style of the base path. */
export function joinPath(base: string, ...segments: string[]): string {
  const separator = base.includes("\\") && !base.includes("/") ? "\\" : "/";
  let joined = base.replace(/[\\/]+$/, "");
  for (const segment of segments) {
    const cleaned = segment.replace(/^[\\/]+/, "").replace(/[\\/]+$/, "");
    if (cleaned.length > 0) {
      joined = `${joined}${separator}${cleaned}`;
    }
  }
  return joined;
}

/** `.env*` for environment files, otherwise the bare file name. */
export function gitignorePattern(path: string): string {
  const name = fileName(path);
  return name.startsWith(".env") ? ".env*" : name;
}

/** `Read(...)` rule using grouped globs for common secret locations. */
export function claudeDenyRule(path: string): string {
  const name = fileName(path);
  const lowerName = name.toLowerCase();
  const ancestors = path
    .replace(/[\\/]+$/, "")
    .split(/[\\/]+/)
    .slice(0, -1)
    .map((segment) => segment.toLowerCase());

  if (ancestors.includes(".ssh")) {
    return "Read(~/.ssh/*)";
  }
  if (ancestors.includes(".aws")) {
    return "Read(~/.aws/*)";
  }
  if (lowerName.startsWith(".env")) {
    return "Read(.env*)";
  }
  if (lowerName.endsWith(".pem")) {
    return "Read(**/*.pem)";
  }
  if (lowerName.endsWith(".key")) {
    return "Read(**/*.key)";
  }

  return `Read(${name})`;
}

/** Truncate long identifiers for display; raw secrets never reach the UI. */
export function truncate(value: string, length: number): string {
  return value.length <= length ? value : `${value.slice(0, length)}…`;
}

const KNOWN_HOME_SUBDIRS = new Set([
  ".ssh",
  ".claude",
  ".aws",
  "dev",
  "projects",
  "workspace",
]);

const HIDDEN_HOME_SUBDIRS = new Set([".ssh", ".claude", ".aws"]);

/** Strip trailing path separators (preserving root `/` or Windows drive `C:\`). */
function trimTrailingSeparators(path: string): string {
  if (/^[A-Za-z]:[\\/]+$/.test(path)) {
    return path.slice(0, 3);
  }
  if (/^[\\/]+$/.test(path)) {
    return path.slice(0, 1);
  }
  return path.replace(/[\\/]+$/, "");
}

/** Check whether `fullPath` is equal to `prefix` or nested directly beneath it. */
function isPathWithin(fullPath: string, prefix: string): boolean {
  const normalizedPrefix = trimTrailingSeparators(prefix);
  if (fullPath === normalizedPrefix) {
    return true;
  }
  if (!fullPath.startsWith(normalizedPrefix)) {
    return false;
  }
  const nextChar = fullPath[normalizedPrefix.length];
  return nextChar === "/" || nextChar === "\\";
}

/**
 * Infer the user's home directory from default scan roots returned by the backend
 * (e.g. `/home/alice/.ssh` -> `/home/alice`).
 */
export function inferHomeDir(roots: string[]): string | null {
  for (const root of roots) {
    const trimmed = trimTrailingSeparators(root);
    const leaf = fileName(trimmed).toLowerCase();
    if (!KNOWN_HOME_SUBDIRS.has(leaf)) {
      continue;
    }
    const parent = parentDirectory(trimmed);
    if (parent && parent !== ".") {
      return trimTrailingSeparators(parent);
    }
  }
  return null;
}

/** Replace a leading home directory prefix with `~` when known. */
export function shortenHomePath(path: string, homeDir: string | null): string {
  if (!homeDir) {
    return path;
  }
  const normalizedHome = trimTrailingSeparators(homeDir);
  if (!isPathWithin(path, normalizedHome)) {
    return path;
  }
  return `~${path.slice(normalizedHome.length)}`;
}

/** Expand a leading `~` or `~/` path using the inferred home directory. */
export function expandTildePath(path: string, homeDir: string | null): string {
  const trimmed = path.trim();
  if (!homeDir) {
    return trimmed;
  }
  const normalizedHome = trimTrailingSeparators(homeDir);
  if (trimmed === "~") {
    return normalizedHome;
  }
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return `${normalizedHome}${trimmed.slice(1)}`;
  }
  return trimmed;
}

/**
 * Format a finding's file path concisely for the dense findings list:
 * - Files under `~/.ssh`, `~/.claude`, or `~/.aws` render as `~/.ssh/id_ed25519`.
 * - Files inside a scan root strip the root prefix, keeping the root basename
 *   when the file sits directly at the root level (e.g. `demo-repo/.env`).
 * - Falls back to `shortenHomePath`.
 */
export function relativeFindingPath(
  filePath: string,
  roots: string[],
  homeDir: string | null,
): string {
  if (homeDir) {
    const normalizedHome = trimTrailingSeparators(homeDir);
    if (isPathWithin(filePath, normalizedHome)) {
      const rest = filePath.slice(normalizedHome.length).replace(/^[\\/]+/, "");
      const firstSegment = rest.split(/[\\/]/)[0]?.toLowerCase() ?? "";
      if (HIDDEN_HOME_SUBDIRS.has(firstSegment)) {
        return shortenHomePath(filePath, homeDir);
      }
    }
  }

  let bestRoot: string | null = null;
  for (const root of roots) {
    const normalized = trimTrailingSeparators(root);
    if (
      normalized.length > 0 &&
      isPathWithin(filePath, normalized) &&
      (bestRoot === null || normalized.length > bestRoot.length)
    ) {
      bestRoot = normalized;
    }
  }

  if (bestRoot) {
    const relative = filePath.slice(bestRoot.length).replace(/^[\\/]+/, "");
    if (relative.length === 0) {
      return fileName(bestRoot);
    }
    if (!relative.includes("/") && !relative.includes("\\")) {
      const separator = bestRoot.includes("\\") && !bestRoot.includes("/") ? "\\" : "/";
      return `${fileName(bestRoot)}${separator}${relative}`;
    }
    return relative;
  }

  return shortenHomePath(filePath, homeDir);
}
