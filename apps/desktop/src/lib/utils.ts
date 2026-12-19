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
