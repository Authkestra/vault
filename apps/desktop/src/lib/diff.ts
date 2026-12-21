/**
 * Lightweight, dependency-free line diffing for the fix preview drawer.
 *
 * Computes a longest-common-subsequence diff over lines and folds the result
 * into unified-diff hunks with a bounded number of context lines.
 */

export type DiffLineType = "context" | "added" | "removed";

export interface DiffLine {
  type: DiffLineType;
  /** 1-based line number in the "before" text, or null for added lines. */
  oldLine: number | null;
  /** 1-based line number in the "after" text, or null for removed lines. */
  newLine: number | null;
  text: string;
}

export type DiffRow =
  | DiffLine
  | { type: "ellipsis"; hiddenLines: number }
  | { type: "hunk"; header: string };

export interface UnifiedDiff {
  /** Renderable rows in display order. Empty when there are no changes. */
  rows: DiffRow[];
  additions: number;
  deletions: number;
  changed: boolean;
}

/** Maximum number of cells in the LCS table before falling back to a full replace. */
const MAX_LCS_CELLS = 4_000_000;

/** Split text into lines, ignoring a single trailing newline and CRLF markers. */
export function splitLines(text: string): string[] {
  if (text.length === 0) {
    return [];
  }
  const lines = text.split(/\r\n|\n|\r/);
  if (lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

/**
 * Build a unified diff between two text snippets.
 *
 * Only changed hunks are included, each surrounded by `contextLines` unchanged
 * lines. Gaps between hunks (and before/after them) are represented by
 * `{ type: "ellipsis" }` rows carrying the number of skipped lines.
 */
export function buildUnifiedDiff(
  before: string,
  after: string,
  contextLines = 3,
  lineOffset = 0,
): UnifiedDiff {
  const safeOffset = Math.max(0, Math.floor(lineOffset));
  const entries = diffEntries(splitLines(before), splitLines(after), safeOffset);

  let additions = 0;
  let deletions = 0;
  for (const entry of entries) {
    if (entry.type === "added") {
      additions += 1;
    } else if (entry.type === "removed") {
      deletions += 1;
    }
  }

  if (additions === 0 && deletions === 0) {
    return { rows: [], additions, deletions, changed: false };
  }

  const context = Math.max(0, Math.floor(contextLines));
  const ranges: Array<{ start: number; end: number }> = [];

  entries.forEach((entry, index) => {
    if (entry.type === "context") {
      return;
    }
    const start = Math.max(0, index - context);
    const end = Math.min(entries.length - 1, index + context);
    const previous = ranges[ranges.length - 1];
    if (previous && start <= previous.end + 1) {
      previous.end = Math.max(previous.end, end);
    } else {
      ranges.push({ start, end });
    }
  });

  const rows: DiffRow[] = [];
  let previousEnd = -1;

  for (const range of ranges) {
    if (range.start > previousEnd + 1) {
      rows.push({
        type: "ellipsis",
        hiddenLines: range.start - (previousEnd + 1),
      });
    }

    const hunkEntries = entries.slice(range.start, range.end + 1);
    rows.push({
      type: "hunk",
      header: formatHunkHeader(entries, range.start, hunkEntries, safeOffset),
    });
    rows.push(...hunkEntries);
    previousEnd = range.end;
  }

  if (previousEnd < entries.length - 1) {
    rows.push({
      type: "ellipsis",
      hiddenLines: entries.length - 1 - previousEnd,
    });
  }

  return { rows, additions, deletions, changed: true };
}

function diffEntries(
  oldLines: string[],
  newLines: string[],
  lineOffset = 0,
): DiffLine[] {
  // Trim the common prefix and suffix so typical single-line edits in large
  // files only build an LCS table for the changed middle section.
  let prefix = 0;
  const sharedLength = Math.min(oldLines.length, newLines.length);
  while (prefix < sharedLength && oldLines[prefix] === newLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] ===
      newLines[newLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const oldMiddle = oldLines.slice(prefix, oldLines.length - suffix);
  const newMiddle = newLines.slice(prefix, newLines.length - suffix);

  const entries: DiffLine[] = [];
  for (let index = 0; index < prefix; index += 1) {
    entries.push({
      type: "context",
      oldLine: lineOffset + index + 1,
      newLine: lineOffset + index + 1,
      text: oldLines[index],
    });
  }

  entries.push(
    ...diffMiddle(
      oldMiddle,
      newMiddle,
      lineOffset + prefix + 1,
      lineOffset + prefix + 1,
    ),
  );

  const suffixOldStart = lineOffset + prefix + oldMiddle.length + 1;
  const suffixNewStart = lineOffset + prefix + newMiddle.length + 1;
  for (let index = 0; index < suffix; index += 1) {
    entries.push({
      type: "context",
      oldLine: suffixOldStart + index,
      newLine: suffixNewStart + index,
      text: oldLines[oldLines.length - suffix + index],
    });
  }

  return entries;
}

function diffMiddle(
  oldLines: string[],
  newLines: string[],
  oldStartLine: number,
  newStartLine: number,
): DiffLine[] {
  const rowCount = oldLines.length;
  const columnCount = newLines.length;

  if (rowCount === 0) {
    return newLines.map((text, index) => ({
      type: "added",
      oldLine: null,
      newLine: newStartLine + index,
      text,
    }));
  }

  if (columnCount === 0) {
    return oldLines.map((text, index) => ({
      type: "removed",
      oldLine: oldStartLine + index,
      newLine: null,
      text,
    }));
  }

  if (rowCount * columnCount > MAX_LCS_CELLS) {
    return [
      ...oldLines.map((text, index) => ({
        type: "removed" as const,
        oldLine: oldStartLine + index,
        newLine: null,
        text,
      })),
      ...newLines.map((text, index) => ({
        type: "added" as const,
        oldLine: null,
        newLine: newStartLine + index,
        text,
      })),
    ];
  }

  // lcs[i][j] is the LCS length of oldLines[i..] and newLines[j..].
  const lcs: Uint32Array[] = Array.from(
    { length: rowCount + 1 },
    () => new Uint32Array(columnCount + 1),
  );
  for (let i = rowCount - 1; i >= 0; i -= 1) {
    const current = lcs[i];
    const next = lcs[i + 1];
    for (let j = columnCount - 1; j >= 0; j -= 1) {
      if (oldLines[i] === newLines[j]) {
        current[j] = next[j + 1] + 1;
      } else {
        current[j] = Math.max(next[j], current[j + 1]);
      }
    }
  }

  const entries: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let oldLine = oldStartLine;
  let newLine = newStartLine;

  while (i < rowCount && j < columnCount) {
    if (oldLines[i] === newLines[j]) {
      entries.push({
        type: "context",
        oldLine,
        newLine,
        text: oldLines[i],
      });
      i += 1;
      j += 1;
      oldLine += 1;
      newLine += 1;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      entries.push({
        type: "removed",
        oldLine,
        newLine: null,
        text: oldLines[i],
      });
      i += 1;
      oldLine += 1;
    } else {
      entries.push({
        type: "added",
        oldLine: null,
        newLine,
        text: newLines[j],
      });
      j += 1;
      newLine += 1;
    }
  }

  while (i < rowCount) {
    entries.push({
      type: "removed",
      oldLine,
      newLine: null,
      text: oldLines[i],
    });
    i += 1;
    oldLine += 1;
  }

  while (j < columnCount) {
    entries.push({
      type: "added",
      oldLine: null,
      newLine,
      text: newLines[j],
    });
    j += 1;
    newLine += 1;
  }

  return entries;
}

function formatHunkHeader(
  entries: DiffLine[],
  startIndex: number,
  hunkEntries: DiffLine[],
  lineOffset = 0,
): string {
  const oldBefore = lineOffset + countLines(entries, 0, startIndex, "old");
  const newBefore = lineOffset + countLines(entries, 0, startIndex, "new");
  const oldLines = hunkEntries.filter((entry) => entry.type !== "added");
  const newLines = hunkEntries.filter((entry) => entry.type !== "removed");
  const oldStart = oldLines.length > 0 ? oldLines[0].oldLine ?? oldBefore : oldBefore;
  const newStart = newLines.length > 0 ? newLines[0].newLine ?? newBefore : newBefore;

  return `@@ -${formatRange(oldStart, oldLines.length)} +${formatRange(newStart, newLines.length)} @@`;
}

function countLines(
  entries: DiffLine[],
  start: number,
  end: number,
  side: "old" | "new",
): number {
  let count = 0;
  for (let index = start; index < end; index += 1) {
    const line = side === "old" ? entries[index].oldLine : entries[index].newLine;
    if (line !== null) {
      count += 1;
    }
  }
  return count;
}

function formatRange(start: number, count: number): string {
  return count === 1 ? `${start}` : `${start},${count}`;
}
