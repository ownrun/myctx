export interface DiffLine {
  kind: 'context' | 'add' | 'del';
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export type DiffRenderItem =
  | { kind: 'line'; line: DiffLine }
  | { kind: 'collapsed'; id: number; lines: DiffLine[] };

export interface LineDiffResult {
  tooLarge: boolean;
  fallbackUsed: boolean;
  added: number;
  removed: number;
  items: DiffRenderItem[];
}

export interface MetadataChange {
  field: string;
  before: string;
  after: string;
}

export interface VersionMetadataLike {
  title: string;
  space: string;
  tags: string[];
  starts_on: string | null;
  ends_on: string | null;
  archived_at: string | null;
}

export const MAX_DIFF_LINES = 1500;
const MAX_MYERS_D = 800;
const COLLAPSE_MIN_RUN = 7;
const CONTEXT_KEEP = 2;

function splitLines(text: string): string[] {
  if (!text) return [];
  return text.replace(/\r\n?/g, '\n').split('\n');
}

function getInt(arr: Int32Array, index: number): number {
  return arr[index] ?? 0;
}

function myersDiff(
  a: string[],
  b: string[],
  maxD: number,
): Array<'eq' | 'add' | 'del'> | null {
  const n = a.length;
  const m = b.length;
  const limit = Math.min(n + m, maxD);
  const offset = limit;
  const size = 2 * limit + 1;
  let v = new Int32Array(size);
  const trace: Int32Array[] = [];

  for (let d = 0; d <= limit; d++) {
    trace.push(v.slice());
    const next = v.slice();
    for (let k = -d; k <= d; k += 2) {
      let x: number;
      if (k === -d || (k !== d && getInt(v, k - 1 + offset) < getInt(v, k + 1 + offset))) {
        x = getInt(v, k + 1 + offset);
      } else {
        x = getInt(v, k - 1 + offset) + 1;
      }
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      next[k + offset] = x;
      if (x >= n && y >= m) {
        // Backtrack
        const ops: Array<'eq' | 'add' | 'del'> = [];
        let bx = n;
        let by = m;
        for (let step = d; step > 0; step--) {
          const prevV = trace[step];
          if (!prevV) break;
          const curK = bx - by;
          let prevK: number;
          if (
            curK === -step ||
            (curK !== step &&
              getInt(prevV, curK - 1 + offset) < getInt(prevV, curK + 1 + offset))
          ) {
            prevK = curK + 1;
          } else {
            prevK = curK - 1;
          }
          const prevX = getInt(prevV, prevK + offset);
          const prevY = prevX - prevK;

          while (bx > prevX && by > prevY) {
            ops.push('eq');
            bx--;
            by--;
          }
          if (bx === prevX) {
            ops.push('add');
          } else {
            ops.push('del');
          }
          bx = prevX;
          by = prevY;
        }
        while (bx > 0 && by > 0) {
          ops.push('eq');
          bx--;
          by--;
        }
        ops.reverse();
        return ops;
      }
    }
    v = next;
  }

  return null;
}

function collapseUnchanged(lines: DiffLine[]): DiffRenderItem[] {
  const out: DiffRenderItem[] = [];
  let collapseId = 0;
  let i = 0;
  const total = lines.length;

  while (i < total) {
    const curLine = lines[i];
    if (!curLine) break;
    if (curLine.kind !== 'context') {
      out.push({ kind: 'line', line: curLine });
      i++;
      continue;
    }

    const runStart = i;
    while (i < total && lines[i]?.kind === 'context') i++;
    const runEnd = i;
    const runLen = runEnd - runStart;

    if (runLen < COLLAPSE_MIN_RUN) {
      for (let j = runStart; j < runEnd; j++) {
        const line = lines[j];
        if (line) out.push({ kind: 'line', line });
      }
      continue;
    }

    const atStart = runStart === 0;
    const atEnd = runEnd === total;
    const headKeep = atStart ? 0 : CONTEXT_KEEP;
    const tailKeep = atEnd ? 0 : CONTEXT_KEEP;
    const hiddenStart = runStart + headKeep;
    const hiddenEnd = runEnd - tailKeep;

    if (hiddenEnd - hiddenStart < 3) {
      for (let j = runStart; j < runEnd; j++) {
        const line = lines[j];
        if (line) out.push({ kind: 'line', line });
      }
      continue;
    }

    for (let j = runStart; j < hiddenStart; j++) {
      const line = lines[j];
      if (line) out.push({ kind: 'line', line });
    }
    out.push({
      kind: 'collapsed',
      id: collapseId++,
      lines: lines.slice(hiddenStart, hiddenEnd),
    });
    for (let j = hiddenEnd; j < runEnd; j++) {
      const line = lines[j];
      if (line) out.push({ kind: 'line', line });
    }
  }

  return out;
}

export function computeLineDiff(oldText: string, newText: string): LineDiffResult {
  const oldLines = splitLines(oldText);
  const newLines = splitLines(newText);

  if (oldLines.length > MAX_DIFF_LINES || newLines.length > MAX_DIFF_LINES) {
    return {
      tooLarge: true,
      fallbackUsed: false,
      added: 0,
      removed: 0,
      items: [],
    };
  }

  // Trim identical prefix & suffix in O(N)
  let prefix = 0;
  const minLen = Math.min(oldLines.length, newLines.length);
  while (prefix < minLen && oldLines[prefix] === newLines[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const midOld = oldLines.slice(prefix, oldLines.length - suffix);
  const midNew = newLines.slice(prefix, newLines.length - suffix);

  const lines: DiffLine[] = [];
  let added = 0;
  let removed = 0;
  let fallbackUsed = false;

  for (let i = 0; i < prefix; i++) {
    lines.push({
      kind: 'context',
      oldLine: i + 1,
      newLine: i + 1,
      text: oldLines[i] ?? '',
    });
  }

  let oi = prefix;
  let ni = prefix;

  if (midOld.length > 0 || midNew.length > 0) {
    const ops = myersDiff(midOld, midNew, MAX_MYERS_D);
    if (ops) {
      for (const op of ops) {
        if (op === 'eq') {
          lines.push({
            kind: 'context',
            oldLine: oi + 1,
            newLine: ni + 1,
            text: oldLines[oi] ?? '',
          });
          oi++;
          ni++;
        } else if (op === 'del') {
          lines.push({
            kind: 'del',
            oldLine: oi + 1,
            newLine: null,
            text: oldLines[oi] ?? '',
          });
          oi++;
          removed++;
        } else {
          lines.push({
            kind: 'add',
            oldLine: null,
            newLine: ni + 1,
            text: newLines[ni] ?? '',
          });
          ni++;
          added++;
        }
      }
    } else {
      fallbackUsed = true;
      for (let i = 0; i < midOld.length; i++) {
        lines.push({
          kind: 'del',
          oldLine: oi + 1,
          newLine: null,
          text: midOld[i] ?? '',
        });
        oi++;
        removed++;
      }
      for (let i = 0; i < midNew.length; i++) {
        lines.push({
          kind: 'add',
          oldLine: null,
          newLine: ni + 1,
          text: midNew[i] ?? '',
        });
        ni++;
        added++;
      }
    }
  }

  for (let i = 0; i < suffix; i++) {
    lines.push({
      kind: 'context',
      oldLine: oi + 1,
      newLine: ni + 1,
      text: oldLines[oi] ?? '',
    });
    oi++;
    ni++;
  }

  return {
    tooLarge: false,
    fallbackUsed,
    added,
    removed,
    items: collapseUnchanged(lines),
  };
}

export function computeMetadataDiff(
  older: VersionMetadataLike,
  newer: VersionMetadataLike,
): MetadataChange[] {
  const changes: MetadataChange[] = [];
  if (older.title !== newer.title) {
    changes.push({ field: 'Title', before: older.title, after: newer.title });
  }
  if (older.space !== newer.space) {
    changes.push({ field: 'Space', before: older.space, after: newer.space });
  }
  const oldTags = [...older.tags].sort().join(', ');
  const newTags = [...newer.tags].sort().join(', ');
  if (oldTags !== newTags) {
    changes.push({
      field: 'Tags',
      before: older.tags.length > 0 ? older.tags.map((t) => `#${t}`).join(' ') : '\u2014',
      after: newer.tags.length > 0 ? newer.tags.map((t) => `#${t}`).join(' ') : '\u2014',
    });
  }
  if ((older.starts_on ?? '') !== (newer.starts_on ?? '')) {
    changes.push({
      field: 'Starts',
      before: older.starts_on ?? '\u2014',
      after: newer.starts_on ?? '\u2014',
    });
  }
  if ((older.ends_on ?? '') !== (newer.ends_on ?? '')) {
    changes.push({
      field: 'Ends',
      before: older.ends_on ?? '\u2014',
      after: newer.ends_on ?? '\u2014',
    });
  }
  const oldArch = older.archived_at ? 'Archived' : 'Active';
  const newArch = newer.archived_at ? 'Archived' : 'Active';
  if (oldArch !== newArch) {
    changes.push({ field: 'Status', before: oldArch, after: newArch });
  }
  return changes;
}
