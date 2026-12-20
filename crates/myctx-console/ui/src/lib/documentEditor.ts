import {
  ApiError,
  formatRelativePast,
  type ContentDocumentDetail,
  type ContentDocumentSummary,
  type UpdateContentDocumentRequest,
} from '../types.ts';

export const AUTOSAVE_DELAY_MS = 5000;
export const LOCAL_DRAFT_DEBOUNCE_MS = 300;
export const LOCAL_DRAFT_PREFIX = 'lc_doc_draft:';
export const FULL_BODY_CHUNK_CHARS = 100_000;
export const MAX_DOCUMENT_TAGS = 50;
export const MAX_TAG_CHARS = 64;
export const MAX_TITLE_CHARS = 300;
export const MAX_REASON_CHARS = 500;
const MAX_FULL_BODY_CHUNKS = 32;
const MAX_VERSION_RESTARTS = 3;

export interface DocumentEditDraft {
  title: string;
  body: string;
  tags: string[];
}

export interface StoredLocalDraft extends DocumentEditDraft {
  version: number;
  savedAt: number;
}

export function localDraftKey(itemId: string): string {
  return `${LOCAL_DRAFT_PREFIX}${itemId}`;
}

export function readStoredLocalDraft(
  itemId: string,
  expectedVersion: number,
  storage?: Pick<Storage, 'getItem'> | null,
): StoredLocalDraft | null {
  const store =
    storage !== undefined
      ? storage
      : typeof window !== 'undefined'
        ? window.sessionStorage
        : null;
  if (!store || !itemId) return null;
  try {
    const raw = store.getItem(localDraftKey(itemId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredLocalDraft> | null;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      parsed.version !== expectedVersion ||
      typeof parsed.title !== 'string' ||
      typeof parsed.body !== 'string' ||
      !Array.isArray(parsed.tags) ||
      !parsed.tags.every((t) => typeof t === 'string')
    ) {
      return null;
    }
    return {
      version: parsed.version,
      title: parsed.title,
      body: parsed.body,
      tags: parsed.tags,
      savedAt: typeof parsed.savedAt === 'number' ? parsed.savedAt : Date.now(),
    };
  } catch {
    return null;
  }
}

export function writeStoredLocalDraft(
  itemId: string,
  version: number,
  draft: DocumentEditDraft,
  storage?: Pick<Storage, 'setItem'> | null,
): void {
  const store =
    storage !== undefined
      ? storage
      : typeof window !== 'undefined'
        ? window.sessionStorage
        : null;
  if (!store || !itemId) return;
  try {
    const payload: StoredLocalDraft = {
      version,
      title: draft.title,
      body: draft.body,
      tags: [...draft.tags],
      savedAt: Date.now(),
    };
    store.setItem(localDraftKey(itemId), JSON.stringify(payload));
  } catch {
    // Ignore storage quota or restricted-mode errors.
  }
}

export function clearStoredLocalDraft(
  itemId: string,
  storage?: Pick<Storage, 'removeItem'> | null,
): void {
  const store =
    storage !== undefined
      ? storage
      : typeof window !== 'undefined'
        ? window.sessionStorage
        : null;
  if (!store || !itemId) return;
  try {
    store.removeItem(localDraftKey(itemId));
  } catch {
    // Ignore storage access errors.
  }
}

export function canEditDocument(
  item: Pick<ContentDocumentDetail, 'my_access' | 'archived_at'> | null | undefined,
): boolean {
  if (!item) return false;
  if (item.archived_at !== null) return false;
  return item.my_access === 'owner' || item.my_access === 'write';
}

export function normalizeTag(raw: string): string {
  return raw.trim().replace(/^#+/, '').trim().toLowerCase();
}

export function addTagsFromInput(
  existing: readonly string[],
  rawInput: string,
  maxTags = MAX_DOCUMENT_TAGS,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const tag of existing) {
    const cleaned = normalizeTag(tag);
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  for (const part of rawInput.split(',')) {
    if (out.length >= maxTags) break;
    const cleaned = normalizeTag(part);
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export function removeTag(
  existing: readonly string[],
  target: string,
): string[] {
  const normalizedTarget = normalizeTag(target);
  return existing.filter((t) => normalizeTag(t) !== normalizedTarget);
}

export function areTagsEqual(
  a: readonly string[],
  b: readonly string[],
): boolean {
  const normA = Array.from(new Set(a.map(normalizeTag).filter(Boolean))).sort();
  const normB = Array.from(new Set(b.map(normalizeTag).filter(Boolean))).sort();
  if (normA.length !== normB.length) return false;
  for (let i = 0; i < normA.length; i++) {
    if (normA[i] !== normB[i]) return false;
  }
  return true;
}

export function isDocumentDraftDirty(
  original: DocumentEditDraft,
  draft: DocumentEditDraft,
  pendingTagInput = '',
): boolean {
  if (draft.title.trim() !== original.title.trim()) return true;
  if (draft.body !== original.body) return true;
  const effectiveTags = pendingTagInput.trim()
    ? addTagsFromInput(draft.tags, pendingTagInput)
    : draft.tags;
  return !areTagsEqual(original.tags, effectiveTags);
}

function summarizeBodyChange(oldBody: string, newBody: string): string {
  if (newBody === '') return 'Cleared body';
  const oldLines = oldBody ? oldBody.replace(/\r\n/g, '\n').split('\n') : [];
  const newLines = newBody.replace(/\r\n/g, '\n').split('\n');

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

  const removedCount = oldLines.length - prefix - suffix;
  const addedSlice = newLines.slice(prefix, newLines.length - suffix);
  const addedCount = addedSlice.length;

  // Look for a newly added Markdown heading in the changed slice.
  const oldHeadings = new Set(
    oldLines
      .map((l) => /^#{1,6}\s+(.+?)\s*$/.exec(l)?.[1]?.trim() ?? '')
      .filter(Boolean),
  );
  let newHeading = '';
  for (const line of addedSlice) {
    const m = /^#{1,6}\s+(.+?)\s*$/.exec(line);
    const heading = m?.[1]?.trim() ?? '';
    if (heading && !oldHeadings.has(heading)) {
      newHeading = heading.length > 48 ? `${heading.slice(0, 45).trimEnd()}...` : heading;
      break;
    }
  }

  let delta = '';
  if (addedCount > 0 && removedCount > 0) {
    delta = `+${addedCount}, -${removedCount} lines`;
  } else if (addedCount > 0) {
    delta = `+${addedCount} ${addedCount === 1 ? 'line' : 'lines'}`;
  } else if (removedCount > 0) {
    delta = `-${removedCount} ${removedCount === 1 ? 'line' : 'lines'}`;
  }

  const details: string[] = [];
  if (delta) details.push(delta);
  if (newHeading) details.push(`added "${newHeading}"`);
  return details.length > 0 ? `Updated body (${details.join('; ')})` : 'Updated body';
}

export function buildAutoEditReason(
  original: DocumentEditDraft,
  draft: DocumentEditDraft,
  pendingTagInput = '',
): string {
  const effectiveTags = pendingTagInput.trim()
    ? addTagsFromInput(draft.tags, pendingTagInput)
    : addTagsFromInput(draft.tags, '');
  const trimmedTitle = draft.title.trim();
  const titleChanged = trimmedTitle !== original.title.trim();
  const bodyChanged = draft.body !== original.body;
  const tagsChanged = !areTagsEqual(original.tags, effectiveTags);

  const parts: string[] = [];
  if (titleChanged) parts.push('title');
  if (bodyChanged) parts.push('body');
  if (tagsChanged) parts.push('tags');

  if (parts.length === 0) return 'Edited in web console';

  if (parts.length === 1 && titleChanged) {
    const cleanTitle = trimmedTitle.replace(/[\r\n\t]+/g, ' ').trim();
    if (cleanTitle) {
      const clipped =
        cleanTitle.length > 60 ? `${cleanTitle.slice(0, 57).trimEnd()}...` : cleanTitle;
      return `Renamed to "${clipped}"`;
    }
    return 'Updated title';
  }

  if (parts.length === 1 && tagsChanged) {
    const origSet = new Set(original.tags.map(normalizeTag).filter(Boolean));
    const nextSet = new Set(effectiveTags);
    const added = effectiveTags.filter((t) => !origSet.has(t));
    const removed = Array.from(origSet)
      .filter((t) => !nextSet.has(t))
      .sort();
    const changes = [
      ...added.map((t) => `+${t}`),
      ...removed.map((t) => `-${t}`),
    ];
    if (changes.length > 0 && changes.length <= 4) {
      const detail = `Updated tags (${changes.join(', ')})`;
      if (detail.length <= MAX_REASON_CHARS) return detail;
    }
    return 'Updated tags';
  }

  if (parts.length === 1 && bodyChanged) {
    const summary = summarizeBodyChange(original.body, draft.body);
    return summary.length <= MAX_REASON_CHARS
      ? summary
      : summary.slice(0, MAX_REASON_CHARS);
  }

  const label =
    parts.length === 2
      ? `Updated ${parts[0]} and ${parts[1]}`
      : `Updated ${parts[0]}, ${parts[1]}, and ${parts[2]}`;
  return label.length <= MAX_REASON_CHARS ? label : label.slice(0, MAX_REASON_CHARS);
}

export function buildUpdatePayload(
  original: DocumentEditDraft,
  draft: DocumentEditDraft,
  expectedVersion: number,
  pendingTagInput = '',
  reason = '',
): UpdateContentDocumentRequest | null {
  const effectiveTags = pendingTagInput.trim()
    ? addTagsFromInput(draft.tags, pendingTagInput)
    : addTagsFromInput(draft.tags, '');
  const trimmedTitle = draft.title.trim();

  const payload: UpdateContentDocumentRequest = {
    expected_version: expectedVersion,
  };
  let changed = false;

  if (trimmedTitle !== original.title.trim()) {
    payload.title = trimmedTitle;
    changed = true;
  }
  if (draft.body !== original.body) {
    payload.body = draft.body;
    changed = true;
  }
  if (!areTagsEqual(original.tags, effectiveTags)) {
    payload.tags = effectiveTags;
    changed = true;
  }

  if (!changed) return null;

  const trimmedReason = reason.trim();
  payload.reason =
    trimmedReason || buildAutoEditReason(original, draft, pendingTagInput);

  return payload;
}

export async function fetchFullDocumentDetail(
  initial: ContentDocumentDetail,
  fetchChunk: (path: string) => Promise<ContentDocumentDetail>,
): Promise<ContentDocumentDetail> {
  if (!initial.body_truncated) {
    return initial;
  }

  const encodedId = encodeURIComponent(initial.id);
  let baseVersion = initial.version;
  let latestMeta = initial;
  let bodyParts: string[] = [initial.body];
  let nextOffset = initial.next_body_offset;
  let restarts = 0;
  let chunksFetched = 0;

  while (latestMeta.body_truncated) {
    if (nextOffset === null || !Number.isInteger(nextOffset) || nextOffset < 0) {
      throw new Error('Could not load the full document body: missing next offset.');
    }
    if (++chunksFetched > MAX_FULL_BODY_CHUNKS) {
      throw new Error('Could not load the full document body: too many chunks.');
    }

    const chunk = await fetchChunk(
      `/api/content/documents/${encodedId}?body_offset=${nextOffset}&max_body_chars=${FULL_BODY_CHUNK_CHARS}&include_archived=true`,
    );

    if (chunk.version !== baseVersion) {
      if (++restarts > MAX_VERSION_RESTARTS) {
        throw new Error(
          'Document changed repeatedly while loading full content. Please retry.',
        );
      }
      baseVersion = chunk.version;
      chunksFetched = 0;
      const fresh = await fetchChunk(
        `/api/content/documents/${encodedId}?body_offset=0&max_body_chars=${FULL_BODY_CHUNK_CHARS}&include_archived=true`,
      );
      baseVersion = fresh.version;
      latestMeta = fresh;
      bodyParts = [fresh.body];
      nextOffset = fresh.next_body_offset;
      continue;
    }

    bodyParts.push(chunk.body);
    latestMeta = chunk;

    if (chunk.body_truncated) {
      if (
        chunk.next_body_offset === null ||
        chunk.next_body_offset <= nextOffset
      ) {
        throw new Error('Could not load the full document body: offset did not advance.');
      }
      nextOffset = chunk.next_body_offset;
    } else {
      nextOffset = null;
    }
  }

  return {
    ...latestMeta,
    body: bodyParts.join(''),
    body_offset: 0,
    body_truncated: false,
    next_body_offset: null,
  };
}

export function formatConflictMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 409) {
    if (err.code === 'item_archived') {
      return 'This document was archived and cannot be edited. Reload to view its current status.';
    }
    const details = err.details;
    const currentVersion =
      details && typeof details.current_version === 'number'
        ? details.current_version
        : null;
    const updatedBy =
      details && typeof details.updated_by === 'string' && details.updated_by.trim()
        ? details.updated_by.trim()
        : null;
    const updatedAt =
      details && typeof details.updated_at === 'string' && details.updated_at.trim()
        ? formatRelativePast(details.updated_at)
        : null;

    if (currentVersion !== null) {
      const parts = [`This document was updated to v${currentVersion}`];
      if (updatedBy) parts.push(`by ${updatedBy}`);
      if (updatedAt) parts.push(updatedAt);
      return `${parts.join(' ')}. Copy any changes you want to keep, then reload the latest version.`;
    }
    return err.message || 'This document was modified elsewhere. Reload the latest version before saving.';
  }
  return err instanceof Error ? err.message : 'Failed to save changes.';
}

export function deriveBodySnippet(body: string, maxChars = 180): string {
  const collapsed = body
    .replace(/\r\n/g, '\n')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
  if (collapsed.length <= maxChars) return collapsed;
  return `${collapsed.slice(0, Math.max(0, maxChars - 3)).trimEnd()}...`;
}

export function applyDetailToSummary(
  summary: ContentDocumentSummary,
  detail: ContentDocumentDetail,
): ContentDocumentSummary {
  if (summary.id !== detail.id) return summary;
  return {
    ...summary,
    space: detail.space,
    title: detail.title,
    tags: [...detail.tags],
    version: detail.version,
    updated_at: detail.updated_at,
    archived_at: detail.archived_at,
    starts_on: detail.starts_on,
    ends_on: detail.ends_on,
    days_left: detail.days_left,
    has_secret: detail.has_secret,
    file_count: detail.files.length,
    snippet: deriveBodySnippet(detail.body),
    snippet_segments: null,
  };
}
