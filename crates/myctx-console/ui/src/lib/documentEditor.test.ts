import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ApiError, type ContentDocumentDetail, type ContentDocumentSummary } from '../types.ts';
import {
  addTagsFromInput,
  applyDetailToSummary,
  areTagsEqual,
  buildAutoEditReason,
  buildUpdatePayload,
  canEditDocument,
  clearStoredLocalDraft,
  deriveBodySnippet,
  fetchFullDocumentDetail,
  formatConflictMessage,
  isDocumentDraftDirty,
  normalizeTag,
  readStoredLocalDraft,
  removeTag,
  writeStoredLocalDraft,
} from './documentEditor.ts';

function makeDetail(overrides: Partial<ContentDocumentDetail> = {}): ContentDocumentDetail {
  return {
    id: 'item-1',
    space: 'personal',
    title: 'Document Title',
    body: 'Hello world',
    body_total_chars: 11,
    body_offset: 0,
    body_truncated: false,
    next_body_offset: null,
    tags: ['work'],
    external_key: null,
    starts_on: null,
    ends_on: null,
    days_left: null,
    version: 3,
    created_at: '2025-12-01T00:00:00Z',
    updated_at: '2026-02-01T12:00:00Z',
    archived_at: null,
    has_secret: false,
    my_access: 'owner',
    files: [],
    ...overrides,
  };
}

describe('canEditDocument', () => {
  it('allows owner and write access on non-archived items only', () => {
    assert.equal(canEditDocument(null), false);
    assert.equal(canEditDocument({ my_access: 'owner', archived_at: null }), true);
    assert.equal(canEditDocument({ my_access: 'write', archived_at: null }), true);
    assert.equal(canEditDocument({ my_access: 'read', archived_at: null }), false);
    assert.equal(canEditDocument({ my_access: undefined, archived_at: null }), false);
    assert.equal(
      canEditDocument({ my_access: 'owner', archived_at: '2026-01-01T00:00:00Z' }),
      false,
    );
    assert.equal(
      canEditDocument({ my_access: 'write', archived_at: '2026-01-01T00:00:00Z' }),
      false,
    );
  });
});

describe('tag normalization, dirty detection, and PATCH payload building', () => {
  it('normalizes, deduplicates, and removes tags cleanly', () => {
    assert.equal(normalizeTag('  #Taxes  '), 'taxes');
    assert.equal(normalizeTag('##2026'), '2026');
    assert.deepEqual(
      addTagsFromInput(['alpha', 'Beta'], ' #beta, gamma, , #Delta '),
      ['alpha', 'beta', 'gamma', 'delta'],
    );
    assert.deepEqual(removeTag(['alpha', 'beta', 'gamma'], '#BETA'), [
      'alpha',
      'gamma',
    ]);
  });

  it('compares tag sets order-insensitively and builds minimal PATCH payloads', () => {
    assert.equal(areTagsEqual(['a', 'b'], ['B', '#a']), true);
    assert.equal(areTagsEqual(['a', 'b'], ['a']), false);

    const original = {
      title: 'Meeting Notes',
      body: '# Heading\n\nBody text.',
      tags: ['work', 'q1'],
    };

    assert.equal(
      isDocumentDraftDirty(original, {
        title: ' Meeting Notes ',
        body: '# Heading\n\nBody text.',
        tags: ['q1', 'work'],
      }),
      false,
    );
    assert.equal(buildUpdatePayload(original, original, 3), null);

    assert.deepEqual(
      buildUpdatePayload(
        original,
        { ...original, title: '  Updated Title  ' },
        3,
        '',
        '  fix typo ',
      ),
      {
        expected_version: 3,
        title: 'Updated Title',
        reason: 'fix typo',
      },
    );

    assert.deepEqual(
      buildUpdatePayload(original, original, 5, '#Urgent, q1', ''),
      {
        expected_version: 5,
        tags: ['work', 'q1', 'urgent'],
        reason: 'Updated tags (+urgent)',
      },
    );

    assert.deepEqual(
      buildUpdatePayload(original, { ...original, body: '' }, 5, '', ''),
      {
        expected_version: 5,
        body: '',
        reason: 'Cleared body',
      },
    );

    assert.equal(
      buildAutoEditReason(original, { ...original, title: 'Renamed Doc' }),
      'Renamed to "Renamed Doc"',
    );
    assert.equal(
      buildAutoEditReason(original, {
        ...original,
        body: '# Heading\n\nBody text.\n\n## Action items\n- Follow up',
      }),
      'Updated body (+3 lines; added "Action items")',
    );
    assert.equal(
      buildAutoEditReason(original, { ...original, title: 'New', body: 'New body' }),
      'Updated title and body',
    );
    assert.equal(
      buildAutoEditReason(original, { title: 'New', body: 'New body', tags: ['fresh'] }),
      'Updated title, body, and tags',
    );
    assert.equal(
      buildAutoEditReason(original, { ...original, tags: ['work', 'new-tag'] }),
      'Updated tags (+new-tag, -q1)',
    );
  });

  it('stores, version-checks, and clears local session drafts safely', () => {
    const map = new Map<string, string>();
    const fakeStorage = {
      getItem: (k: string) => map.get(k) ?? null,
      setItem: (k: string, v: string) => {
        map.set(k, v);
      },
      removeItem: (k: string) => {
        map.delete(k);
      },
    };
    writeStoredLocalDraft(
      'item-42',
      3,
      { title: 'Draft Title', body: 'Draft Body', tags: ['a'] },
      fakeStorage,
    );
    const loaded = readStoredLocalDraft('item-42', 3, fakeStorage);
    assert.ok(loaded);
    assert.equal(loaded.title, 'Draft Title');
    assert.equal(loaded.body, 'Draft Body');
    assert.deepEqual(loaded.tags, ['a']);
    // Stale version draft is ignored.
    assert.equal(readStoredLocalDraft('item-42', 4, fakeStorage), null);
    clearStoredLocalDraft('item-42', fakeStorage);
    assert.equal(readStoredLocalDraft('item-42', 3, fakeStorage), null);
  });
});

describe('fetchFullDocumentDetail', () => {
  it('returns immediately without requests when body is not truncated', async () => {
    const item = makeDetail({ body: 'Complete', body_truncated: false });
    let called = 0;
    const result = await fetchFullDocumentDetail(item, async () => {
      called++;
      return item;
    });
    assert.equal(called, 0);
    assert.equal(result.body, 'Complete');
    assert.equal(result.body_truncated, false);
  });

  it('stitches chunks using server next_body_offset rather than JS UTF-16 length', async () => {
    const initial = makeDetail({
      body: 'Part1 ',
      body_total_chars: 18,
      body_offset: 0,
      body_truncated: true,
      next_body_offset: 6,
      version: 4,
    });
    const urls: string[] = [];
    const responses: Record<number, ContentDocumentDetail> = {
      6: makeDetail({
        body: 'Part2 ',
        body_total_chars: 18,
        body_offset: 6,
        body_truncated: true,
        next_body_offset: 12,
        version: 4,
      }),
      12: makeDetail({
        body: 'Part3!',
        body_total_chars: 18,
        body_offset: 12,
        body_truncated: false,
        next_body_offset: null,
        version: 4,
      }),
    };

    const full = await fetchFullDocumentDetail(initial, async (url) => {
      urls.push(url);
      const match = /body_offset=(\d+)/.exec(url);
      const offset = match ? Number(match[1]) : -1;
      const resp = responses[offset];
      assert.ok(resp, `Unexpected offset ${offset}`);
      return resp;
    });

    assert.equal(urls.length, 2);
    assert.match(urls[0] ?? '', /body_offset=6&max_body_chars=100000/);
    assert.match(urls[1] ?? '', /body_offset=12&max_body_chars=100000/);
    assert.equal(full.body, 'Part1 Part2 Part3!');
    assert.equal(full.body_truncated, false);
    assert.equal(full.body_offset, 0);
    assert.equal(full.next_body_offset, null);
    assert.equal(full.version, 4);
  });

  it('restarts cleanly from offset 0 if version changes mid-fetch', async () => {
    const initial = makeDetail({
      body: 'OldChunk1-',
      body_truncated: true,
      next_body_offset: 10,
      version: 2,
    });
    const urls: string[] = [];
    let call = 0;

    const full = await fetchFullDocumentDetail(initial, async (url) => {
      urls.push(url);
      call++;
      if (call === 1) {
        return makeDetail({
          body: 'StaleChunk2',
          body_truncated: false,
          next_body_offset: null,
          version: 3,
        });
      }
      if (call === 2) {
        return makeDetail({
          body: 'FreshChunk1-',
          body_offset: 0,
          body_truncated: true,
          next_body_offset: 12,
          version: 3,
        });
      }
      return makeDetail({
        body: 'FreshChunk2',
        body_offset: 12,
        body_truncated: false,
        next_body_offset: null,
        version: 3,
      });
    });

    assert.equal(call, 3);
    assert.match(urls[0] ?? '', /body_offset=10/);
    assert.match(urls[1] ?? '', /body_offset=0/);
    assert.match(urls[2] ?? '', /body_offset=12/);
    assert.equal(full.version, 3);
    assert.equal(full.body, 'FreshChunk1-FreshChunk2');
    assert.equal(full.body_truncated, false);
  });

  it('fails closed if next_body_offset does not advance', async () => {
    const initial = makeDetail({
      body: 'Chunk1',
      body_truncated: true,
      next_body_offset: 6,
      version: 1,
    });
    await assert.rejects(
      () =>
        fetchFullDocumentDetail(initial, async () =>
          makeDetail({
            body: 'Chunk2',
            body_truncated: true,
            next_body_offset: 6,
            version: 1,
          }),
        ),
      /offset did not advance/,
    );
  });
});

describe('formatConflictMessage', () => {
  it('formats version conflict details and archived item conflicts', () => {
    const conflict = new ApiError(
      'Version conflict',
      409,
      'version_conflict',
      null,
      { current_version: 7, updated_by: 'alice' },
    );
    assert.match(
      formatConflictMessage(conflict),
      /updated to v7 by alice/,
    );

    const archived = new ApiError('Item is archived', 409, 'item_archived');
    assert.match(formatConflictMessage(archived), /archived/);
  });
});

describe('applyDetailToSummary', () => {
  it('updates matching list row fields and regenerates plain snippet', () => {
    const summary: ContentDocumentSummary = {
      id: 'item-1',
      space: 'personal',
      title: 'Old title',
      snippet: 'Old snippet',
      snippet_segments: [{ text: 'Old', highlight: true }],
      tags: ['old'],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 2,
      updated_at: '2026-01-01T00:00:00Z',
      archived_at: null,
      file_count: 1,
      has_secret: false,
      my_access: 'owner',
      score: null,
      match_type: null,
    };

    const detail = makeDetail({
      title: 'New title',
      body: '## Summary\n\nUpdated body with `inline code` and [link](https://example.com).',
      tags: ['fresh', 'notes'],
      version: 3,
      updated_at: '2026-02-01T12:00:00Z',
    });

    const updated = applyDetailToSummary(summary, detail);
    assert.equal(updated.title, 'New title');
    assert.deepEqual(updated.tags, ['fresh', 'notes']);
    assert.equal(updated.version, 3);
    assert.equal(updated.updated_at, '2026-02-01T12:00:00Z');
    assert.equal(updated.file_count, 0);
    assert.equal(updated.snippet_segments, null);
    assert.equal(
      updated.snippet,
      'Summary Updated body with inline code and link.',
    );

    const untouched = applyDetailToSummary({ ...summary, id: 'other' }, detail);
    assert.equal(untouched.title, 'Old title');
  });

  it('truncates long snippets cleanly', () => {
    const longBody = 'word '.repeat(60);
    const snippet = deriveBodySnippet(longBody, 40);
    assert.ok(snippet.length <= 40);
    assert.ok(snippet.endsWith('...'));
  });
});
