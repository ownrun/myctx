import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  computeLineDiff,
  computeMetadataDiff,
  MAX_DIFF_LINES,
  type DiffLine,
  type VersionMetadataLike,
} from './diff.ts';

function flattenRenderedLines(items: ReturnType<typeof computeLineDiff>['items']): DiffLine[] {
  const out: DiffLine[] = [];
  for (const item of items) {
    if (item.kind === 'line') out.push(item.line);
    else out.push(...item.lines);
  }
  return out;
}

describe('computeLineDiff', () => {
  it('handles empty and equal inputs with zero additions or removals', () => {
    const empty = computeLineDiff('', '');
    assert.equal(empty.tooLarge, false);
    assert.equal(empty.added, 0);
    assert.equal(empty.removed, 0);
    assert.deepEqual(empty.items, []);

    const same = computeLineDiff('alpha\r\nbeta', 'alpha\nbeta');
    assert.equal(same.added, 0);
    assert.equal(same.removed, 0);
    const lines = flattenRenderedLines(same.items);
    assert.deepEqual(
      lines.map((l) => [l.kind, l.oldLine, l.newLine, l.text]),
      [
        ['context', 1, 1, 'alpha'],
        ['context', 2, 2, 'beta'],
      ],
    );
  });

  it('computes pure insert, pure delete, and middle replacement diffs', () => {
    const inserted = computeLineDiff('', 'first\nsecond');
    assert.equal(inserted.added, 2);
    assert.equal(inserted.removed, 0);
    assert.deepEqual(
      flattenRenderedLines(inserted.items).map((l) => [l.kind, l.newLine, l.text]),
      [
        ['add', 1, 'first'],
        ['add', 2, 'second'],
      ],
    );

    const deleted = computeLineDiff('gone1\ngone2', '');
    assert.equal(deleted.added, 0);
    assert.equal(deleted.removed, 2);
    assert.deepEqual(
      flattenRenderedLines(deleted.items).map((l) => [l.kind, l.oldLine, l.text]),
      [
        ['del', 1, 'gone1'],
        ['del', 2, 'gone2'],
      ],
    );

    const replaced = computeLineDiff('a\nold\nc', 'a\nnew1\nnew2\nc');
    assert.equal(replaced.added, 2);
    assert.equal(replaced.removed, 1);
    assert.deepEqual(
      flattenRenderedLines(replaced.items).map((l) => [l.kind, l.text]),
      [
        ['context', 'a'],
        ['del', 'old'],
        ['add', 'new1'],
        ['add', 'new2'],
        ['context', 'c'],
      ],
    );
  });

  it('collapses long unchanged context runs while keeping surrounding context lines', () => {
    const unchanged = Array.from({ length: 12 }, (_, i) => `line-${i + 1}`);
    const oldText = ['before-old', ...unchanged, 'after-old'].join('\n');
    const newText = ['before-new', ...unchanged, 'after-new'].join('\n');

    const diff = computeLineDiff(oldText, newText);
    assert.equal(diff.added, 2);
    assert.equal(diff.removed, 2);

    const collapsed = diff.items.filter((it) => it.kind === 'collapsed');
    assert.equal(collapsed.length, 1);
    assert.equal(collapsed[0]?.kind, 'collapsed');
    if (collapsed[0]?.kind === 'collapsed') {
      assert.equal(collapsed[0].lines.length, 8);
      assert.equal(collapsed[0].lines[0]?.text, 'line-3');
      assert.equal(collapsed[0].lines[7]?.text, 'line-10');
    }
  });

  it('marks diffs exceeding MAX_DIFF_LINES as tooLarge', () => {
    const big = Array.from({ length: MAX_DIFF_LINES + 1 }, (_, i) => `row ${i}`).join('\n');
    const res = computeLineDiff(big, 'small');
    assert.equal(res.tooLarge, true);
    assert.deepEqual(res.items, []);
  });
});

describe('computeMetadataDiff', () => {
  const base: VersionMetadataLike = {
    title: 'Passport',
    space: 'alice',
    tags: ['travel', 'id'],
    starts_on: '2024-01-01',
    ends_on: '2034-01-01',
    archived_at: null,
  };

  it('ignores tag ordering and reports no changes for equivalent metadata', () => {
    const reordered: VersionMetadataLike = { ...base, tags: ['id', 'travel'] };
    assert.deepEqual(computeMetadataDiff(base, reordered), []);
  });

  it('reports every changed metadata field cleanly', () => {
    const updated: VersionMetadataLike = {
      title: 'US Passport',
      space: 'family',
      tags: [],
      starts_on: null,
      ends_on: '2035-01-01',
      archived_at: '2026-12-10T00:00:00Z',
    };

    assert.deepEqual(computeMetadataDiff(base, updated), [
      { field: 'Title', before: 'Passport', after: 'US Passport' },
      { field: 'Space', before: 'alice', after: 'family' },
      { field: 'Tags', before: '#travel #id', after: '\u2014' },
      { field: 'Starts', before: '2024-01-01', after: '\u2014' },
      { field: 'Ends', before: '2034-01-01', after: '2035-01-01' },
      { field: 'Status', before: 'Active', after: 'Archived' },
    ]);
  });
});
