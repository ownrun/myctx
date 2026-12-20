import assert from 'node:assert/strict';
import test from 'node:test';
import {
  classifyFileFilter,
  computeFilesStats,
  formatFileTypeLabel,
  isPreviewableFile,
  middleTruncateFilename,
} from './fileDisplay.ts';
import type { ContentFile } from '../types.ts';

function makeFile(overrides: Partial<ContentFile> = {}): ContentFile {
  return {
    id: '11111111-1111-1111-1111-111111111111',
    filename: 'doc.pdf',
    description: null,
    mime_type: 'application/pdf',
    external_uri: null,
    size_bytes: 1024,
    downloadable: true,
    preview_kind: 'pdf',
    created_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

test('middleTruncateFilename preserves extension for long names', () => {
  assert.equal(middleTruncateFilename('short.pdf', 28), 'short.pdf');
  const out = middleTruncateFilename('passport-biometric-scan-2026-front-page.pdf', 26);
  assert.equal(out.length, 26);
  assert.ok(out.endsWith('.pdf'));
  assert.ok(out.includes('...'));
});

test('classifyFileFilter and computeFilesStats aggregate counts and bytes', () => {
  const files: ContentFile[] = [
    makeFile({ id: '1', filename: 'a.pdf', mime_type: 'application/pdf', preview_kind: 'pdf', size_bytes: 2048 }),
    makeFile({ id: '2', filename: 'b.jpg', mime_type: 'image/jpeg', preview_kind: 'image', size_bytes: 4096 }),
    makeFile({ id: '3', filename: 'c.txt', mime_type: 'text/plain', preview_kind: 'text', size_bytes: 512 }),
    makeFile({ id: '4', filename: 'd.zip', mime_type: 'application/zip', preview_kind: null, size_bytes: null }),
  ];

  assert.equal(classifyFileFilter(files[0]!), 'pdf');
  assert.equal(classifyFileFilter(files[1]!), 'image');
  assert.equal(classifyFileFilter(files[2]!), 'other');
  assert.equal(isPreviewableFile(files[0]!), true);
  assert.equal(isPreviewableFile(files[3]!), false);

  const stats = computeFilesStats(files);
  assert.equal(stats.total, 4);
  assert.equal(stats.pdf, 1);
  assert.equal(stats.image, 1);
  assert.equal(stats.other, 2);
  assert.equal(stats.totalBytes, 6656);
});

test('formatFileTypeLabel handles mime types and external links', () => {
  assert.equal(formatFileTypeLabel(makeFile({ mime_type: 'application/pdf' })), 'PDF');
  assert.equal(formatFileTypeLabel(makeFile({ mime_type: 'image/png', filename: 'pic.png' })), 'PNG');
  assert.equal(
    formatFileTypeLabel(
      makeFile({
        mime_type: 'application/octet-stream',
        filename: 'remote',
        downloadable: false,
        external_uri: 'https://example.com/file',
      }),
    ),
    'LINK',
  );
});
