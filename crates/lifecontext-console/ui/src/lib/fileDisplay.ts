import { formatBytes, type ContentFile } from '../types.ts';

export type FileFilterKind = 'all' | 'pdf' | 'image' | 'other';

export function classifyFileFilter(file: ContentFile): Exclude<FileFilterKind, 'all'> {
  if (file.preview_kind === 'pdf' || file.mime_type.toLowerCase() === 'application/pdf') {
    return 'pdf';
  }
  if (file.preview_kind === 'image' || file.mime_type.toLowerCase().startsWith('image/')) {
    return 'image';
  }
  return 'other';
}

export function isPreviewableFile(file: ContentFile): boolean {
  return (
    file.downloadable &&
    (file.preview_kind === 'image' ||
      file.preview_kind === 'pdf' ||
      file.preview_kind === 'text')
  );
}

/**
 * Truncates long filenames in the middle so the extension always stays legible.
 */
export function middleTruncateFilename(name: string, maxLen = 30): string {
  const trimmed = name.trim();
  if (trimmed.length <= maxLen || maxLen < 10) return trimmed;

  const lastDot = trimmed.lastIndexOf('.');
  const hasExt = lastDot > 0 && lastDot < trimmed.length - 1 && trimmed.length - lastDot <= 10;
  const ext = hasExt ? trimmed.slice(lastDot) : '';
  const stem = hasExt ? trimmed.slice(0, lastDot) : trimmed;

  const budget = maxLen - ext.length - 3; // '...'
  if (budget <= 4) {
    return `${trimmed.slice(0, Math.max(4, maxLen - 3))}...`;
  }
  const headLen = Math.ceil(budget * 0.65);
  const tailLen = Math.max(1, budget - headLen);
  return `${stem.slice(0, headLen)}...${stem.slice(stem.length - tailLen)}${ext}`;
}

export function formatFileTypeLabel(file: ContentFile): string {
  const mime = file.mime_type.toLowerCase();
  if (mime === 'application/pdf') return 'PDF';
  if (mime === 'image/jpeg' || mime === 'image/jpg') return 'JPEG';
  if (mime === 'image/png') return 'PNG';
  if (mime === 'image/webp') return 'WEBP';
  if (mime === 'image/gif') return 'GIF';
  if (mime === 'image/heic' || mime === 'image/heif') return 'HEIC';
  if (mime === 'text/markdown') return 'MD';
  if (mime === 'text/csv') return 'CSV';
  if (mime === 'application/json') return 'JSON';
  if (mime.startsWith('text/')) return 'TEXT';
  if (file.external_uri && !file.downloadable) return 'LINK';
  const lastDot = file.filename.lastIndexOf('.');
  if (lastDot > 0 && lastDot < file.filename.length - 1) {
    const ext = file.filename.slice(lastDot + 1).toUpperCase();
    if (ext.length <= 6) return ext;
  }
  return 'FILE';
}

export interface FilesAggregateStats {
  total: number;
  pdf: number;
  image: number;
  other: number;
  totalBytes: number;
  totalSizeLabel: string;
}

export function computeFilesStats(files: ContentFile[]): FilesAggregateStats {
  let pdf = 0;
  let image = 0;
  let other = 0;
  let totalBytes = 0;

  for (const file of files) {
    const kind = classifyFileFilter(file);
    if (kind === 'pdf') pdf += 1;
    else if (kind === 'image') image += 1;
    else other += 1;
    if (typeof file.size_bytes === 'number' && file.size_bytes > 0) {
      totalBytes += file.size_bytes;
    }
  }

  return {
    total: files.length,
    pdf,
    image,
    other,
    totalBytes,
    totalSizeLabel: totalBytes > 0 ? formatBytes(totalBytes) : '',
  };
}
