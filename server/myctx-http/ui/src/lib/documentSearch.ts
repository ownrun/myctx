import type { ContentDocumentsResponse } from '../types.ts';

export interface DocumentPage {
  url: string;
  controller: AbortController;
  response: Promise<ContentDocumentsResponse>;
}

export function previewUrl(query: string): string {
  return `/api/content/documents?${new URLSearchParams({ q: query.trim(), offset: '0' })}`;
}

// Search all can take ownership of the palette's first page, even while
// it is loading. Never reuse it across different filters or page offsets.
export function loadDocumentPage(
  request: (url: string, options: { signal: AbortSignal }) => Promise<ContentDocumentsResponse>,
  url: string,
  preview?: DocumentPage,
): DocumentPage {
  if (preview?.url === url && !preview.controller.signal.aborted) return preview;
  preview?.controller.abort();
  const controller = new AbortController();
  return { url, controller, response: request(url, { signal: controller.signal }) };
}
