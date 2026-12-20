import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { apiRequest, type ContentDocumentsResponse } from '../types.ts';
import { loadDocumentPage, previewUrl } from './documentSearch.ts';

const firstPage = '/api/content/documents?q=repo+review&offset=0';
const result: ContentDocumentsResponse = {
  mode: 'search',
  documents: [],
  has_more: false,
  next_offset: null,
};

describe('palette search and the document list', () => {
  it('shares one first page before and after the preview resolves', async () => {
    const urls: string[] = [];
    const request = async (url: string) => {
      urls.push(url);
      return result;
    };
    const preview = loadDocumentPage(request, previewUrl(' repo review '));
    const pending = loadDocumentPage(request, firstPage, preview);
    assert.equal(await pending.response, result);
    const completed = loadDocumentPage(request, firstPage, preview);
    assert.equal(await completed.response, result);
    assert.deepEqual(urls, [firstPage]);
    assert.equal(preview.controller.signal.aborted, false);
  });

  it('starts a fresh request when the query, scope or page changes', () => {
    for (const url of [
      previewUrl('repo'),
      firstPage + '&space=family',
      firstPage + '&tags=work',
      firstPage + '&sort=updated',
      firstPage.replace('offset=0', 'offset=30'),
    ]) {
      const request = async () => result;
      const preview = loadDocumentPage(request, firstPage);
      const next = loadDocumentPage(request, url, preview);
      assert.equal(preview.controller.signal.aborted, true);
      assert.equal(next.url, url);
      assert.notEqual(next.response, preview.response);
    }
  });

  it('propagates cancellation while reading the response body', async (t) => {
    const controller = new AbortController();
    const response = Response.json(result);
    t.mock.method(response, 'json', async () => {
      controller.abort();
      throw controller.signal.reason;
    });
    t.mock.method(globalThis, 'fetch', async () => response);
    await assert.rejects(apiRequest(firstPage, { signal: controller.signal }), { name: 'AbortError' });
  });

  it('never reuses a cancelled preview', () => {
    const request = async () => result;
    const preview = loadDocumentPage(request, firstPage);
    preview.controller.abort();
    const next = loadDocumentPage(request, firstPage, preview);
    assert.notEqual(next.response, preview.response);
    assert.equal(next.controller.signal.aborted, false);
  });
});
