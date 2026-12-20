// Run against the disposable Compose demo, including its real Dex and PostgreSQL services.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { browserPage } from './browser.mjs';

const title = 'Kitchen filter test';
const edit = 'Order a replacement cartridge before the camping trip.';
const filename = 'camping-list.txt';
const contents = 'Water filter and tent';
const button = (page, name) => page.getByRole('button', { name, exact: true });

async function signIn(t, name) {
  const page = await browserPage(t, 12000);
  await page.goto('http://127.0.0.1:8091/');
  await page.getByRole('link', { name: /Continue to Dex/ }).click();
  await page.getByRole('button', { name }).click();
  await page.getByText('Home insurance', { exact: true }).first().waitFor();
  return page;
}

async function search(page) {
  await page.keyboard.press('Control+k');
  const searchResponse = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === '/api/content/documents' && url.searchParams.get('q') === title;
  });
  await page.getByRole('textbox', { name: 'Search all spaces or jump to view' }).fill(title);
  const response = await searchResponse;
  assert.equal(response.status(), 200);
  return (await response.json()).documents;
}

async function openDocument(page) {
  await search(page);
  await page.getByRole('option').filter({ hasText: title }).first().click();
  await page.getByRole('heading', { name: title, exact: true }).waitFor();
}

test('Mom edits and attaches a file, then grants Dad read access', async (t) => {
  const mom = await signIn(t, /^Mom/);
  const dad = await signIn(t, /^Dad/);
  const privateResults = await search(dad);
  assert.ok(!privateResults.some((doc) => doc.title === title));
  await dad.keyboard.press('Escape');
  await openDocument(mom);
  await button(mom, 'Edit').click();
  await mom.getByLabel('Document Markdown body').fill(edit);
  await button(mom, 'Done').click();
  await mom.getByText(edit, { exact: true }).first().waitFor();
  await button(mom, 'Attached files').click();
  await mom.getByLabel('Choose file to attach').setInputFiles({
    name: filename, mimeType: 'text/plain', buffer: Buffer.from(contents),
  });
  await button(mom, 'Confirm upload').click();
  await mom.getByText(filename, { exact: true }).first().waitFor();
  await button(mom, 'Access and sharing').click();
  const people = mom.getByRole('region', { name: 'People with access' });
  const picker = people.getByLabel('Select person to share with');
  const input = people.getByPlaceholder('Username...');
  await picker.or(input).waitFor();
  if (await input.isVisible()) {
    await input.fill('demo_dad');
  } else {
    await picker.click();
    await mom.getByRole('option', { name: 'demo_dad' }).click();
  }
  await button(people, 'Add').click();
  await people.getByLabel('Access role for demo_dad').waitFor();

  await openDocument(dad);
  await dad.getByText(edit, { exact: true }).first().waitFor();
  assert.equal(await button(dad, 'Edit').count(), 0);
  await button(dad, 'Attached files').click();
  const [download] = await Promise.all([
    dad.waitForEvent('download'),
    dad.getByRole('link', { name: 'Download ' + filename }).click(),
  ]);
  assert.equal(await readFile(await download.path(), 'utf8'), contents);
});

test('Dad finds the household policy through semantic fallback', async (t) => {
  const dad = await signIn(t, /^Dad/);
  // Indexing starts asynchronously. A keyword hit cannot prove the encoder works.
  await dad.waitForFunction(async () => {
    const params = new URLSearchParams({ q: 'when does our coverage expire' });
    const response = await fetch(`/api/content/documents?${params}`);
    if (!response.ok) throw new Error(`Search failed with HTTP ${response.status}`);
    const { documents } = await response.json();
    return documents.some((doc) => doc.title === 'Home insurance' && doc.match_type === 'semantic');
  }, undefined, { polling: 1000, timeout: 30000 });
});
