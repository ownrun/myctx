// Run against the disposable Compose demo, including its real Dex and PostgreSQL services.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chromium } from 'playwright-core';

const title = 'Kitchen filter test';
const edit = 'Order a replacement cartridge before the camping trip.';
const filename = 'camping-list.txt';
const button = (page, name) => page.getByRole('button', { name, exact: true });

async function signIn(browser, name) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  page.setDefaultTimeout(12000);
  await page.goto('http://127.0.0.1:8091/');
  await page.getByRole('link', { name: /Continue to Dex/ }).click();
  await page.getByRole('button', { name }).click();
  await page.getByText('Recent', { exact: true }).first().waitFor();
  return page;
}

async function openDocument(page) {
  await page.keyboard.press('Control+k');
  await page.getByRole('textbox', { name: 'Search all spaces or jump to view' }).fill(title);
  await page.getByRole('option').filter({ hasText: title }).first().click();
  await page.getByRole('heading', { name: title, exact: true }).waitFor();
}

test('Mom edits and attaches a file, then grants Dad read access', async (t) => {
  const browser = await chromium.launch({ channel: 'chrome' });
  t.after(() => browser.close());
  const mom = await signIn(browser, /^Mom/);
  const dad = await signIn(browser, /^Dad/);
  await openDocument(mom);
  await button(mom, 'Edit').click();
  await mom.getByLabel('Document Markdown body').fill(edit);
  await button(mom, 'Done').click();
  await mom.getByText(edit, { exact: true }).first().waitFor();
  await button(mom, 'Attached files').click();
  await mom.getByLabel('Choose file to attach').setInputFiles({
    name: filename, mimeType: 'text/plain', buffer: Buffer.from('Water filter and tent'),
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
  await dad.getByText(filename, { exact: true }).first().waitFor();
});
