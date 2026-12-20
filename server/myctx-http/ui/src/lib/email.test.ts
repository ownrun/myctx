import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { extractEmailEnvelope, formatEmailDate } from './email.ts';

describe('extractEmailEnvelope', () => {
  it('extracts auto-imported email headers, source/folder, and message body', () => {
    const raw = [
      'Email from Airline Support - Flight receipt',
      '',
      '- **Source:** Personal Gmail (`INBOX/Travel`)',
      '- **Source-ID:** `0194f0a0-1111-7222-8333-444455556666`',
      '- **Account:** `alice@example.com`',
      '- **From:** Airline Support <tickets@airline.example>',
      '- **To:** alice@example.com',
      '- **CC:** bob@example.com',
      '- **Reply-To:** help@airline.example',
      '- **Date:** 2026-12-10T14:30:00Z',
      '- **Subject:** Flight receipt',
      '- **Message-ID:** `<msg-1@airline.example>`',
      '- **In-Reply-To:** `<msg-0@airline.example>`',
      '- **References:** `<msg-0@airline.example>`',
      '',
      '---',
      '',
      'Your booking is confirmed.',
    ].join('\r\n');

    const parsed = extractEmailEnvelope(raw, 'email:0194f0a01111:42');
    assert.deepEqual(parsed.envelope, {
      from: 'Airline Support <tickets@airline.example>',
      to: 'alice@example.com',
      cc: 'bob@example.com',
      replyTo: 'help@airline.example',
      date: '2026-12-10T14:30:00Z',
      subject: 'Flight receipt',
      source: 'Personal Gmail',
      sourceId: '0194f0a0-1111-7222-8333-444455556666',
      account: 'alice@example.com',
      folder: 'INBOX/Travel',
      messageId: '<msg-1@airline.example>',
      inReplyTo: '<msg-0@airline.example>',
      references: '<msg-0@airline.example>',
    });
    assert.equal(parsed.body, 'Your booking is confirmed.');
  });

  it('preserves a custom non-auto intro line above metadata bullets', () => {
    const raw = [
      'Booking summary for our summer trip.',
      '',
      '- **From:** hotel@example.com',
      '- **Folder:** `Trips`',
      '---',
      'Confirmation #12345',
    ].join('\n');

    const parsed = extractEmailEnvelope(raw, 'email:abcdef01:9');
    assert.equal(parsed.envelope?.from, 'hotel@example.com');
    assert.equal(parsed.envelope?.folder, 'Trips');
    assert.equal(
      parsed.body,
      'Booking summary for our summer trip.\n\nConfirmation #12345',
    );
  });

  it('handles non-email bodies, empty inputs, and email-key documents without From', () => {
    assert.deepEqual(extractEmailEnvelope('', null), { envelope: null, body: '' });

    const plain = 'Just a normal note\n\n- **NotAHeader:** value';
    assert.deepEqual(extractEmailEnvelope(plain, null), {
      envelope: null,
      body: plain,
    });

    const partial = '- **Subject:** Tax Notice\n- **Date:** 2026-04-01\n\nBody text';
    const withEmailKey = extractEmailEnvelope(partial, 'email:abcdef01:7');
    assert.equal(withEmailKey.envelope?.subject, 'Tax Notice');
    assert.equal(withEmailKey.envelope?.from, null);
    assert.equal(withEmailKey.body, 'Body text');

    const withoutEmailKey = extractEmailEnvelope(partial, null);
    assert.equal(withoutEmailKey.envelope, null);
    assert.equal(withoutEmailKey.body, partial);
  });
});

describe('formatEmailDate', () => {
  it('handles null, invalid dates, and valid ISO timestamps', () => {
    assert.equal(formatEmailDate(null), null);
    assert.equal(formatEmailDate('not-a-timestamp'), 'not-a-timestamp');
    const formatted = formatEmailDate('2024-03-15T09:30:00Z');
    assert.ok(formatted && formatted.includes('2024'));
  });
});
