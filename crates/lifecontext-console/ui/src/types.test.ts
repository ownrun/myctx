import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  AclRole,
  ApiError,
  assertNever,
  AttachmentPreviewType,
  AuditFilter,
  BusyKind,
  CircleLinkAccess,
  cleanBrowseSnippet,
  ConsoleTab,
  ContentMatchType,
  ContentMode,
  ContentOriginFilter,
  ContentSort,
  detectPreset,
  detectPresetFromEmail,
  EmailImportStatus,
  extractSourcePrefix,
  FeedStatusFilter,
  formatActivityKeyChip,
  formatActivitySentence,
  formatBytes,
  formatCharCount,
  formatExpirationCue,
  formatKindLabel,
  formatReadStats,
  formatRelationLabel,
  formatShortDate,
  formatSourceSubtitle,
  getSourceKind,
  HistoryViewMode,
  ImportEmailOutcomeKind,
  isAclRole,
  isAuditAuth,
  isAuditError,
  isAuditFilter,
  isAuditSource,
  isBusyKind,
  isCircleLinkAccess,
  isConsoleTab,
  isContentMatchType,
  isContentMode,
  isContentOriginFilter,
  isContentSort,
  isEmailImportStatus,
  isEmailItem,
  isFeedStatusFilter,
  isHistoryViewMode,
  isImportEmailOutcomeKind,
  isLinkRelation,
  isPresetId,
  isReaderSubTab,
  isRelatedItemDirection,
  isRelatedItemKind,
  isSettingsTab,
  isSourceKind,
  isSyncMode,
  isTlsMode,
  LinkRelation,
  parseCsvList,
  parseRulesTextToRows,
  PresetId,
  ReaderSubTab,
  RelatedItemDirection,
  RelatedItemKind,
  resolveItemSource,
  serializeRuleRows,
  SettingsTab,
  shortId,
  SourceKind,
  suggestNameFromEmail,
  SyncMode,
  TlsMode,
  type AuditLogEntry,
  type Source,
} from './types.ts';

function makeSource(overrides: Partial<Source> = {}): Source {
  return {
    id: '0194f0a0-1111-7222-8333-444455556666',
    kind: SourceKind.Imap,
    name: 'Personal Mail',
    host: 'imap.fastmail.com',
    port: 993,
    tls_mode: TlsMode.Implicit,
    username: 'alice@example.com',
    folders: ['INBOX', 'Receipts'],
    default_tags: ['email'],
    sender_rules_text: '',
    only_matching_rules: false,
    save_attachments: true,
    max_initial_messages: 50,
    poll_interval_secs: 900,
    sync_mode: SyncMode.Manual,
    enabled: true,
    last_sync_at: null,
    last_sync_count: 0,
    last_error: null,
    ...overrides,
  };
}

function makeAudit(overrides: Partial<AuditLogEntry> = {}): AuditLogEntry {
  return {
    id: 1,
    occurred_at: '2026-12-01T10:00:00Z',
    action: 'session.login',
    actor: 'alice',
    source_id: null,
    auth_key_id: null,
    session_jti: null,
    enc_key_id: null,
    details: {},
    ...overrides,
  };
}

describe('enum constants, runtime guards, and assertNever', () => {
  it('validates every enum object with its paired type guard', () => {
    const cases: Array<[Record<string, string>, (v: unknown) => boolean]> = [
      [SourceKind, isSourceKind],
      [TlsMode, isTlsMode],
      [SyncMode, isSyncMode],
      [AclRole, isAclRole],
      [CircleLinkAccess, isCircleLinkAccess],
      [LinkRelation, isLinkRelation],
      [SettingsTab, isSettingsTab],
      [ConsoleTab, isConsoleTab],
      [FeedStatusFilter, isFeedStatusFilter],
      [AuditFilter, isAuditFilter],
      [PresetId, isPresetId],
      [BusyKind, isBusyKind],
      [ContentMode, isContentMode],
      [ContentOriginFilter, isContentOriginFilter],
      [ContentSort, isContentSort],
      [ContentMatchType, isContentMatchType],
      [ReaderSubTab, isReaderSubTab],
      [HistoryViewMode, isHistoryViewMode],
      [RelatedItemKind, isRelatedItemKind],
      [RelatedItemDirection, isRelatedItemDirection],
      [EmailImportStatus, isEmailImportStatus],
      [ImportEmailOutcomeKind, isImportEmailOutcomeKind],
    ];

    for (const [enumObj, guard] of cases) {
      for (const value of Object.values(enumObj)) {
        assert.equal(guard(value), true, `expected guard to accept "${value}"`);
      }
      assert.equal(guard('definitely_invalid_value'), false);
      assert.equal(guard(null), false);
      assert.equal(guard(undefined), false);
      assert.equal(guard(42), false);
      assert.equal(guard({}), false);
    }

    assert.deepEqual(Object.values(AttachmentPreviewType), ['image', 'pdf', 'text']);
    assert.equal(LinkRelation.Supersedes, 'supersedes');
    assert.equal(ContentMatchType.TitleFts, 'title+fts');
    assert.equal(isConsoleTab(SettingsTab.People), true);
    assert.equal(isSettingsTab(ConsoleTab.Items), false);
  });

  it('assertNever throws with default and custom context', () => {
    assert.throws(
      () => assertNever('bogus' as never),
      /Unexpected value: bogus/,
    );
    assert.throws(
      () => assertNever('bad' as never, 'Unknown role'),
      /Unknown role: bad/,
    );
  });
});

describe('presets, rules, and CSV helpers', () => {
  it('detects presets by host and email domain and suggests friendly names', () => {
    assert.equal(detectPreset('IMAP.GMAIL.COM '), PresetId.Gmail);
    assert.equal(detectPreset('imap.fastmail.com'), PresetId.Fastmail);
    assert.equal(detectPreset('imap.mail.me.com'), PresetId.Icloud);
    assert.equal(detectPreset('mail.example.org'), PresetId.Custom);

    assert.equal(detectPresetFromEmail('alice@googlemail.com'), PresetId.Gmail);
    assert.equal(detectPresetFromEmail('alice@me.com'), PresetId.Icloud);
    assert.equal(detectPresetFromEmail('alice@fastmail.fm'), PresetId.Fastmail);
    assert.equal(detectPresetFromEmail('alice@company.io'), null);
    assert.equal(detectPresetFromEmail('not-an-email'), null);

    assert.equal(suggestNameFromEmail('alice@gmail.com', PresetId.Custom), 'Personal Gmail');
    assert.equal(suggestNameFromEmail('alice@mac.com', PresetId.Custom), 'iCloud Mail');
    assert.equal(suggestNameFromEmail('alice@fastmail.com', PresetId.Custom), 'Fastmail');
    assert.equal(suggestNameFromEmail('alice@proton.me', PresetId.Custom), 'Proton Mail');
    assert.equal(suggestNameFromEmail('', PresetId.Fastmail), 'Fastmail');
  });

  it('roundtrips sender rules text and skips comments/blank/invalid lines', () => {
    const raw = [
      '# Auto-tag airline & bank emails',
      '',
      'delta.com | Receipt = travel, Flights, travel',
      'chase.com = finance',
      'invalid-line-without-equals',
    ].join('\n');

    const rows = parseRulesTextToRows(raw);
    assert.equal(rows.length, 2);
    assert.deepEqual(rows[0], {
      id: 1,
      from: 'delta.com',
      subject: 'Receipt',
      tags: 'travel, Flights, travel',
      showSubject: true,
    });
    assert.deepEqual(rows[1], {
      id: 2,
      from: 'chase.com',
      subject: '',
      tags: 'finance',
      showSubject: false,
    });

    const serialized = serializeRuleRows([
      ...rows,
      { id: 3, from: '  ', subject: '', tags: '', showSubject: false },
    ]);
    assert.equal(serialized, 'delta.com|Receipt=travel,flights\nchase.com=finance');
  });

  it('parses CSV lists with deduplication and optional lowercasing', () => {
    assert.deepEqual(parseCsvList(' Visa, passport , VISA,  , home ', true), [
      'visa',
      'passport',
      'home',
    ]);
    assert.deepEqual(parseCsvList('INBOX, Archive, INBOX', false), ['INBOX', 'Archive']);
  });
});

describe('source and formatting helpers', () => {
  it('resolves source kinds and formats subtitles for IMAP and Paperless', () => {
    assert.equal(getSourceKind({ kind: 'paperless' }), SourceKind.Paperless);
    assert.equal(getSourceKind({ kind: 'imap' }), SourceKind.Imap);
    assert.equal(getSourceKind({}), SourceKind.Imap);

    assert.equal(formatKindLabel(SourceKind.Imap), 'IMAP');
    assert.equal(formatKindLabel(SourceKind.Paperless), 'PAPERLESS');
    assert.equal(formatKindLabel('custom_feed'), 'CUSTOM FEED');

    assert.equal(
      formatSourceSubtitle(makeSource({ enabled: true, sync_mode: SyncMode.Manual })),
      'alice@example.com \u00B7 Triage in Feed',
    );
    assert.equal(
      formatSourceSubtitle(
        makeSource({
          enabled: true,
          sync_mode: SyncMode.Auto,
          folders: ['INBOX', 'Receipts', 'Travel', 'Taxes'],
          last_sync_at: null,
        }),
      ),
      'alice@example.com \u00B7 INBOX, Receipts +2 \u00B7 Auto-import pending',
    );
    assert.equal(
      formatSourceSubtitle(makeSource({ enabled: false })),
      'alice@example.com \u00B7 INBOX, Receipts \u00B7 Paused',
    );
    assert.equal(
      formatSourceSubtitle(
        makeSource({
          kind: SourceKind.Paperless,
          base_url: 'https://docs.example.com/paperless',
          save_pdf: true,
          enabled: true,
          last_sync_at: null,
        }),
      ),
      'docs.example.com \u00B7 PDF copy',
    );
    assert.equal(
      formatSourceSubtitle(
        makeSource({
          kind: SourceKind.Paperless,
          base_url: 'https://docs.example.com',
          save_pdf: false,
          enabled: false,
        }),
      ),
      'docs.example.com \u00B7 Paused',
    );
  });

  it('formats sizes, read stats, expiration cues, short IDs, relations, and snippets', () => {
    assert.equal(shortId(null), '\u2014');
    assert.equal(shortId('abcdef', 12), 'abcdef');
    assert.equal(shortId('0123456789abcdef', 8), '01234567...');

    assert.equal(formatBytes(null), '');
    assert.equal(formatBytes(-5), '');
    assert.equal(formatBytes(512), '512 B');
    assert.equal(formatBytes(2048), '2.0 KB');
    assert.equal(formatBytes(3 * 1024 * 1024), '3.0 MB');

    assert.equal(formatCharCount(420), '420 chars');
    assert.equal(formatCharCount(2500), '2.5k chars');
    assert.equal(formatReadStats(2200), '~2 min read \u00B7 2.2k chars');

    assert.equal(formatExpirationCue(null), null);
    assert.deepEqual(formatExpirationCue(-1), { label: 'Expired', tone: 'danger' });
    assert.deepEqual(formatExpirationCue(0), { label: 'Expires today', tone: 'warn' });
    assert.deepEqual(formatExpirationCue(14), { label: 'Expires in 14d', tone: 'warn' });
    assert.deepEqual(formatExpirationCue(60), { label: 'Expires in 60d', tone: 'muted' });
    assert.equal(formatExpirationCue(91), null);

    assert.equal(formatShortDate(null), null);
    assert.equal(formatShortDate('not-a-date'), 'not-a-date');
    assert.match(formatShortDate('2026-07-04') ?? '', /2026/);

    assert.equal(formatRelationLabel(LinkRelation.EvidenceFor), 'evidence for');
    assert.equal(formatRelationLabel('custom_dossier'), 'custom dossier');
    assert.equal(isLinkRelation('custom_dossier'), false);
    assert.equal(
      cleanBrowseSnippet('## Heading **bold** [Lease](https://example.com) | a | b | --- | `code`'),
      'Heading bold Lease a b code',
    );
  });

  it('classifies and formats activity audit entries and key chips', () => {
    const names = new Map<string, string>([['src-1', 'Family Gmail']]);

    assert.equal(isAuditAuth(makeAudit({ action: 'session.login' })), true);
    assert.equal(isAuditAuth(makeAudit({ action: 'mcp_session.revoked' })), true);
    assert.equal(isAuditSource(makeAudit({ action: 'source.synced' })), true);
    assert.equal(isAuditError(makeAudit({ action: 'source.sync_failed' })), true);
    assert.equal(isAuditError(makeAudit({ action: 'source.tested', details: { ok: false } })), true);
    assert.equal(isAuditError(makeAudit({ action: 'source.tested', details: { ok: true } })), false);

    assert.equal(formatActivitySentence(makeAudit({ action: 'session.login' }), names), 'Signed in');
    assert.equal(
      formatActivitySentence(
        makeAudit({ action: 'mcp_session.revoked_all', details: { revoked_sessions: 1 } }),
        names,
      ),
      'Revoked 1 MCP session',
    );
    assert.equal(
      formatActivitySentence(
        makeAudit({
          action: 'source.synced',
          source_id: 'src-1',
          details: { imported_items: 3 },
        }),
        names,
      ),
      'Synced 3 items from Family Gmail',
    );
    assert.equal(
      formatActivitySentence(
        makeAudit({ action: 'source.toggled', details: { name: 'Docs', enabled: false } }),
        names,
      ),
      'Paused Docs',
    );
    assert.equal(
      formatActivitySentence(
        makeAudit({ action: 'source.draft_created', details: { mode: 'edit' } }),
        names,
      ),
      'Prepared source edit link via AI agent',
    );

    assert.deepEqual(
      formatActivityKeyChip(makeAudit({ enc_key_id: 'enc-v1', auth_key_id: 'kid-123' })),
      { label: 'enc-v1', full: 'Encryption key: enc-v1' },
    );
    assert.deepEqual(
      formatActivityKeyChip(makeAudit({ auth_key_id: '0123456789abcdef0123' })),
      { label: '0123456789abcd...', full: 'Signing key: 0123456789abcdef0123' },
    );
    assert.equal(formatActivityKeyChip(makeAudit()), null);
  });

  it('resolves email items and matching sources by external_key prefix or body Source-ID', () => {
    const src = makeSource({ id: '0194f0a0-1111-7222-8333-444455556666' });
    assert.equal(isEmailItem({ external_key: 'email:0194f0a01111:42', tags: [] }), true);
    assert.equal(isEmailItem({ external_key: null, tags: ['email'] }), true);
    assert.equal(isEmailItem({ external_key: 'passport-2026', tags: ['travel'] }), false);

    assert.equal(extractSourcePrefix('email:0194F0A01111:42'), '0194f0a01111');
    assert.equal(extractSourcePrefix('email:short:42'), null);
    assert.equal(extractSourcePrefix('paperless:123'), null);

    assert.equal(
      resolveItemSource({ external_key: 'email:0194f0a01111:42' }, [src]),
      src,
    );
    assert.equal(
      resolveItemSource(
        {
          external_key: 'email:legacy:42',
          body: '- **Source-ID:** `0194f0a0-1111-7222-8333-444455556666`',
        },
        [src],
      ),
      src,
    );
    assert.equal(resolveItemSource({ external_key: 'note:1' }, [src]), null);

    const err = new ApiError('Conflict', 409, 'version_conflict');
    assert.equal(err.status, 409);
    assert.equal(err.code, 'version_conflict');
    assert.equal(err.message, 'Conflict');
  });
});
