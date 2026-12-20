import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  AclRole,
  ApiError,
  assertNever,
  AttachmentPreviewType,
  AuditFilter,
  buildSafeReauthHref,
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
  FileStorageKind,
  formatActivitySentence,
  formatBytes,
  formatCharCount,
  formatExpirationCue,
  formatKindLabel,
  formatReadStats,
  formatRelationLabel,
  formatShortDate,
  formatSourceSubtitle,
  formatUserAgentLabel,
  getSourceKind,
  HistoryViewMode,
  ImportEmailOutcomeKind,
  isAclRole,
  isAuditError,
  isAuditFilter,
  isAuditIdentity,
  isAuditSession,
  isBusyKind,
  isCircleLinkAccess,
  isConsoleTab,
  isContentMatchType,
  isContentMode,
  isContentOriginFilter,
  isContentSort,
  isEmailImportStatus,
  isEmailDocument,
  isFeedStatusFilter,
  isFileStorageKind,
  matchLabel,
  isHistoryViewMode,
  isImportEmailOutcomeKind,
  isLinkRelation,
  isPresetId,
  isProviderRegistrationMode,
  isReaderSubTab,
  isRelatedDocumentDirection,
  isRelatedDocumentKind,
  isSafeExternalNavUrl,
  isSettingsTab,
  isSourceKind,
  isSyncMode,
  isTlsMode,
  LinkRelation,
  parseCsvList,
  parseRulesTextToRows,
  PresetId,
  ProviderRegistrationMode,
  ReaderSubTab,
  RelatedDocumentDirection,
  RelatedDocumentKind,
  resolveDocumentSource,
  serializeRuleRows,
  SettingsTab,
  shortId,
  SourceKind,
  suggestNameFromEmail,
  SyncMode,
  TlsMode,
  type AuthAuditEntryView,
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

function makeAudit(overrides: Partial<AuthAuditEntryView> = {}): AuthAuditEntryView {
  return {
    id: 1,
    occurred_at: '2026-12-01T10:00:00Z',
    action: 'session.login',
    actor: 'alice',
    provider_id: null,
    session_id: null,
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
      [ProviderRegistrationMode, isProviderRegistrationMode],
      [PresetId, isPresetId],
      [BusyKind, isBusyKind],
      [ContentMode, isContentMode],
      [ContentOriginFilter, isContentOriginFilter],
      [ContentSort, isContentSort],
      [ContentMatchType, isContentMatchType],
      [ReaderSubTab, isReaderSubTab],
      [HistoryViewMode, isHistoryViewMode],
      [RelatedDocumentKind, isRelatedDocumentKind],
      [RelatedDocumentDirection, isRelatedDocumentDirection],
      [EmailImportStatus, isEmailImportStatus],
      [ImportEmailOutcomeKind, isImportEmailOutcomeKind],
      [FileStorageKind, isFileStorageKind],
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
    assert.equal(isConsoleTab(SettingsTab.Auth), true);
    assert.equal(isConsoleTab('people'), false);
    assert.equal(isConsoleTab('ai'), false);
    assert.equal(isAuditFilter('errors'), false);
    assert.equal(isSettingsTab(ConsoleTab.Documents), false);
    assert.equal(isSettingsTab(ConsoleTab.Secrets), false);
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

  it('classifies and formats auth activity entries, user agents, and safe redirects', () => {
    assert.equal(isAuditSession(makeAudit({ action: 'session.login' })), true);
    assert.equal(isAuditSession(makeAudit({ action: 'session.backchannel_logout' })), true);
    assert.equal(isAuditIdentity(makeAudit({ action: 'identity.linked' })), true);
    assert.equal(isAuditIdentity(makeAudit({ action: 'invite.redeemed' })), true);
    assert.equal(isAuditIdentity(makeAudit({ action: 'user.provisioned' })), true);
    assert.equal(isAuditError(makeAudit({ action: 'session.login_failed' })), true);
    assert.equal(isAuditError(makeAudit({ action: 'session.login', details: { ok: false } })), true);
    assert.equal(isAuditError(makeAudit({ action: 'session.login', details: { ok: true } })), false);

    assert.equal(formatActivitySentence(makeAudit({ action: 'session.login' })), 'Signed in');
    assert.equal(
      formatActivitySentence(makeAudit({ action: 'session.login', provider_id: 'rauthy' })),
      'Signed in via rauthy',
    );
    assert.equal(
      formatActivitySentence(
        makeAudit({ action: 'session.revoked_all', details: { revoked_count: 1 } }),
      ),
      'Signed out 1 browser session',
    );
    assert.equal(
      formatActivitySentence(
        makeAudit({ action: 'session.backchannel_logout', provider_id: 'rauthy' }),
      ),
      'Signed out by rauthy (back-channel logout)',
    );
    assert.equal(
      formatActivitySentence(makeAudit({ action: 'identity.linked', provider_id: 'keycloak' })),
      'Linked keycloak identity',
    );
    assert.equal(
      formatActivitySentence(makeAudit({ action: 'identity.unlinked' })),
      'Unlinked sign-in identity',
    );
    assert.equal(formatUserAgentLabel('  '), 'Browser session');
    assert.equal(formatUserAgentLabel('Mozilla/5.0'), 'Mozilla/5.0');

    assert.equal(
      buildSafeReauthHref('/login?provider=rauthy&fresh=1', '/?tab=auth'),
      '/login?provider=rauthy&fresh=1&return_to=%2F%3Ftab%3Dauth',
    );
    assert.equal(buildSafeReauthHref('//evil.example/login', '/'), null);
    assert.equal(buildSafeReauthHref('https://evil.example/login', '/'), null);
    assert.equal(isSafeExternalNavUrl('https://idp.example.com/logout'), true);
    assert.equal(isSafeExternalNavUrl('/logout-complete'), true);
    assert.equal(isSafeExternalNavUrl('//evil.example/logout'), false);
    assert.equal(isSafeExternalNavUrl('http://localhost:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://LOCALHOST:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://127.0.0.1:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://127.0.0.2:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://127.255.255.254/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://[::1]:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://[0:0:0:0:0:0:0:1]:8085/auth'), true);
    assert.equal(isSafeExternalNavUrl('http://[::2]:8085/auth'), false);
    assert.equal(isSafeExternalNavUrl('http://128.0.0.1:8085/auth'), false);
    assert.equal(isSafeExternalNavUrl('http://127.0.0.1.evil.example/auth'), false);
    assert.equal(isSafeExternalNavUrl('http://evil.example/auth'), false);
    assert.equal(isSafeExternalNavUrl('javascript:alert(1)'), false);
  });

  it('resolves email documents and matching sources by external_key prefix or body Source-ID', () => {
    const src = makeSource({ id: '0194f0a0-1111-7222-8333-444455556666' });
    assert.equal(isEmailDocument({ external_key: 'email:0194f0a01111:42', tags: [] }), true);
    assert.equal(isEmailDocument({ external_key: null, tags: ['email'] }), true);
    assert.equal(isEmailDocument({ external_key: 'passport-2026', tags: ['travel'] }), false);

    assert.equal(extractSourcePrefix('email:0194F0A01111:42'), '0194f0a01111');
    assert.equal(extractSourcePrefix('email:short:42'), null);
    assert.equal(extractSourcePrefix('paperless:123'), null);

    assert.equal(
      resolveDocumentSource({ external_key: 'email:0194f0a01111:42' }, [src]),
      src,
    );
    assert.equal(
      resolveDocumentSource(
        {
          external_key: 'email:legacy:42',
          body: '- **Source-ID:** `0194f0a0-1111-7222-8333-444455556666`',
        },
        [src],
      ),
      src,
    );
    assert.equal(resolveDocumentSource({ external_key: 'note:1' }, [src]), null);

    const err = new ApiError('Conflict', 409, 'version_conflict', '/login?fresh=1');
    assert.equal(err.status, 409);
    assert.equal(err.code, 'version_conflict');
    assert.equal(err.reauthUrl, '/login?fresh=1');
    assert.equal(err.message, 'Conflict');
  });
});

describe('search matches', () => {
  it('distinguishes a protected file, a PDF page and a hidden field', () => {
    const file = { file_id: 'attachment', filename: 'report.pdf' };
    assert.equal(matchLabel({ kind: 'file', ...file, page: 2 }), 'File: report.pdf (page 2)');
    assert.equal(matchLabel({ kind: 'secret_file', ...file }), 'Secret file: report.pdf');
    assert.equal(matchLabel({ kind: 'secret_file', ...file, page: 3 }), 'Secret file: report.pdf (page 3)');
    assert.equal(matchLabel({ kind: 'secret_field', key: 'wifi_password' }), 'Secret field: wifi_password');
  });
});
