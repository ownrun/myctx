import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  AuditFilter,
  ConsoleTab,
  ContentOriginFilter,
  ContentSort,
  FeedStatusFilter,
  HistoryViewMode,
  ReaderSubTab,
} from '../types.ts';
import {
  accessHref,
  buildLoginReturnTo,
  buildPermalink,
  defaultPermalinkState,
  parsePermalink,
} from './permalink.ts';

const SAMPLE_UUID = '0194f0a0-1111-7222-8333-444455556666';
const SECOND_UUID = '0194f0a0-aaaa-7bbb-8ccc-ddddeeeeffff';

describe('parsePermalink and buildPermalink', () => {
  it('reads old bookmarks and gives an explicit document parameter precedence', () => {
    const old = parsePermalink(`?tab=items&item=${SAMPLE_UUID}&view=files`);
    assert.equal(buildPermalink(old), `/?document=${SAMPLE_UUID}&view=files`);
    assert.equal(parsePermalink(`?item=${SAMPLE_UUID}&document=${SECOND_UUID}`).document, SECOND_UUID);
    assert.equal(parsePermalink(`?item=${SAMPLE_UUID}&document=bad`).document, null);
    assert.equal(parsePermalink('?item=bad').document, null);
  });

  it('keeps agent limits separate from approval links', () => {
    const id = '1'.repeat(64);
    const path = '/?tab=agents&agent=' + id;
    assert.equal(buildPermalink(parsePermalink(path.slice(1))), path);
    assert.equal(buildPermalink(parsePermalink('?tab=agents&agent=pi')), '/?tab=agents');
    assert.equal(buildPermalink(parsePermalink('?tab=agents&field=' + id)), '/?tab=agents');
  });

  it('returns default state for empty query and serializes to root path', () => {
    const state = parsePermalink('');
    assert.deepEqual(state, defaultPermalinkState());
    assert.equal(buildPermalink(state), '/');
  });

  it('keeps file filters on back navigation without leaking document filters', () => {
    const state = { ...defaultPermalinkState(), tab: ConsoleTab.Files, space: 'home', q: 'policy', fileKind: 'pdf' };
    const url = buildPermalink({ ...state, tags: ['ignored'], document: SAMPLE_UUID });
    assert.deepEqual(parsePermalink(url.slice(1)), state);
    assert.equal(parsePermalink('?tab=files&kind=unknown').fileKind, '');
  });

  it('roundtrips documents filters, sorting, and document history comparison', () => {
    const url = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Documents,
      space: 'family',
      tags: ['passport', 'travel'],
      q: 'renewal',
      origin: ContentOriginFilter.Email,
      src: '0194f0a01111',
      archived: true,
      sort: ContentSort.Updated,
      document: SAMPLE_UUID,
      view: ReaderSubTab.History,
      hmode: HistoryViewMode.Compare,
      v: 4,
      cmp: 2,
    });

    const parsed = parsePermalink(url.slice(1));
    assert.equal(parsed.tab, ConsoleTab.Documents);
    assert.equal(parsed.space, 'family');
    assert.deepEqual(parsed.tags, ['passport', 'travel']);
    assert.equal(parsed.q, 'renewal');
    assert.equal(parsed.origin, ContentOriginFilter.Email);
    assert.equal(parsed.src, '0194f0a01111');
    assert.equal(parsed.archived, true);
    assert.equal(parsed.sort, ContentSort.Updated);
    assert.equal(parsed.document, SAMPLE_UUID);
    assert.equal(parsed.view, ReaderSubTab.History);
    assert.equal(parsed.hmode, HistoryViewMode.Compare);
    assert.equal(parsed.v, 4);
    assert.equal(parsed.cmp, 2);
    assert.equal(buildPermalink(parsed), url);
  });

  it('omits cmp in snapshot history mode and drops expiring when q is set', () => {
    const url = buildPermalink({
      ...defaultPermalinkState(),
      q: 'lease',
      expiring: true,
      document: SAMPLE_UUID,
      view: ReaderSubTab.History,
      hmode: HistoryViewMode.Snapshot,
      v: 3,
      cmp: 1,
    });
    assert.equal(
      url,
      `/?q=lease&document=${SAMPLE_UUID}&view=history&hmode=snapshot&v=3`,
    );
  });

  it('opens secret access independently of Account', () => {
    const state = parsePermalink('?tab=secrets');
    assert.equal(state.tab, ConsoleTab.Secrets);
    assert.equal(buildPermalink(state), '/?tab=secrets');
  });

  it('roundtrips agent, connection and shared field links without names or search text', () => {
    const a = 'a'.repeat(64);
    const b = 'b'.repeat(64);
    assert.equal(accessHref('agents', a), '/?tab=agents&agent=' + a);
    assert.equal(buildPermalink(parsePermalink('?tab=secrets&agent=' + a + '&connection=' + b)),
      accessHref('agents', a, b));
    assert.equal(buildPermalink(parsePermalink('?tab=secrets&view=shared')), '/?tab=secrets');
    for (const url of [accessHref('agents', a), accessHref('agents', a, b),
      accessHref('fields'), accessHref('fields', a)]) {
      const state = parsePermalink(url.slice(1));
      assert.equal(buildPermalink({ ...state, q: 'private' }), url);
      assert.equal(buildLoginReturnTo(url.slice(1)), url);
    }
    assert.equal(buildPermalink(parsePermalink('?tab=secrets&agent=name&connection=' + b)), '/?tab=secrets');
    assert.equal(buildPermalink(parsePermalink('?tab=secrets&field=' + a + '&connection=' + b)), accessHref('fields', a));
  });

  it('roundtrips feed, circles, sources, auth, and draft tabs', () => {
    const feedUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Feed,
      source: SAMPLE_UUID,
      feedStatus: FeedStatusFilter.Imported,
      q: 'invoice',
      link: SECOND_UUID,
    });
    const feedParsed = parsePermalink(feedUrl.slice(1));
    assert.equal(feedParsed.tab, ConsoleTab.Feed);
    assert.equal(feedParsed.source, SAMPLE_UUID);
    assert.equal(feedParsed.feedStatus, FeedStatusFilter.Imported);
    assert.equal(feedParsed.q, 'invoice');
    assert.equal(feedParsed.link, SECOND_UUID);

    const circleUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Circles,
      circle: 'family-home',
    });
    assert.equal(parsePermalink(circleUrl.slice(1)).circle, 'family-home');

    const sourceUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Sources,
      source: 'new',
    });
    assert.equal(parsePermalink(sourceUrl.slice(1)).source, 'new');

    assert.equal(
      buildPermalink({ ...defaultPermalinkState(), tab: ConsoleTab.Auth }),
      '/?tab=auth',
    );

    const actUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Auth,
      audit: AuditFilter.Sessions,
    });
    assert.equal(actUrl, '/?tab=auth&audit=sessions');
    assert.equal(parsePermalink(actUrl.slice(1)).audit, AuditFilter.Sessions);

    const identUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Auth,
      audit: AuditFilter.Identities,
    });
    assert.equal(identUrl, '/?tab=auth&audit=identities');
    assert.equal(parsePermalink(identUrl.slice(1)).audit, AuditFilter.Identities);

    const draftUrl = buildPermalink({
      ...defaultPermalinkState(),
      draft: 'tok_abc123',
    });
    assert.equal(draftUrl, '/?draft=tok_abc123');
    assert.equal(parsePermalink(draftUrl.slice(1)).draft, 'tok_abc123');
  });

  it('supports legacy aliases and fails safe on invalid enum or malformed parameters', () => {
    const legacyAudit = parsePermalink('?tab=activity&audit=auth');
    assert.equal(legacyAudit.tab, ConsoleTab.Auth);
    assert.equal(legacyAudit.audit, AuditFilter.Sessions);

    const legacyErrors = parsePermalink('?tab=activity&audit=errors');
    assert.equal(legacyErrors.tab, ConsoleTab.Auth);
    assert.equal(legacyErrors.audit, AuditFilter.All);

    const legacyAi = parsePermalink('?tab=ai');
    assert.equal(legacyAi.tab, ConsoleTab.Auth);

    const legacyPeople = parsePermalink('?tab=people');
    assert.equal(legacyPeople.tab, ConsoleTab.Documents);

    const legacyLinks = parsePermalink(`?tab=overview&document=${SAMPLE_UUID}&view=links&mode=focus`);
    assert.equal(legacyLinks.tab, ConsoleTab.Documents);
    assert.equal(legacyLinks.view, ReaderSubTab.Relations);
    assert.equal(legacyLinks.mode, 'focus');

    const filesUrl = buildPermalink({
      ...defaultPermalinkState(),
      tab: ConsoleTab.Documents,
      document: SAMPLE_UUID,
      view: ReaderSubTab.Files,
    });
    assert.equal(filesUrl, `/?document=${SAMPLE_UUID}&view=files`);
    assert.equal(parsePermalink(filesUrl.slice(1)).view, ReaderSubTab.Files);

    const invalid = parsePermalink(
      '?tab=nonexistent&sort=bogus&origin=sms&status=deleted&view=admin&hmode=raw' +
        '&audit=unknown&document=not-a-uuid&v=0&cmp=999999&src=xyz&circle=BAD!' +
        '&tags=a,b,c,d,e,f,g,h,i,j,k,a',
    );
    assert.equal(invalid.tab, ConsoleTab.Documents);
    assert.equal(invalid.sort, ContentSort.Default);
    assert.equal(invalid.origin, ContentOriginFilter.All);
    assert.equal(invalid.feedStatus, FeedStatusFilter.New);
    assert.equal(invalid.view, ReaderSubTab.Read);
    assert.equal(invalid.hmode, HistoryViewMode.Compare);
    assert.equal(invalid.audit, AuditFilter.All);
    assert.equal(invalid.document, null);
    assert.equal(invalid.v, null);
    assert.equal(invalid.cmp, null);
    assert.equal(invalid.src, '');
    assert.equal(invalid.circle, null);
    assert.deepEqual(invalid.tags, ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j']);
  });

  it('builds safe login return_to paths without flash params or oversized queries', () => {
    assert.equal(buildLoginReturnTo(''), '/');
    assert.equal(buildLoginReturnTo('?err=denied&msg=hi'), '/');
    assert.equal(
      buildLoginReturnTo(`?tab=documents&document=${SAMPLE_UUID}&err=expired`),
      `/?tab=documents&document=${SAMPLE_UUID}`,
    );
    assert.equal(
      buildLoginReturnTo('?tab=secrets', `#approval-${SAMPLE_UUID}`),
      `/?tab=secrets#approval-${SAMPLE_UUID}`,
    );
    assert.equal(
      buildLoginReturnTo('?tab=secrets', `#shared-${SECOND_UUID}`),
      `/?tab=secrets#shared-${SECOND_UUID}`,
    );
    assert.equal(buildLoginReturnTo('?tab=secrets', '#arbitrary-hash'), '/?tab=secrets');
    assert.equal(buildLoginReturnTo(`?q=${'x'.repeat(1200)}`), '/');
  });
});
