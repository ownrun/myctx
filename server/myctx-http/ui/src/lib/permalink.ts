import {
  assertNever,
  AuditFilter,
  ConsoleTab,
  ContentOriginFilter,
  ContentSort,
  FeedStatusFilter,
  HistoryViewMode,
  isConsoleTab,
  isContentOriginFilter,
  isContentSort,
  isFeedStatusFilter,
  isHistoryViewMode,
  isReaderSubTab,
  MAX_FILTER_TAGS,
  ReaderSubTab,
} from '../types.ts';

export type AccessRoute = {
  directory: 'agents' | 'fields';
  selected: string;
  connection: string;
};

export function accessHref(directory: AccessRoute['directory'], selected = '', connection = '') {
  const byAgent = directory === 'agents';
  const params = new URLSearchParams({ tab: byAgent ? ConsoleTab.Agents : ConsoleTab.Secrets });
  if (selected) {
    params.set(byAgent ? 'agent' : 'field', selected);
    if (byAgent && connection) params.set('connection', connection);
  }
  return '/?' + params.toString();
}

export interface PermalinkState {
  access: AccessRoute;
  tab: ConsoleTab;
  space: string;
  tags: string[];
  q: string;
  fileKind: string;
  origin: ContentOriginFilter;
  src: string;
  expiring: boolean;
  archived: boolean;
  sort: ContentSort;
  document: string | null;
  mode: 'split' | 'focus';
  view: ReaderSubTab;
  v: number | null;
  cmp: number | null;
  hmode: HistoryViewMode;
  source: string | null;
  circle: string | null;
  feedStatus: FeedStatusFilter;
  link: string | null;
  audit: AuditFilter;
  draft: string | null;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_PREFIX_RE = /^[0-9a-f]{8,32}$/i;
const CIRCLE_SLUG_RE = /^[a-z][a-z0-9_-]{0,62}$/;
const INT_RE = /^\d+$/;
const MAX_QUERY_LEN = 200;
const MAX_SPACE_LEN = 64;
const MAX_VERSION = 100_000;
const MAX_RETURN_TO_LEN = 1024;

function parsePositiveInt(raw: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!INT_RE.test(trimmed)) return null;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_VERSION) return null;
  return n;
}

function parseUuid(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  return UUID_RE.test(trimmed) ? trimmed : null;
}

function parseAudit(raw: string | null): AuditFilter {
  const norm = (raw ?? '').trim().toLowerCase();
  if (norm === AuditFilter.Sessions || norm === 'session' || norm === 'auth') {
    return AuditFilter.Sessions;
  }
  if (norm === AuditFilter.Identities || norm === 'identity') {
    return AuditFilter.Identities;
  }
  return AuditFilter.All;
}

function parseFeedStatus(raw: string | null): FeedStatusFilter {
  const norm = (raw ?? '').trim().toLowerCase();
  return isFeedStatusFilter(norm) ? norm : FeedStatusFilter.New;
}

export function defaultPermalinkState(): PermalinkState {
  return {
    tab: ConsoleTab.Documents,
    access: { directory: 'fields', selected: '', connection: '' },
    space: '',
    tags: [],
    q: '',
    fileKind: '',
    origin: ContentOriginFilter.All,
    src: '',
    expiring: false,
    archived: false,
    sort: ContentSort.Default,
    document: null,
    mode: 'split',
    view: ReaderSubTab.Read,
    v: null,
    cmp: null,
    hmode: HistoryViewMode.Compare,
    source: null,
    circle: null,
    feedStatus: FeedStatusFilter.New,
    link: null,
    audit: AuditFilter.All,
    draft: null,
  };
}

export function parsePermalink(search: string): PermalinkState {
  const params = new URLSearchParams(search);
  const state = defaultPermalinkState();

  const rawTab = (params.get('tab') ?? '').trim().toLowerCase();
  if (isConsoleTab(rawTab)) {
    state.tab = rawTab;
  } else if (rawTab === 'overview' || rawTab === 'items') {
    state.tab = ConsoleTab.Documents;
  } else if (rawTab === 'ai' || rawTab === 'activity') {
    state.tab = ConsoleTab.Auth;
  }

  if (state.tab === ConsoleTab.Secrets || state.tab === ConsoleTab.Agents) {
    const digest = (key: string) => {
      const value = params.get(key) ?? '';
      return /^[0-9a-f]{64}$/.test(value) ? value : '';
    };
    const field = digest('field');
    const agent = digest('agent');
    // Old secret-directory agent links now open the same agent as the sidebar.
    if (state.tab === ConsoleTab.Agents || (agent && !field && params.get('view') !== 'shared')) {
      state.tab = ConsoleTab.Agents;
      state.access = { directory: 'agents', selected: agent, connection: agent ? digest('connection') : '' };
    } else {
      state.access = { directory: 'fields', selected: field, connection: '' };
    }
  }

  const rawDraft = params.get('draft')?.trim() || null;
  if (rawDraft) {
    state.draft = rawDraft;
  }

  const rawSpace = (params.get('space') ?? '').trim();
  if (rawSpace) {
    state.space = rawSpace.slice(0, MAX_SPACE_LEN);
  }

  const rawTags = params.get('tags') ?? '';
  if (rawTags) {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const part of rawTags.split(',')) {
      const cleaned = part.trim().toLowerCase();
      if (cleaned && !seen.has(cleaned)) {
        seen.add(cleaned);
        out.push(cleaned);
        if (out.length >= MAX_FILTER_TAGS) break;
      }
    }
    state.tags = out;
  }

  const rawQ = (params.get('q') ?? '').trim();
  if (rawQ) {
    state.q = rawQ.slice(0, MAX_QUERY_LEN);
  }

  const kind = params.get('kind');
  if (state.tab === 'files' && kind && ['pdf', 'image', 'text', 'other'].includes(kind)) {
    state.fileKind = kind;
  }

  const rawOrigin = (params.get('origin') ?? '').trim().toLowerCase();
  if (rawOrigin && isContentOriginFilter(rawOrigin)) {
    state.origin = rawOrigin;
  }

  const rawSrc = (params.get('src') ?? '').trim().toLowerCase();
  if (HEX_PREFIX_RE.test(rawSrc)) {
    state.src = rawSrc;
  }

  state.expiring = params.get('expiring') === '1';
  state.archived = params.get('archived') === '1';

  const rawSort = (params.get('sort') ?? '').trim().toLowerCase();
  if (rawSort && isContentSort(rawSort)) {
    state.sort = rawSort;
  }

  // Existing Markdown and bookmarks can contain the old query key.
  state.document = parseUuid(params.get('document') ?? params.get('item'));

  // Silently tolerate legacy &mode=focus permalinks from v2
  const rawMode = (params.get('mode') ?? '').trim().toLowerCase();
  if (rawMode === 'focus') {
    state.mode = 'focus';
  }

  const rawView = (params.get('view') ?? '').trim().toLowerCase();
  if (rawView === 'links') {
    state.view = ReaderSubTab.Relations;
  } else if (isReaderSubTab(rawView)) {
    state.view = rawView;
  }

  state.v = parsePositiveInt(params.get('v'));
  state.cmp = parsePositiveInt(params.get('cmp'));

  const rawHmode = (params.get('hmode') ?? '').trim().toLowerCase();
  if (isHistoryViewMode(rawHmode)) {
    state.hmode = rawHmode;
  }

  const rawSource = (params.get('source') ?? '').trim().toLowerCase();
  if (rawSource === 'new') {
    state.source = 'new';
  } else {
    state.source = parseUuid(rawSource);
  }

  const rawCircle = (params.get('circle') ?? '').trim().toLowerCase();
  if (rawCircle === 'new' || CIRCLE_SLUG_RE.test(rawCircle)) {
    state.circle = rawCircle;
  }

  state.feedStatus = parseFeedStatus(params.get('status'));
  state.link = parseUuid(params.get('link'));
  const rawAuditParam = params.get('audit');
  state.audit = parseAudit(rawAuditParam);

  // Any document or collection filter/sort param without explicit non-documents tab opens the documents workspace
  const hasContentParams =
    state.document !== null ||
    state.space.length > 0 ||
    state.tags.length > 0 ||
    state.q.length > 0 ||
    state.origin.length > 0 ||
    state.src.length > 0 ||
    state.expiring ||
    state.archived ||
    state.sort.length > 0;
  if (!rawTab && hasContentParams) {
    state.tab = ConsoleTab.Documents;
  }

  return state;
}

export function buildPermalink(state: PermalinkState): string {
  const params = new URLSearchParams();

  if (state.draft) {
    params.set('draft', state.draft);
    return `/?${params.toString()}`;
  }

  switch (state.tab) {
    case ConsoleTab.Files:
      params.set('tab', ConsoleTab.Files);
      if (state.q.trim()) params.set('q', state.q.trim().slice(0, MAX_QUERY_LEN));
      if (state.space) params.set('space', state.space);
      if (state.fileKind) params.set('kind', state.fileKind);
      return `/?${params.toString()}`;
    case ConsoleTab.Feed: {
      params.set('tab', ConsoleTab.Feed);
      if (state.source && state.source !== 'new') {
        params.set('source', state.source);
      }
      if (state.feedStatus !== FeedStatusFilter.New) {
        params.set('status', state.feedStatus);
      }
      const q = state.q.trim().slice(0, MAX_QUERY_LEN);
      if (q) params.set('q', q);
      if (state.link) params.set('link', state.link);
      return `/?${params.toString()}`;
    }

    case ConsoleTab.Circles:
      params.set('tab', ConsoleTab.Circles);
      if (state.circle && (state.circle === 'new' || CIRCLE_SLUG_RE.test(state.circle))) {
        params.set('circle', state.circle);
      }
      return `/?${params.toString()}`;

    case ConsoleTab.Sources:
      params.set('tab', ConsoleTab.Sources);
      if (state.source) {
        params.set('source', state.source);
      }
      return `/?${params.toString()}`;

    case ConsoleTab.Agents:
      return accessHref('agents', state.access.selected, state.access.connection);

    case ConsoleTab.Secrets:
      return accessHref('fields', state.access.selected);

    case ConsoleTab.Auth:
      params.set('tab', ConsoleTab.Auth);
      if (state.audit !== AuditFilter.All) {
        params.set('audit', state.audit);
      }
      return `/?${params.toString()}`;

    case ConsoleTab.Documents: {
      if (state.space) params.set('space', state.space);
      if (state.tags.length > 0) params.set('tags', state.tags.slice(0, MAX_FILTER_TAGS).join(','));
      const q = state.q.trim().slice(0, MAX_QUERY_LEN);
      if (q) params.set('q', q);
      if (state.origin) params.set('origin', state.origin);
      if (state.src && HEX_PREFIX_RE.test(state.src)) {
        params.set('src', state.src.toLowerCase());
      }
      if (state.expiring && !q) params.set('expiring', '1');
      if (state.archived) params.set('archived', '1');
      if (state.sort) params.set('sort', state.sort);

      if (state.document) {
        params.set('document', state.document);
        if (state.view !== ReaderSubTab.Read) params.set('view', state.view);

        if (state.view === ReaderSubTab.History) {
          if (state.hmode === HistoryViewMode.Snapshot) {
            params.set('hmode', HistoryViewMode.Snapshot);
          }
          if (state.v !== null) params.set('v', String(state.v));
          if (state.hmode === HistoryViewMode.Compare && state.cmp !== null) {
            params.set('cmp', String(state.cmp));
          }
        }
      }

      const qs = params.toString();
      return qs ? `/?${qs}` : '/';
    }

    default:
      return assertNever(state.tab, 'Unhandled console tab');
  }
}

const ALLOWED_RETURN_HASH_RE =
  /^#(?:approval|shared)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function buildLoginReturnTo(search: string, hash = ''): string {
  const params = new URLSearchParams(search);
  params.delete('err');
  params.delete('msg');
  const qs = params.toString();
  const cleanHash = ALLOWED_RETURN_HASH_RE.test(hash.trim()) ? hash.trim() : '';
  if (!qs && !cleanHash) return '/';
  const full = qs ? `/?${qs}${cleanHash}` : `/${cleanHash}`;
  return full.length <= MAX_RETURN_TO_LEN ? full : '/';
}
