export type SourceKind = 'imap' | 'paperless';
export type TlsMode = 'implicit' | 'starttls';
export type SyncMode = 'manual' | 'auto';
export type ItemAccessLevel = 'owner' | 'write' | 'read';
export type AclRole = 'owner' | 'write' | 'read';
export type CircleLinkAccess = 'write' | 'read';
export type SettingsTab = 'auth' | 'ai' | 'sources' | 'circles' | 'people' | 'activity';
export type ConsoleTab = 'items' | 'feed' | SettingsTab;
export type FeedStatusFilter = 'new' | 'imported' | 'dismissed' | 'all';
export type AuditFilter = 'all' | 'auth' | 'sources' | 'errors';
export type PresetId = 'gmail' | 'fastmail' | 'icloud' | 'custom';
export type BusyKind = 'sync' | 'test' | 'toggle' | 'delete';
export type ContentMode = 'browse' | 'search' | 'expiring';
export type ContentOriginFilter = '' | 'email' | 'note';
export type ContentSort = '' | 'updated' | 'created' | 'title' | 'expiring' | 'version';
export type ReaderSubTab = 'read' | 'secret' | 'history' | 'relations' | 'access';
export type HistoryViewMode = 'compare' | 'snapshot';
export type AttachmentPreviewKind = 'image' | 'pdf' | 'text' | null;
export type RelatedItemKind = 'predecessor' | 'reference' | 'shared_tags';
export type RelatedItemDirection = 'outgoing' | 'incoming';

export interface TraversalCrumb {
  id: string;
  title: string;
}

export interface ContentSpaceStat {
  space: string;
  item_count: number;
  latest_updated_at: string | null;
}

export interface ContentCircleSummary {
  circle: string;
  role: string;
  auto_co_own: boolean;
  description: string | null;
  member_count: number;
  item_count: number;
}

export interface ContentTagStat {
  tag: string;
  item_count: number;
}

export interface ContentOverviewResponse {
  allowed_spaces: string[];
  can_access_vault: boolean;
  total_items: number;
  expiring_soon_count: number;
  email_count?: number;
  archived_count?: number;
  spaces: ContentSpaceStat[];
  circles?: ContentCircleSummary[];
  tags: ContentTagStat[];
}

export interface ContentSnippetSegment {
  text: string;
  highlight: boolean;
}

export interface ContentItemSummary {
  id: string;
  space: string;
  title: string;
  snippet: string;
  snippet_segments?: ContentSnippetSegment[] | null;
  tags: string[];
  external_key: string | null;
  starts_on: string | null;
  ends_on: string | null;
  days_left: number | null;
  version: number;
  updated_at: string;
  archived_at: string | null;
  file_count: number;
  has_secret: boolean;
  my_access?: ItemAccessLevel;
  score: number | null;
  match_type: string | null;
}

export interface ContentItemsResponse {
  mode: ContentMode;
  sort?: string;
  items: ContentItemSummary[];
  related_tags?: ContentTagStat[];
  has_more: boolean;
  next_offset: number | null;
}

export interface ContentFile {
  id: string;
  filename: string;
  description: string | null;
  mime_type: string;
  external_uri: string | null;
  size_bytes: number | null;
  downloadable: boolean;
  preview_kind?: AttachmentPreviewKind;
  created_at: string;
}

export interface ContentFileTextResponse {
  id: string;
  filename: string;
  mime_type: string;
  text: string;
  truncated: boolean;
  total_bytes: number;
}

export interface ContentItemDetail {
  id: string;
  space: string;
  title: string;
  body: string;
  body_total_chars: number;
  body_offset: number;
  body_truncated: boolean;
  next_body_offset: number | null;
  tags: string[];
  external_key: string | null;
  starts_on: string | null;
  ends_on: string | null;
  days_left: number | null;
  version: number;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  has_secret: boolean;
  secret_version?: number | null;
  can_reveal_secret?: boolean;
  can_manage_secret?: boolean;
  my_access?: ItemAccessLevel;
  members?: ContentAccessMember[];
  circles?: ContentAccessCircle[];
  files: ContentFile[];
}

export interface CircleMemberView {
  member: string;
  role: AclRole;
  joined_at: string;
}

export interface CircleView {
  name: string;
  description: string;
  auto_co_own: boolean;
  my_role: AclRole | '';
  item_count: number;
  members: CircleMemberView[];
  created_at: string;
  archived_at: string | null;
}

export interface CirclesListResponse {
  circles: CircleView[];
  known_users: string[];
}

export interface CircleEnvelope {
  circle: CircleView;
}

export interface RemoveCircleMemberResponse {
  removed: boolean;
  detached_item_count: number;
  circle?: CircleView | null;
}

export interface ItemAclMutationResponse {
  item_id: string;
  my_access: ItemAccessLevel | null;
  members: ContentAccessMember[];
  circles: ContentAccessCircle[];
  has_secret: boolean;
}

export interface SecretRevealResponse {
  item_id: string;
  space: string;
  version: number;
  latest_version: number;
  is_historical: boolean;
  updated_by: string;
  updated_at: string;
  data: Record<string, unknown>;
}

export interface SecretVersionMeta {
  version: number;
  changed_by: string;
  changed_at: string;
}

export interface SecretVersionsResponse {
  item_id: string;
  latest_version: number | null;
  versions: SecretVersionMeta[];
}

export interface PutSecretResponse {
  item_id: string;
  version: number;
  updated_by: string;
  updated_at: string;
}

export interface MoveSpaceResponse {
  item_id: string;
  space: string;
  version: number;
  updated_at: string;
  my_access: ItemAccessLevel | null;
  members: ContentAccessMember[];
  circles: ContentAccessCircle[];
  has_secret: boolean;
}

export interface ContentItemMutationResponse {
  id: string;
  version: number;
  archived_at: string | null;
  changed: boolean;
}

export interface ContentBulkArchiveResponse {
  archived_ids: string[];
  already_archived_ids: string[];
  skipped_ids: string[];
}

export type EmailImportStatus = 'new' | 'imported' | 'archived' | 'dismissed';
export type ImportEmailOutcomeKind = 'created' | 'existing' | 'archived_skip';

export interface EmailFeedHit extends SearchEmailHit {
  kind?: SourceKind;
  source_id: string;
  source_name: string;
  folder: string;
  uidvalidity: number;
  doc_id?: number | null;
  correspondent?: string | null;
  document_type?: string | null;
  paperless_tags?: string[];
  original_file_name?: string | null;
  external_uri?: string | null;
}

export interface PaperlessPreviewOutcome {
  source_id: string;
  source_name: string;
  doc_id: number;
  title: string;
  correspondent: string | null;
  document_type: string | null;
  tags: string[];
  created: string | null;
  archive_serial_number: number | null;
  original_file_name: string | null;
  external_key: string;
  external_uri: string;
  import_status: EmailImportStatus;
  existing_item_id: string | null;
  existing_space: string | null;
  content: string;
  content_total_chars: number;
  content_truncated: boolean;
  default_save_pdf?: boolean;
}

export interface SourceTestResponse {
  folders?: string[];
  document_count?: number;
  tags?: string[];
}

export interface EmailFeedSourceStatus {
  source_id: string;
  source_name: string;
  folder: string;
  uidvalidity: number | null;
  ok: boolean;
  error: string | null;
  hit_count: number;
  new_count?: number;
}

export interface FeedStats {
  totalNew: number;
  bySource: Record<string, number>;
}

export interface EmailFeedCounts {
  new: number;
  imported: number;
  dismissed: number;
  archived: number;
  total: number;
}

export interface EmailFeedResponse {
  cached: boolean;
  sources: EmailFeedSourceStatus[];
  counts: EmailFeedCounts;
  messages: EmailFeedHit[];
  next_before: string | null;
  has_more: boolean;
}

export interface EmailDismissResponse {
  source_id: string;
  external_key: string;
  import_status: EmailImportStatus;
}

export interface EmailThreadMember {
  uid: number;
  uidvalidity: number;
  folder: string;
  from: string;
  subject: string;
  date: string | null;
  has_attachments: boolean;
  external_key: string | null;
  import_status: EmailImportStatus;
  existing_item_id: string | null;
  existing_space: string | null;
  matched?: boolean;
}

export interface SearchEmailHit {
  uid: number;
  from: string;
  to: string;
  subject: string;
  date: string | null;
  message_id: string | null;
  size_bytes: number;
  unseen: boolean;
  has_attachments: boolean;
  external_key: string | null;
  import_status: EmailImportStatus;
  existing_item_id: string | null;
  existing_space: string | null;
  thread_id?: string | null;
  thread_count?: number;
  thread_participants?: string[];
  thread_messages?: EmailThreadMember[];
}

export interface SearchEmailsOutcome {
  source_id: string;
  source_name: string;
  folder: string;
  uidvalidity: number;
  total_matches: number;
  messages: SearchEmailHit[];
}

export interface EmailAttachmentInfo {
  filename: string;
  mime_type: string;
  size_bytes: number;
  importable: boolean;
  is_inline?: boolean;
}

export interface GetEmailOutcome {
  source_id: string;
  source_name: string;
  folder: string;
  uid: number;
  uidvalidity: number;
  from: string;
  to: string | null;
  cc: string | null;
  reply_to: string | null;
  subject: string;
  date: string | null;
  message_id: string | null;
  external_key: string;
  import_status: EmailImportStatus;
  existing_item_id: string | null;
  existing_space: string | null;
  body: string;
  body_total_chars: number;
  body_truncated: boolean;
  attachments: EmailAttachmentInfo[];
}

export interface ImportEmailOutcome {
  outcome: ImportEmailOutcomeKind;
  item_id: string;
  space: string;
  title: string;
  external_key: string;
  attachments_saved: number;
  link_added: boolean;
}

export interface ImportEmailThreadOutcome extends ImportEmailOutcome {
  messages_imported?: number;
}

export interface ImporterLinkTarget {
  id: string;
  title: string;
  space: string;
}

export interface ContentVersionSummary {
  version: number;
  changed_at: string;
  changed_by: string;
  actor_app: string | null;
  change_reason: string | null;
  changed_fields: string[] | null;
  space: string;
  title: string;
  tags: string[];
  starts_on: string | null;
  ends_on: string | null;
  archived_at: string | null;
  body_chars: number;
}

export interface ContentVersionsResponse {
  item_id: string;
  current_version: number;
  hidden_earlier_versions: boolean;
  versions: ContentVersionSummary[];
}

export interface ContentVersionDetail {
  item_id: string;
  version: number;
  changed_at: string;
  changed_by: string;
  actor_app: string | null;
  change_reason: string | null;
  changed_fields: string[] | null;
  space: string;
  title: string;
  body: string;
  body_total_chars: number;
  body_offset: number;
  body_truncated: boolean;
  next_body_offset: number | null;
  tags: string[];
  starts_on: string | null;
  ends_on: string | null;
  archived_at: string | null;
}

export interface ContentAccessMember {
  member: string;
  role: string;
  from_version: number;
}

export interface ContentAccessCircle {
  circle: string;
  access: string;
  from_version: number;
}

export interface RelatedItemSummary {
  id: string;
  space: string;
  title: string;
  updated_at: string;
  archived_at: string | null;
  version: number;
  external_key: string | null;
  relation_kind: RelatedItemKind;
  direction?: RelatedItemDirection | null;
  shared_tags: string[];
}

export interface ContentItemLinkTarget {
  id: string;
  space: string;
  title: string;
  external_key: string | null;
  version: number;
  updated_at: string;
  archived_at: string | null;
}

export interface ContentItemLink {
  direction: 'outgoing' | 'incoming';
  relation: string;
  note: string;
  created_by: string;
  created_at: string;
  item: ContentItemLinkTarget;
}

export interface ContentRelationsResponse {
  item_id: string;
  access: {
    members: ContentAccessMember[];
    circles: ContentAccessCircle[];
  };
  links?: ContentItemLink[];
  related: RelatedItemSummary[];
}

export interface SourceDefaults {
  max_initial_messages: number;
  poll_interval_secs: number;
}

export interface Source {
  id: string;
  kind?: SourceKind | string;
  name: string;
  host: string;
  port: number;
  tls_mode: TlsMode;
  username: string;
  folders: string[];
  default_tags: string[];
  sender_rules_text: string;
  only_matching_rules: boolean;
  save_attachments: boolean;
  max_initial_messages: number;
  poll_interval_secs: number;
  sync_mode?: SyncMode;
  // Paperless-ngx fields
  base_url?: string;
  include_tags?: string[];
  save_pdf?: boolean;
  enabled: boolean;
  last_sync_at: string | null;
  last_sync_count: number;
  last_error: string | null;
}

export interface AuthProviderInfo {
  id: string;
  display_name: string;
  auto_provision: boolean;
}

export interface AuthProvidersResponse {
  providers: AuthProviderInfo[];
}

export interface MeSignedOut {
  authenticated: false;
  sources_enabled?: boolean;
  oidc_display_name?: string;
}

export interface MeSignedIn {
  authenticated: true;
  user_id?: string;
  user: string;
  display_name?: string;
  target_space: string;
  csrf_token: string;
  is_admin?: boolean;
  can_access_vault?: boolean;
  admin_ui_enabled?: boolean;
  oidc_display_name?: string;
  sources_enabled?: boolean;
  defaults?: SourceDefaults | null;
  sources: Source[];
}

export type MeResponse = MeSignedOut | MeSignedIn;

export interface SyncOutcome {
  source_name: string;
  owner_role: string;
  fetched_messages: number;
  imported_items: number;
  attached_files: number;
  skipped_filtered: number;
  skipped_oversized: number;
}

export interface ImapSourcePayload {
  kind?: 'imap';
  name: string;
  host: string;
  port: number;
  tls_mode: TlsMode;
  username: string;
  password: string;
  folders: string[];
  default_tags: string[];
  sender_rules_text: string;
  only_matching_rules: boolean;
  save_attachments: boolean;
  max_initial_messages: number;
  poll_interval_secs: number;
  sync_mode?: SyncMode;
  enabled: boolean;
}

export interface PaperlessSourcePayload {
  kind: 'paperless';
  name: string;
  base_url: string;
  api_token: string;
  default_tags: string[];
  include_tags: string[];
  save_pdf: boolean;
  sync_mode?: SyncMode;
  enabled: boolean;
}

export type SourcePayload = ImapSourcePayload | PaperlessSourcePayload;

export function getSourceKind(src: { kind?: string | null }): SourceKind {
  return src.kind === 'paperless' ? 'paperless' : 'imap';
}

export interface SourceDraft {
  source_id?: string | null;
  kind?: SourceKind | null;
  name?: string | null;
  base_url?: string | null;
  include_tags?: string[] | null;
  save_pdf?: boolean | null;
  host?: string | null;
  port?: number | null;
  tls_mode?: TlsMode | null;
  username?: string | null;
  folders?: string[] | null;
  default_tags?: string[] | null;
  sender_rules_text?: string | null;
  only_matching_rules?: boolean | null;
  save_attachments?: boolean | null;
  max_initial_messages?: number | null;
  poll_interval_secs?: number | null;
  sync_mode?: SyncMode | null;
  enabled?: boolean | null;
}

export type DraftResponse = { draft: SourceDraft } | SourceDraft;

export interface AuthKeysInfo {
  jwt_kid: string;
  jwt_alg: string;
  session_jti: string;
  enc_key_id?: string | null;
  enc_alg?: string | null;
}

export interface McpSessionView {
  family_id: string;
  client_id: string;
  client_name: string | null;
  scope: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
}

export interface AuditLogEntry {
  id: number;
  occurred_at: string;
  action: string;
  actor: string;
  source_id: string | null;
  auth_key_id: string | null;
  session_jti: string | null;
  enc_key_id: string | null;
  details: Record<string, unknown>;
}

export interface AuthInfoResponse {
  user: string;
  target_space: string;
  oidc_subject: string;
  oidc_issuer: string;
  mcp_url: string;
  keys: AuthKeysInfo;
  mcp_sessions: McpSessionView[];
  audit_log: AuditLogEntry[];
}

export interface UserIdentityView {
  issuer: string;
  subject: string;
  email: string;
  created_at: string;
  last_login_at: string | null;
}

export interface PendingInviteView {
  id: string;
  created_by: string;
  starter_circles: string[];
  expires_at: string;
  created_at: string;
}

export interface AdminUserView {
  user_id: string;
  username: string;
  display_name: string;
  can_access_vault: boolean;
  is_admin: boolean;
  enabled: boolean;
  tokens_valid_after: string | null;
  created_at: string;
  updated_at: string;
  identities: UserIdentityView[];
  active_invites: PendingInviteView[];
}

export interface CreatedInviteView {
  id: string;
  user_id: string;
  username: string;
  starter_circles: string[];
  expires_at: string;
  invite_url: string;
}

export interface AdminUsersListResponse {
  users: AdminUserView[];
  owned_circles: string[];
}

export interface AdminUserEnvelope {
  user: AdminUserView;
}

export interface CreateAdminUserResponse {
  user: AdminUserView;
  invite: CreatedInviteView | null;
}

export interface CreatedInviteEnvelope {
  invite: CreatedInviteView;
}

export interface RevokeUserSessionsResponse {
  revoked_refresh_tokens: number;
  tokens_valid_after: string;
}

export type ConfirmModalState =
  | { kind: 'delete-source'; source: Source }
  | { kind: 'revoke-session'; session: McpSessionView }
  | { kind: 'revoke-all-sessions'; count: number }
  | {
      kind: 'custom';
      title: string;
      body: string;
      confirmLabel: string;
      danger?: boolean;
      onConfirm: () => Promise<void> | void;
    };

export interface Flash {
  kind: 'ok' | 'err';
  text: string;
}

export interface ProviderPreset {
  id: PresetId;
  label: string;
  caption: string;
  host: string;
  port: number;
  tls_mode: TlsMode;
  suggestedName: string;
  hint: string;
}

export const PRESETS: ProviderPreset[] = [
  {
    id: 'gmail',
    label: 'Gmail / Workspace',
    caption: 'imap.gmail.com',
    host: 'imap.gmail.com',
    port: 993,
    tls_mode: 'implicit',
    suggestedName: 'Personal Gmail',
    hint: 'Gmail requires a 16-character App Password (Google Account -> Security -> App passwords).',
  },
  {
    id: 'fastmail',
    label: 'Fastmail',
    caption: 'imap.fastmail.com',
    host: 'imap.fastmail.com',
    port: 993,
    tls_mode: 'implicit',
    suggestedName: 'Fastmail',
    hint: 'Create an IMAP App Password in Fastmail Settings -> Privacy & Security -> Third-party apps.',
  },
  {
    id: 'icloud',
    label: 'iCloud',
    caption: 'imap.mail.me.com',
    host: 'imap.mail.me.com',
    port: 993,
    tls_mode: 'implicit',
    suggestedName: 'iCloud Mail',
    hint: 'Generate an App-Specific Password at account.apple.com -> Sign-In and Security.',
  },
  {
    id: 'custom',
    label: 'Custom IMAP',
    caption: 'Any IMAP server',
    host: '',
    port: 993,
    tls_mode: 'implicit',
    suggestedName: '',
    hint: 'Use your IMAP password or an app-specific password if 2FA is enabled.',
  },
];

export interface RuleRow {
  id: number;
  from: string;
  subject: string;
  tags: string;
  showSubject: boolean;
}

export function detectPresetFromEmail(email: string): PresetId | null {
  const at = email.lastIndexOf('@');
  if (at < 0) return null;
  const domain = email.slice(at + 1).trim().toLowerCase();
  if (domain === 'gmail.com' || domain === 'googlemail.com') return 'gmail';
  if (domain === 'icloud.com' || domain === 'me.com' || domain === 'mac.com') return 'icloud';
  if (domain === 'fastmail.com' || domain === 'fastmail.fm') return 'fastmail';
  return null;
}

export function suggestNameFromEmail(email: string, preset: PresetId): string {
  const trimmed = email.trim();
  const at = trimmed.lastIndexOf('@');
  if (at > 0 && at < trimmed.length - 1) {
    const domain = trimmed.slice(at + 1).toLowerCase();
    if (domain === 'gmail.com' || domain === 'googlemail.com') return 'Personal Gmail';
    if (domain === 'icloud.com' || domain === 'me.com' || domain === 'mac.com') return 'iCloud Mail';
    if (domain === 'fastmail.com' || domain === 'fastmail.fm') return 'Fastmail';
    const hostPart = domain.split('.')[0];
    if (hostPart) {
      return `${hostPart.charAt(0).toUpperCase()}${hostPart.slice(1)} Mail`;
    }
  }
  return PRESETS.find((p) => p.id === preset)?.suggestedName ?? '';
}

export function parseRulesTextToRows(text: string): RuleRow[] {
  const rows: RuleRow[] = [];
  let nextId = 1;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx < 0) continue;
    const matcher = line.slice(0, eqIdx).trim();
    const tags = line.slice(eqIdx + 1).trim();
    const pipeIdx = matcher.indexOf('|');
    const from = (pipeIdx >= 0 ? matcher.slice(0, pipeIdx) : matcher).trim();
    const subject = (pipeIdx >= 0 ? matcher.slice(pipeIdx + 1) : '').trim();
    rows.push({
      id: nextId++,
      from,
      subject,
      tags,
      showSubject: subject.length > 0,
    });
  }
  return rows;
}

export function serializeRuleRows(rows: RuleRow[]): string {
  const lines: string[] = [];
  for (const row of rows) {
    const from = row.from.trim();
    const subject = row.subject.trim();
    const tags = parseCsvList(row.tags, true).join(',');
    if (!from && !subject && !tags) continue;
    const matcher = subject ? `${from}|${subject}` : from;
    lines.push(`${matcher}=${tags}`);
  }
  return lines.join('\n');
}

export const PRESET_SUGGESTED_NAMES = new Set(
  PRESETS.map((p) => p.suggestedName).filter(Boolean),
);

export class ApiError extends Error {
  status: number;
  code: string | null;
  constructor(message: string, status: number, code: string | null = null) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: unknown;
    csrfToken?: string;
  } = {},
): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {};
  let serializedBody: string | undefined;

  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    headers['X-CSRF-Token'] = options.csrfToken ?? '';
    serializedBody = JSON.stringify(options.body ?? {});
  }

  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: serializedBody,
  });

  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const message =
      data &&
      typeof data === 'object' &&
      'error' in data &&
      data.error &&
      typeof data.error === 'object' &&
      'message' in data.error &&
      typeof data.error.message === 'string'
        ? data.error.message
        : `Request failed (${res.status})`;
    let code: string | null = null;
    if (data && typeof data === 'object') {
      if ('code' in data && typeof data.code === 'string') {
        code = data.code;
      } else if (
        'error' in data &&
        data.error &&
        typeof data.error === 'object' &&
        'code' in data.error &&
        typeof data.error.code === 'string'
      ) {
        code = data.error.code;
      }
    }
    throw new ApiError(message, res.status, code);
  }

  return data as T;
}

export async function copyValue(value: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      // Fall through to execCommand fallback (e.g. mobile Safari / denied clipboard permission).
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = value;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    try {
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, value.length);
      return document.execCommand('copy');
    } finally {
      document.body.removeChild(ta);
    }
  } catch {
    return false;
  }
}

export function parseCsvList(raw: string, lowercase: boolean): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const cleaned = lowercase ? part.trim().toLowerCase() : part.trim();
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export function detectPreset(host: string): PresetId {
  const normalized = host.trim().toLowerCase();
  const matched = PRESETS.find(
    (p) => p.id !== 'custom' && p.host === normalized,
  );
  return matched ? matched.id : 'custom';
}

export function shortId(val: string | null, len = 12): string {
  if (!val) return '\u2014';
  return val.length > len ? `${val.slice(0, len)}...` : val;
}

export function formatKindLabel(kind?: string): string {
  const normalized = (kind ?? 'imap').trim().toLowerCase();
  if (!normalized || normalized === 'imap') return 'IMAP';
  return normalized.replace(/_/g, ' ').toUpperCase();
}

export function formatRelativePast(iso: string | null, emptyLabel = 'Never'): string {
  if (!iso) return emptyLabel;
  const ts = new Date(iso);
  if (Number.isNaN(ts.getTime())) return iso;
  const diffSec = Math.floor((Date.now() - ts.getTime()) / 1000);
  if (diffSec >= 0 && diffSec < 60) return 'just now';
  if (diffSec >= 60 && diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec >= 3600 && diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec >= 86400 && diffSec < 604800) return `${Math.floor(diffSec / 86400)}d ago`;
  return ts.toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: ts.getFullYear() === new Date().getFullYear() ? undefined : 'numeric',
  });
}

export function formatRelativeFuture(iso: string): string {
  const ts = new Date(iso);
  if (Number.isNaN(ts.getTime())) return iso;
  const diffSec = Math.floor((ts.getTime() - Date.now()) / 1000);
  if (diffSec <= 0) return 'expired';
  if (diffSec < 3600) return `in ${Math.max(1, Math.floor(diffSec / 60))}m`;
  if (diffSec < 86400) return `in ${Math.floor(diffSec / 3600)}h`;
  return `in ${Math.floor(diffSec / 86400)}d`;
}

export function formatSourceSubtitle(src: Source): string {
  if (getSourceKind(src) === 'paperless') {
    let hostLabel = src.base_url || '';
    try {
      if (hostLabel) hostLabel = new URL(hostLabel).host || hostLabel;
    } catch {
      // keep raw label
    }
    if (!src.enabled) {
      return hostLabel ? `${hostLabel} \u00B7 Paused` : 'Paperless-ngx \u00B7 Paused';
    }
    const storage = src.save_pdf ? 'PDF copy' : 'Reference only';
    const syncPart = src.last_sync_at
      ? `Synced ${formatRelativePast(src.last_sync_at)}`
      : storage;
    return hostLabel ? `${hostLabel} \u00B7 ${syncPart}` : syncPart;
  }
  const folders =
    src.folders.length <= 2
      ? src.folders.join(', ')
      : `${src.folders.slice(0, 2).join(', ')} +${src.folders.length - 2}`;
  if (!src.enabled) {
    return `${src.username} \u00B7 ${folders} \u00B7 Paused`;
  }
  if (src.sync_mode !== 'auto') {
    return `${src.username} \u00B7 Triage in Feed`;
  }
  const syncPart = src.last_sync_at
    ? `Synced ${formatRelativePast(src.last_sync_at)}`
    : 'Auto-import pending';
  return `${src.username} \u00B7 ${folders} \u00B7 ${syncPart}`;
}

export function isAuditError(entry: AuditLogEntry): boolean {
  const a = entry.action.toLowerCase();
  return (
    a.includes('fail') ||
    a.includes('error') ||
    (entry.details !== null && entry.details.ok === false)
  );
}

export function isAuditAuth(entry: AuditLogEntry): boolean {
  return (
    entry.action.startsWith('session.') ||
    entry.action.startsWith('mcp_session.')
  );
}

export function isAuditSource(entry: AuditLogEntry): boolean {
  return entry.action.startsWith('source.');
}

export function formatActivitySentence(
  entry: AuditLogEntry,
  sourceNames: Map<string, string>,
): string {
  const d = entry.details ?? {};
  const detailName = typeof d.name === 'string' && d.name.trim() ? d.name.trim() : null;
  const srcName =
    detailName ?? (entry.source_id ? sourceNames.get(entry.source_id) ?? null : null);

  switch (entry.action) {
    case 'session.login':
      return 'Signed in';
    case 'session.logout':
      return 'Signed out';
    case 'mcp_session.revoked':
      return 'Revoked MCP session';
    case 'mcp_session.revoked_all': {
      const n = typeof d.revoked_sessions === 'number' ? d.revoked_sessions : null;
      return n !== null
        ? `Revoked ${n} MCP ${n === 1 ? 'session' : 'sessions'}`
        : 'Revoked all MCP sessions';
    }
    case 'source.created':
      return srcName ? `Connected ${srcName}` : 'Connected source';
    case 'source.updated':
      return srcName ? `Updated ${srcName}` : 'Updated source';
    case 'source.toggled':
      if (d.enabled === true) return srcName ? `Resumed ${srcName}` : 'Resumed source';
      if (d.enabled === false) return srcName ? `Paused ${srcName}` : 'Paused source';
      return srcName ? `Updated status for ${srcName}` : 'Updated source status';
    case 'source.tested': {
      if (d.ok === false) {
        return srcName ? `Connection test failed for ${srcName}` : 'Connection test failed';
      }
      const folders = typeof d.folder_count === 'number' ? d.folder_count : null;
      const base = srcName ? `Tested ${srcName}` : 'Tested source connection';
      return folders !== null
        ? `${base} (${folders} ${folders === 1 ? 'folder' : 'folders'})`
        : base;
    }
    case 'source.synced': {
      const n = typeof d.imported_items === 'number' ? d.imported_items : null;
      if (n !== null) {
        return `Synced ${n} ${n === 1 ? 'item' : 'items'}${srcName ? ` from ${srcName}` : ''}`;
      }
      return srcName ? `Synced ${srcName}` : 'Synced source';
    }
    case 'source.sync_failed':
      return srcName ? `Sync failed for ${srcName}` : 'Sync failed';
    case 'source.deleted':
      return srcName ? `Deleted ${srcName}` : 'Deleted source';
    case 'source.draft_created':
      return d.mode === 'edit'
        ? 'Prepared source edit link via AI agent'
        : 'Prepared source setup link via AI agent';
    default:
      return entry.action.replace(/[._]/g, ' ');
  }
}

export function formatActivityKeyChip(entry: AuditLogEntry): {
  label: string;
  full: string;
} | null {
  if (entry.enc_key_id) {
    return { label: entry.enc_key_id, full: `Encryption key: ${entry.enc_key_id}` };
  }
  if (entry.auth_key_id) {
    return {
      label: shortId(entry.auth_key_id, 14),
      full: `Signing key: ${entry.auth_key_id}`,
    };
  }
  return null;
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || bytes < 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatCharCount(chars: number): string {
  if (chars < 1000) return `${chars} chars`;
  return `${(chars / 1000).toFixed(1)}k chars`;
}

export function formatReadStats(chars: number): string {
  const words = Math.max(1, Math.round(chars / 5));
  const mins = Math.max(1, Math.round(words / 220));
  return `~${mins} min read \u00B7 ${formatCharCount(chars)}`;
}

export function formatExpirationCue(daysLeft: number | null): {
  label: string;
  tone: 'danger' | 'warn' | 'muted';
} | null {
  if (daysLeft === null) return null;
  if (daysLeft < 0) {
    return { label: 'Expired', tone: 'danger' };
  }
  if (daysLeft === 0) {
    return { label: 'Expires today', tone: 'warn' };
  }
  if (daysLeft <= 30) {
    return { label: `Expires in ${daysLeft}d`, tone: 'warn' };
  }
  if (daysLeft <= 90) {
    return { label: `Expires in ${daysLeft}d`, tone: 'muted' };
  }
  return null;
}

export function formatShortDate(isoDate: string | null): string | null {
  if (!isoDate) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(isoDate);
  if (!match) return isoDate;
  const d = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (Number.isNaN(d.getTime())) return isoDate;
  return d.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function isEmailItem(item: {
  external_key: string | null;
  tags: string[];
}): boolean {
  return (
    (item.external_key?.startsWith('email:') ?? false) ||
    item.tags.includes('email')
  );
}

export function extractSourcePrefix(externalKey: string | null): string | null {
  if (!externalKey || !externalKey.startsWith('email:')) return null;
  const rest = externalKey.slice('email:'.length);
  const seg = rest.split(':')[0]?.toLowerCase() ?? '';
  if (/^[0-9a-f]{8,32}$/.test(seg)) {
    return seg;
  }
  return null;
}

export function resolveItemSource(
  item: { external_key: string | null; body?: string },
  sources: Source[],
): Source | null {
  if (!item.external_key?.startsWith('email:')) {
    return null;
  }
  const prefix = item.external_key.slice('email:'.length).split(':')[0]?.toLowerCase();
  if (prefix && prefix.length >= 8) {
    const found = sources.find((s) =>
      s.id.replace(/-/g, '').toLowerCase().startsWith(prefix),
    );
    if (found) return found;
  }
  if (item.body) {
    const m = /\*\*Source-ID:\*\*\s*`([0-9a-fA-F-]{36})`/.exec(item.body);
    if (m) {
      const found = sources.find((s) => s.id.toLowerCase() === m[1].toLowerCase());
      if (found) return found;
    }
  }
  return null;
}

export function formatRelationLabel(relation: string): string {
  return relation.trim().replace(/_/g, ' ');
}

export function cleanBrowseSnippet(snippet: string): string {
  return snippet
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\|(?:\s*:?-{3,}:?\s*\|)+/g, ' ')
    .replace(/(?:^|\s)#{1,6}\s+/g, ' ')
    .replace(/[`*_~]+/g, '')
    .replace(/\|+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
