export const SourceKind = {
  Imap: 'imap',
  Paperless: 'paperless',
} as const;
export type SourceKind = (typeof SourceKind)[keyof typeof SourceKind];

export const TlsMode = {
  Implicit: 'implicit',
  Starttls: 'starttls',
} as const;
export type TlsMode = (typeof TlsMode)[keyof typeof TlsMode];

export const SyncMode = {
  Manual: 'manual',
  Auto: 'auto',
} as const;
export type SyncMode = (typeof SyncMode)[keyof typeof SyncMode];

export const AclRole = {
  Owner: 'owner',
  Write: 'write',
  Read: 'read',
} as const;
export type AclRole = (typeof AclRole)[keyof typeof AclRole];
export type DocumentAccessLevel = AclRole;

export const CircleLinkAccess = {
  Write: 'write',
  Read: 'read',
} as const;
export type CircleLinkAccess = (typeof CircleLinkAccess)[keyof typeof CircleLinkAccess];

export const LinkRelation = {
  RelatedTo: 'related_to',
  PartOf: 'part_of',
  EvidenceFor: 'evidence_for',
  Supersedes: 'supersedes',
} as const;
export type LinkRelation = (typeof LinkRelation)[keyof typeof LinkRelation];

export const SettingsTab = {
  Auth: 'auth',
  Sources: 'sources',
  Circles: 'circles',
} as const;
export type SettingsTab = (typeof SettingsTab)[keyof typeof SettingsTab];

export const ConsoleTab = {
  Documents: 'documents',
  Feed: 'feed',
  Files: 'files',
  Agents: 'agents',
  Secrets: 'secrets',
  ...SettingsTab,
} as const;
export type ConsoleTab = (typeof ConsoleTab)[keyof typeof ConsoleTab];

export const FeedStatusFilter = {
  New: 'new',
  Imported: 'imported',
  Dismissed: 'dismissed',
  All: 'all',
} as const;
export type FeedStatusFilter = (typeof FeedStatusFilter)[keyof typeof FeedStatusFilter];

export const AuditFilter = {
  All: 'all',
  Sessions: 'sessions',
  Identities: 'identities',
} as const;
export type AuditFilter = (typeof AuditFilter)[keyof typeof AuditFilter];

export const ProviderRegistrationMode = {
  InviteOnly: 'invite_only',
  Group: 'group',
  Anyone: 'anyone',
} as const;
export type ProviderRegistrationMode =
  (typeof ProviderRegistrationMode)[keyof typeof ProviderRegistrationMode];

export const PresetId = {
  Gmail: 'gmail',
  Fastmail: 'fastmail',
  Icloud: 'icloud',
  Custom: 'custom',
} as const;
export type PresetId = (typeof PresetId)[keyof typeof PresetId];

export const BusyKind = {
  Sync: 'sync',
  Test: 'test',
  Toggle: 'toggle',
  Delete: 'delete',
} as const;
export type BusyKind = (typeof BusyKind)[keyof typeof BusyKind];

export const ContentMode = {
  Browse: 'browse',
  Search: 'search',
  Expiring: 'expiring',
} as const;
export type ContentMode = (typeof ContentMode)[keyof typeof ContentMode];

export const ContentOriginFilter = {
  All: '',
  Email: 'email',
  Note: 'note',
} as const;
export type ContentOriginFilter = (typeof ContentOriginFilter)[keyof typeof ContentOriginFilter];

export const MAX_FILTER_TAGS = 10;

export const ContentSort = {
  Default: '',
  Updated: 'updated',
  Created: 'created',
  Title: 'title',
  Expiring: 'expiring',
  Version: 'version',
} as const;
export type ContentSort = (typeof ContentSort)[keyof typeof ContentSort];

export const ContentMatchType = {
  Filter: 'filter',
  TitleFts: 'title+fts',
  Fts: 'fts',
  Title: 'title',
  Partial: 'partial',
  Fuzzy: 'fuzzy',
  File: 'file',
  SecretFile: 'secret_file',
  SecretField: 'secret_field',
  Semantic: 'semantic',
} as const;
export type ContentMatchType = (typeof ContentMatchType)[keyof typeof ContentMatchType];

export const ReaderSubTab = {
  Read: 'read',
  Secret: 'secret',
  Files: 'files',
  History: 'history',
  Relations: 'relations',
  Access: 'access',
} as const;
export type ReaderSubTab = (typeof ReaderSubTab)[keyof typeof ReaderSubTab];

export const HistoryViewMode = {
  Compare: 'compare',
  Snapshot: 'snapshot',
} as const;
export type HistoryViewMode = (typeof HistoryViewMode)[keyof typeof HistoryViewMode];

export const AttachmentPreviewType = {
  Image: 'image',
  Pdf: 'pdf',
  Text: 'text',
} as const;
export type AttachmentPreviewType =
  (typeof AttachmentPreviewType)[keyof typeof AttachmentPreviewType];
export type AttachmentPreviewKind = AttachmentPreviewType | null;

export const FileStorageKind = {
  Blob: 'blob',
  Inline: 'inline',
  External: 'external',
} as const;
export type FileStorageKind =
  (typeof FileStorageKind)[keyof typeof FileStorageKind];

export const RelatedDocumentKind = {
  Predecessor: 'predecessor',
  Reference: 'reference',
  SharedTags: 'shared_tags',
} as const;
export type RelatedDocumentKind = (typeof RelatedDocumentKind)[keyof typeof RelatedDocumentKind];

export const RelatedDocumentDirection = {
  Outgoing: 'outgoing',
  Incoming: 'incoming',
} as const;
export type RelatedDocumentDirection =
  (typeof RelatedDocumentDirection)[keyof typeof RelatedDocumentDirection];

export const EmailImportStatus = {
  New: 'new',
  Imported: 'imported',
  Archived: 'archived',
  Dismissed: 'dismissed',
} as const;
export type EmailImportStatus = (typeof EmailImportStatus)[keyof typeof EmailImportStatus];

export const ImportEmailOutcomeKind = {
  Created: 'created',
  Existing: 'existing',
  ArchivedSkip: 'archived_skip',
} as const;
export type ImportEmailOutcomeKind =
  (typeof ImportEmailOutcomeKind)[keyof typeof ImportEmailOutcomeKind];

function createEnumGuard<const T extends Record<string, string>>(
  enumObj: T,
): (value: unknown) => value is T[keyof T] {
  const valid = new Set<string>(Object.values(enumObj));
  return (value: unknown): value is T[keyof T] =>
    typeof value === 'string' && valid.has(value);
}

export const isSourceKind = createEnumGuard(SourceKind);
export const isTlsMode = createEnumGuard(TlsMode);
export const isSyncMode = createEnumGuard(SyncMode);
export const isAclRole = createEnumGuard(AclRole);
export const isCircleLinkAccess = createEnumGuard(CircleLinkAccess);
export const isLinkRelation = createEnumGuard(LinkRelation);
export const isSettingsTab = createEnumGuard(SettingsTab);
export const isConsoleTab = createEnumGuard(ConsoleTab);
export const isFeedStatusFilter = createEnumGuard(FeedStatusFilter);
export const isAuditFilter = createEnumGuard(AuditFilter);
export const isProviderRegistrationMode = createEnumGuard(ProviderRegistrationMode);
export const isPresetId = createEnumGuard(PresetId);
export const isBusyKind = createEnumGuard(BusyKind);
export const isContentMode = createEnumGuard(ContentMode);
export const isContentOriginFilter = createEnumGuard(ContentOriginFilter);
export const isContentSort = createEnumGuard(ContentSort);
export const isContentMatchType = createEnumGuard(ContentMatchType);
export const isReaderSubTab = createEnumGuard(ReaderSubTab);
export const isHistoryViewMode = createEnumGuard(HistoryViewMode);
export const isRelatedDocumentKind = createEnumGuard(RelatedDocumentKind);
export const isRelatedDocumentDirection = createEnumGuard(RelatedDocumentDirection);
export const isEmailImportStatus = createEnumGuard(EmailImportStatus);
export const isImportEmailOutcomeKind = createEnumGuard(ImportEmailOutcomeKind);
export const isFileStorageKind = createEnumGuard(FileStorageKind);

export function assertNever(value: never, context = 'Unexpected value'): never {
  throw new Error(`${context}: ${String(value)}`);
}

export interface TraversalCrumb {
  id: string;
  title: string;
}

export interface ContentSpaceStat {
  space: string;
  document_count: number;
  latest_updated_at: string | null;
}

export interface ContentCircleSummary {
  circle: string;
  role: AclRole;
  auto_co_own: boolean;
  description: string | null;
  member_count: number;
  document_count: number;
}

export interface ContentTagStat {
  tag: string;
  document_count: number;
}

export interface ContentOverviewResponse {
  allowed_spaces: string[];
  can_access_vault?: boolean;
  total_documents: number;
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

export type SearchMatch =
  | { kind: 'secret_field'; key: string }
  | { kind: 'secret_file'; file_id: string; filename: string; page?: number }
  | { kind: 'file'; file_id: string; filename: string; page?: number; excerpt?: string };

export function matchLabel(hit: SearchMatch) {
  if (hit.kind === 'secret_field') return 'Secret field: ' + hit.key;
  const prefix = hit.kind === 'secret_file' ? 'Secret file: ' : 'File: ';
  return prefix + hit.filename + (hit.page ? ' (page ' + hit.page + ')' : '');
}

export interface ContentDocumentSummary {
  matches?: SearchMatch[];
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
  my_access?: DocumentAccessLevel;
  score: number | null;
  match_type: ContentMatchType | null;
}

export interface ContentDocumentsResponse {
  mode: ContentMode;
  sort?: ContentSort | 'relevance';
  documents: ContentDocumentSummary[];
  related_tags?: ContentTagStat[];
  has_more: boolean;
  next_offset: number | null;
}

export interface ContentFile {
  revision?: number;
  is_secret?: boolean;
  id: string;
  filename: string;
  description: string | null;
  mime_type: string;
  external_uri: string | null;
  size_bytes: number | null;
  downloadable: boolean;
  page?: number | null;
  preview_kind?: AttachmentPreviewKind;
  created_at: string;
}

export interface FileListEntry extends ContentFile {
  excerpt?: string | null;
  document_id: string;
  title: string;
  space: string;
}

export interface FilesResponse {
  files: FileListEntry[];
  next_cursor: string | null;
}

export interface ContentFileTextResponse {
  id: string;
  filename: string;
  mime_type: string;
  text: string;
  truncated: boolean;
  total_bytes: number;
}

export interface ContentDocumentDetail {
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
  my_access?: DocumentAccessLevel;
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
  document_count: number;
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
  detached_document_count: number;
  circle?: CircleView | null;
}

export interface DocumentAclMutationResponse {
  document_id: string;
  my_access: DocumentAccessLevel | null;
  members: ContentAccessMember[];
  circles: ContentAccessCircle[];
  has_secret: boolean;
}

export interface SecretRevealResponse {
  document_id: string;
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
  document_id: string;
  latest_version: number | null;
  versions: SecretVersionMeta[];
}

export interface PutSecretResponse {
  document_id: string;
  version: number;
  updated_by: string;
  updated_at: string;
}

export interface MoveSpaceResponse {
  document_id: string;
  space: string;
  version: number;
  updated_at: string;
  my_access: DocumentAccessLevel | null;
  members: ContentAccessMember[];
  circles: ContentAccessCircle[];
  has_secret: boolean;
}

export interface UpdateContentDocumentRequest {
  expected_version: number;
  title?: string;
  body?: string;
  tags?: string[];
  reason?: string;
}

export interface ContentDocumentMutationResponse {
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
  existing_document_id: string | null;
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
  existing_document_id: string | null;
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
  existing_document_id: string | null;
  existing_space: string | null;
  thread_id?: string | null;
  thread_count?: number;
  thread_participants?: string[];
  thread_messages?: EmailThreadMember[];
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
  existing_document_id: string | null;
  existing_space: string | null;
  body: string;
  body_total_chars: number;
  body_truncated: boolean;
  attachments: EmailAttachmentInfo[];
}

export interface ImportEmailOutcome {
  outcome: ImportEmailOutcomeKind;
  document_id: string;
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
  document_id: string;
  current_version: number;
  hidden_earlier_versions: boolean;
  versions: ContentVersionSummary[];
}

export interface ContentVersionDetail {
  document_id: string;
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
  role: AclRole;
  from_version: number;
}

export interface ContentAccessCircle {
  circle: string;
  access: CircleLinkAccess;
  from_version: number;
}

export interface RelatedDocumentSummary {
  id: string;
  space: string;
  title: string;
  updated_at: string;
  archived_at: string | null;
  version: number;
  external_key: string | null;
  relation_kind: RelatedDocumentKind;
  direction?: RelatedDocumentDirection | null;
  shared_tags: string[];
}

export interface ContentDocumentLinkTarget {
  id: string;
  space: string;
  title: string;
  external_key: string | null;
  version: number;
  updated_at: string;
  archived_at: string | null;
}

export interface ContentDocumentLink {
  direction: RelatedDocumentDirection;
  relation: LinkRelation | (string & {});
  note: string;
  created_by: string;
  created_at: string;
  document: ContentDocumentLinkTarget;
}

export interface ContentRelationsResponse {
  document_id: string;
  access: {
    members: ContentAccessMember[];
    circles: ContentAccessCircle[];
  };
  links?: ContentDocumentLink[];
  related: RelatedDocumentSummary[];
}

export interface SourceDefaults {
  max_initial_messages: number;
  poll_interval_secs: number;
}

export interface Source {
  id: string;
  kind?: SourceKind;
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
  registration: ProviderRegistrationMode;
}

export interface AuthProvidersResponse {
  providers: AuthProviderInfo[];
}

export interface UploadCapabilities {
  multipart_enabled: boolean;
  single_shot_enabled?: boolean;
  upload_cutoff_bytes: number;
  max_blob_bytes: number;
}

export interface MultipartInitResponse {
  upload_id: string;
  file_id: string;
  document_id: string;
  store_name: string;
  filename: string;
  total_size_bytes: number;
  part_size_bytes: number;
  total_parts: number;
  chunks_per_part: number;
  next_part_number: number;
  expires_at: string;
}

export interface MultipartPartResponse {
  upload_id: string;
  part_number: number;
  next_part_number: number;
  total_parts: number;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  uploaded_bytes: number;
  total_size_bytes: number;
  complete_ready: boolean;
  resolved_mime_type?: string;
}

export interface MultipartStatusResponse {
  upload_id: string;
  file_id: string;
  document_id: string;
  store_name: string;
  filename: string;
  status: string;
  total_size_bytes: number;
  part_size_bytes: number;
  total_parts: number;
  next_part_number: number;
  uploaded_bytes: number;
  in_flight_part: number | null;
  complete_ready: boolean;
  resolved_mime_type?: string;
  computed_sha256?: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
}

export interface MultipartCompleteResponse {
  file_id: string;
  document_id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  checksum: string;
  storage: FileStorageKind;
  replaced_file_id?: string;
}

export interface MeSignedOut {
  authenticated: false;
  sources_enabled?: boolean;
  allow_secrets?: boolean;
  oidc_display_name?: string;
}

export interface MeSignedIn {
  authenticated: true;
  sources_enabled?: boolean;
  allow_secrets?: boolean;
  user_id?: string;
  user: string;
  display_name?: string;
  target_space: string;
  csrf_token: string;
  oidc_display_name?: string;
  uploads?: UploadCapabilities;
  defaults?: SourceDefaults | null;
  sources: Source[];
}

export type MeResponse = MeSignedOut | MeSignedIn;

export interface SyncOutcome {
  source_name: string;
  owner_role: string;
  fetched_messages: number;
  imported_documents: number;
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
  return src.kind === SourceKind.Paperless ? SourceKind.Paperless : SourceKind.Imap;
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

export interface WebSessionView {
  id: string;
  provider_id: string;
  issuer: string;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
  idle_expires_at: string;
  absolute_expires_at: string;
  is_current: boolean;
}

export interface UserIdentityView {
  id: string;
  provider_id: string | null;
  issuer: string;
  subject: string;
  email: string;
  email_verified: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthAuditEntryView {
  id: number;
  occurred_at: string;
  action: string;
  actor: string;
  provider_id: string | null;
  session_id: string | null;
  details: Record<string, unknown>;
}

export interface AuthInfoResponse {
  user: string;
  user_id: string;
  target_space: string;
  mcp_url: string;
  external_as_issuer: string;
  current_session_id: string;
  authenticated_at: string;
  fresh_auth_until: string;
  sessions: WebSessionView[];
  identities: UserIdentityView[];
  audit_log: AuthAuditEntryView[];
}

export interface AuthSessionsResponse {
  current_session_id: string;
  sessions: WebSessionView[];
}

export interface AuthIdentitiesResponse {
  identities: UserIdentityView[];
}

export interface AuthActivityResponse {
  entries: AuthAuditEntryView[];
}

export interface LogoutResponse {
  ok: boolean;
  logout_url: string | null;
}

export interface LogoutAllResponse {
  ok: boolean;
  revoked_count: number;
}

export interface LinkIdentityResponse {
  authorize_url: string;
}

export type ConfirmModalState =
  | { kind: 'delete-source'; source: Source }
  | { kind: 'revoke-session'; session: WebSessionView }
  | { kind: 'logout-all-sessions'; count: number }
  | { kind: 'unlink-identity'; identity: UserIdentityView }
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
    id: PresetId.Gmail,
    label: 'Gmail / Workspace',
    caption: 'imap.gmail.com',
    host: 'imap.gmail.com',
    port: 993,
    tls_mode: TlsMode.Implicit,
    suggestedName: 'Personal Gmail',
    hint: 'Gmail requires a 16-character App Password (Google Account -> Security -> App passwords).',
  },
  {
    id: PresetId.Fastmail,
    label: 'Fastmail',
    caption: 'imap.fastmail.com',
    host: 'imap.fastmail.com',
    port: 993,
    tls_mode: TlsMode.Implicit,
    suggestedName: 'Fastmail',
    hint: 'Create an IMAP App Password in Fastmail Settings -> Privacy & Security -> Third-party apps.',
  },
  {
    id: PresetId.Icloud,
    label: 'iCloud',
    caption: 'imap.mail.me.com',
    host: 'imap.mail.me.com',
    port: 993,
    tls_mode: TlsMode.Implicit,
    suggestedName: 'iCloud Mail',
    hint: 'Generate an App-Specific Password at account.apple.com -> Sign-In and Security.',
  },
  {
    id: PresetId.Custom,
    label: 'Custom IMAP',
    caption: 'Any IMAP server',
    host: '',
    port: 993,
    tls_mode: TlsMode.Implicit,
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
  if (domain === 'gmail.com' || domain === 'googlemail.com') return PresetId.Gmail;
  if (domain === 'icloud.com' || domain === 'me.com' || domain === 'mac.com') return PresetId.Icloud;
  if (domain === 'fastmail.com' || domain === 'fastmail.fm') return PresetId.Fastmail;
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

export class ApiError extends Error {
  status: number;
  code: string | null;
  reauthUrl: string | null;
  details: Record<string, unknown> | null;
  constructor(
    message: string,
    status: number,
    code: string | null = null,
    reauthUrl: string | null = null,
    details: Record<string, unknown> | null = null,
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.reauthUrl = reauthUrl;
    this.details = details;
  }
}

export function buildSafeReauthHref(reauthUrl: string | null, returnTo?: string): string | null {
  if (!reauthUrl) return null;
  const trimmed = reauthUrl.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//')) return null;
  if (!returnTo || !returnTo.startsWith('/') || returnTo.startsWith('//')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed, 'http://localhost');
    if (!parsed.searchParams.has('return_to')) {
      parsed.searchParams.set('return_to', returnTo);
    }
    const qs = parsed.searchParams.toString();
    return qs ? `${parsed.pathname}?${qs}` : parsed.pathname;
  } catch {
    return trimmed;
  }
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  if (normalized === 'localhost' || normalized === '[::1]') {
    return true;
  }
  const parts = normalized.split('.');
  if (parts.length !== 4 || parts[0] !== '127') {
    return false;
  }
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function isSafeExternalNavUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('/') && !trimmed.startsWith('//')) return true;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:') return true;
    if (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname)) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: unknown;
    csrfToken?: string;
    signal?: AbortSignal;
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
    signal: options.signal,
  });

  const data = await res.json().catch((err: unknown) => {
    // Fetch can resolve before cancellation interrupts the response body.
    options.signal?.throwIfAborted();
    if (err instanceof Error && err.name === 'AbortError') throw err;
    return null;
  });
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
    let reauthUrl: string | null = null;
    let details: Record<string, unknown> | null = null;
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
      if ('reauth_url' in data && typeof data.reauth_url === 'string') {
        reauthUrl = data.reauth_url;
      } else if (
        'error' in data &&
        data.error &&
        typeof data.error === 'object' &&
        'reauth_url' in data.error &&
        typeof data.error.reauth_url === 'string'
      ) {
        reauthUrl = data.error.reauth_url;
      }
      if (
        'error' in data &&
        data.error &&
        typeof data.error === 'object' &&
        'details' in data.error &&
        data.error.details &&
        typeof data.error.details === 'object' &&
        !Array.isArray(data.error.details)
      ) {
        details = data.error.details as Record<string, unknown>;
      }
    }
    throw new ApiError(message, res.status, code, reauthUrl, details);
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
    (p) => p.id !== PresetId.Custom && p.host === normalized,
  );
  return matched ? matched.id : PresetId.Custom;
}

export function shortId(val: string | null, len = 12): string {
  if (!val) return '\u2014';
  return val.length > len ? `${val.slice(0, len)}...` : val;
}

export function formatKindLabel(kind?: string): string {
  const normalized = (kind ?? SourceKind.Imap).trim().toLowerCase();
  if (!normalized) return 'IMAP';
  if (isSourceKind(normalized)) {
    switch (normalized) {
      case SourceKind.Imap:
        return 'IMAP';
      case SourceKind.Paperless:
        return 'PAPERLESS';
      default:
        return assertNever(normalized, 'Unhandled source kind');
    }
  }
  return normalized.replace(/_/g, ' ').toUpperCase();
}

export function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === 'INPUT' ||
    tag === 'TEXTAREA' ||
    tag === 'SELECT' ||
    target.isContentEditable
  );
}

export function formatSecretFieldValue(val: unknown): string {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

export function extractSecretEntries(
  secret: SecretRevealResponse | null,
): Array<{ key: string; value: string }> {
  if (!secret || !secret.data || typeof secret.data !== 'object') {
    return [];
  }
  return Object.keys(secret.data)
    .sort()
    .map((key) => ({
      key,
      value: formatSecretFieldValue(secret.data[key]),
    }));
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
  const kind = getSourceKind(src);
  switch (kind) {
    case SourceKind.Paperless: {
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
    case SourceKind.Imap: {
      const folders =
        src.folders.length <= 2
          ? src.folders.join(', ')
          : `${src.folders.slice(0, 2).join(', ')} +${src.folders.length - 2}`;
      if (!src.enabled) {
        return `${src.username} \u00B7 ${folders} \u00B7 Paused`;
      }
      if (src.sync_mode !== SyncMode.Auto) {
        return `${src.username} \u00B7 Triage in Feed`;
      }
      const syncPart = src.last_sync_at
        ? `Synced ${formatRelativePast(src.last_sync_at)}`
        : 'Auto-import pending';
      return `${src.username} \u00B7 ${folders} \u00B7 ${syncPart}`;
    }
    default:
      return assertNever(kind, 'Unhandled source kind');
  }
}

export function isAuditError(entry: AuthAuditEntryView): boolean {
  const a = entry.action.toLowerCase();
  return (
    a.includes('fail') ||
    a.includes('error') ||
    (entry.details !== null && entry.details.ok === false)
  );
}

export function isAuditSession(entry: AuthAuditEntryView): boolean {
  return entry.action.startsWith('session.');
}

export function isAuditIdentity(entry: AuthAuditEntryView): boolean {
  return (
    entry.action.startsWith('identity.') ||
    entry.action.startsWith('invite.') ||
    entry.action.startsWith('user.')
  );
}

export function formatActivitySentence(entry: AuthAuditEntryView): string {
  const d = entry.details ?? {};
  const provider = entry.provider_id?.trim() || null;

  switch (entry.action) {
    case 'session.login':
      return provider ? `Signed in via ${provider}` : 'Signed in';
    case 'session.logout':
      return 'Signed out';
    case 'session.revoked':
      return 'Signed out a browser session';
    case 'session.revoked_all': {
      const n =
        typeof d.revoked_count === 'number'
          ? d.revoked_count
          : typeof d.revoked_sessions === 'number'
            ? d.revoked_sessions
            : null;
      return n !== null
        ? `Signed out ${n} browser ${n === 1 ? 'session' : 'sessions'}`
        : 'Signed out all browser sessions';
    }
    case 'session.backchannel_logout':
      return provider
        ? `Signed out by ${provider} (back-channel logout)`
        : 'Signed out by identity provider';
    case 'identity.linked':
      return provider ? `Linked ${provider} identity` : 'Linked sign-in identity';
    case 'identity.unlinked':
      return provider ? `Unlinked ${provider} identity` : 'Unlinked sign-in identity';
    case 'invite.redeemed':
      return 'Redeemed account invite';
    case 'user.provisioned':
      return provider ? `Provisioned account via ${provider}` : 'Provisioned account';
    default:
      return entry.action.replace(/[._]/g, ' ');
  }
}

export function formatUserAgentLabel(ua: string): string {
  const trimmed = ua.trim();
  if (!trimmed) return 'Browser session';
  return trimmed.length > 96 ? `${trimmed.slice(0, 96)}...` : trimmed;
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || bytes < 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatMiB(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0.0 MiB';
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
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

export function isEmailDocument(document: {
  external_key: string | null;
  tags: string[];
}): boolean {
  return (
    (document.external_key?.startsWith('email:') ?? false) ||
    document.tags.includes('email')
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

export function resolveDocumentSource(
  document: { external_key: string | null; body?: string },
  sources: Source[],
): Source | null {
  if (!document.external_key?.startsWith('email:')) {
    return null;
  }
  const prefix = document.external_key.slice('email:'.length).split(':')[0]?.toLowerCase();
  if (prefix && prefix.length >= 8) {
    const found = sources.find((s) =>
      s.id.replace(/-/g, '').toLowerCase().startsWith(prefix),
    );
    if (found) return found;
  }
  if (document.body) {
    const m = /\*\*Source-ID:\*\*\s*`([0-9a-fA-F-]{36})`/.exec(document.body);
    const matchedId = m?.[1];
    if (matchedId) {
      const found = sources.find((s) => s.id.toLowerCase() === matchedId.toLowerCase());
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
