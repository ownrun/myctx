export const SIGNED_IN_ME = {
  authenticated: true,
  sources_enabled: false,
  allow_secrets: false,
  user_id: '22222222-2222-4222-8222-222222222222',
  user: 'alice',
  display_name: 'Alice',
  target_space: 'alice',
  csrf_token: 'fixture',
  oidc_display_name: 'Demo',
  sources: [],
  uploads: {
    multipart_enabled: false,
    single_shot_enabled: false,
    upload_cutoff_bytes: 0,
    max_blob_bytes: 0,
  },
};

export const EMPTY_OVERVIEW = {
  allowed_spaces: ['alice', 'family'],
  can_access_vault: false,
  total_documents: 0,
  email_count: 0,
  archived_count: 0,
  expiring_soon_count: 0,
  circles: [],
  spaces: [],
  tags: [],
};

export const SIGNED_IN_SECRETS_ME = {
  ...SIGNED_IN_ME,
  allow_secrets: true,
};

export const AGENT_1 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
export const AGENT_2 = '1111111111111111111111111111111111111111111111111111111111111111';
export const FIELD_1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
export const CONN_1 = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
