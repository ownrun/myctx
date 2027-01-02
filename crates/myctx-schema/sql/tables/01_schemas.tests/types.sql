-- Each type accepts the first list of values and refuses the second one.
BEGIN;

DO $$
DECLARE
  same_text constant text[] := ARRAY[
    ' a', 'a ', E'a\nb', E'a\tb', 'a' || chr(127), 'a' || chr(133) || 'b', chr(160) || 'a', 'a' || chr(12288), chr(8232)
  ];
  same_name constant text[] := ARRAY['', 'A', '1a', '_a', 'a b', ' a', 'a ', 'a.', 'é', E'a\n'];
  digest constant text := repeat('0a', 32);
  bad_digest constant text[] := ARRAY['', repeat('a', 63), repeat('a', 65), repeat('A', 64), repeat('g', 64)];
  t record;
  untested text;
  v text;
BEGIN
  CREATE TEMP TABLE cases (name text, good text[], bad text[]) ON COMMIT DROP;
  INSERT INTO cases VALUES
  ('line', ARRAY['', 'a', 'a b', 'Büro 東京'], same_text),
  ('record_title', ARRAY['a', repeat('é', 1024)], same_text || ARRAY['', repeat('é', 1025)]),
  (
    'record_prefix', ARRAY['', 'a', 'a/b c/é', repeat('é', 500)],
    same_text || ARRAY['/', '/a', 'a/', 'a//b', 'a /b', 'a/ b', repeat('é', 501)]
  ),
  ('display_name', ARRAY['', repeat('é', 120)], same_text || repeat('é', 121)),
  ('short_description', ARRAY['', repeat('é', 500)], same_text || repeat('é', 501)),
  ('audit_reason', ARRAY['a', repeat('é', 500)], same_text || ARRAY['', repeat('é', 501)]),
  ('agent_name', ARRAY['a', repeat('é', 80)], same_text || ARRAY['', repeat('é', 81)]),
  ('connected_account_name', ARRAY['a', repeat('é', 120)], same_text || ARRAY['', repeat('é', 121)]),
  ('upload_filename', ARRAY['a', repeat('é', 1024)], same_text || ARRAY['', repeat('é', 1025)]),
  ('external_key', ARRAY['a', repeat('é', 200)], same_text || ARRAY['', repeat('é', 201)]),
  ('stored_oidc_issuer', ARRAY['a', repeat('é', 1024)], same_text || ARRAY['', repeat('é', 1025)]),
  ('oidc_subject', ARRAY['a', repeat('é', 512)], same_text || ARRAY['', repeat('é', 513)]),
  ('embedding_model_key', ARRAY['a', repeat('é', 128)], same_text || ARRAY['', repeat('é', 129)]),
  ('document_body', ARRAY['', E' a\n\tb ', repeat('é', 250001)], ARRAY[]::text[]),
  ('sync_part', ARRAY['a', 'INBOX', repeat('é', 200)], same_text || ARRAY['', repeat('é', 201)]),
  ('username', ARRAY['a', 'a_1', repeat('a', 63)], same_name || ARRAY['a-b', repeat('a', 64)]),
  ('space_name', ARRAY['a', 'a_1-b', repeat('a', 63)], same_name || repeat('a', 64)),
  ('circle_name', ARRAY['a', 'a_1-b', repeat('a', 63)], same_name || repeat('a', 64)),
  ('link_relation', ARRAY['a', 'a_1', repeat('a', 32)], same_name || ARRAY['a-b', repeat('a', 33)]),
  (
    'store_name', ARRAY['a', 'a_1', 'inline_2', repeat('a', 32)],
    same_name || ARRAY['a-b', repeat('a', 33), 'inline', 'sha256']
  ),
  (
    'oidc_provider_id', ARRAY['a', '1a', 'a_1-b', repeat('a', 32)],
    ARRAY['', 'A', '_a', '-a', ' a', 'a ', 'é', repeat('a', 33)]
  ),
  (
    'audit_action', ARRAY['session.login', 'import_email', repeat('a', 64)],
    ARRAY['', 'A', '.a', '_a', 'a-b', 'a1', 'a b', ' a', 'a ', 'é', E'a\n', repeat('a', 65)]
  ),
  ('embedding_profile', ARRAY['a', 'a_1', repeat('a', 63)], same_name || ARRAY['a-b', repeat('a', 64)]),
  ('sha256_hex', ARRAY[digest], bad_digest),
  ('agent_id', ARRAY[digest], bad_digest),
  ('generation_commitment', ARRAY[digest], bad_digest),
  (
    'oidc_email',
    ARRAY[
      'a@example.com', 'A.b+c@Mail.Example.com', 'é@example.com', 'a@localhost', 'a@' || repeat('a', 63) || '.com',
      repeat('a', 308) || '@example.com'
    ],
    ARRAY[
      '', 'a', '@example.com', 'a@', 'a@b@example.com', ' a@example.com', 'a@example.com ', 'a b@example.com', E'a@example.com\n',
      repeat('a', 309) || '@example.com'
    ]
  ),
  (
    'mime_type', ARRAY['a/b', 'application/pdf', 'image/svg+xml', repeat('a', 126) || '/b'],
    ARRAY['', 'a', 'a/', '/b', 'a/b/c', 'A/b', 'a/b; c=d', ' a/b', 'a/b ', '.a/b', repeat('a', 127) || '/b']
  ),
  ('record_kind', ARRAY['document', 'file'], ARRAY['', 'File', 'field']),
  ('record_level', ARRAY['find', 'read', 'edit'], ARRAY['', 'Read', 'write']),
  (
    'call_action',
    ARRAY[
      'create', 'update', 'restore_version', 'move', 'share', 'unshare', 'set_role', 'leave', 'add_member', 'remove_member',
      'mark_sensitive', 'mark_ordinary', 'archive', 'restore', 'delete', 'link', 'unlink', 'archive_mail', 'unarchive_mail',
      'draft_mail', 'delete_mail', 'save_connected_file', 'delete_connected_file', 'send_mail',
      'dismiss', 'undismiss'
    ],
    ARRAY['', 'Create', 'purge']
  ),
  ('mail_action', ARRAY['archive', 'unarchive', 'draft', 'delete', 'send'], ARRAY['', 'Archive', 'purge']),
  ('file_change_state', ARRAY['done', 'failed', 'unknown'], ARRAY['', 'Done', 'kept']),
  ('mail_change_state', ARRAY['done', 'failed', 'unknown'], ARRAY['', 'Done', 'kept']),
  ('acl_role', ARRAY['read', 'write', 'owner'], ARRAY['', 'Read', 'admin']),
  ('circle_access', ARRAY['read', 'write'], ARRAY['', 'Read', 'owner']),
  ('connector_kind', ARRAY['imap', 'paperless', 'bitwarden'], ARRAY['', 'IMAP', 'webdav']),
  ('account_access', ARRAY['allow', 'ask', 'deny'], ARRAY['', 'Allow', 'on']),
  (
    'multipart_upload_status',
    ARRAY['initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted'],
    ARRAY['', 'Open', 'closed']
  ),
  ('auth_transaction_purpose', ARRAY['login', 'invite', 'link', 'reauth'], ARRAY['', 'Login', 'logout']),
  ('embedding_model_state', ARRAY['indexing', 'active', 'standby', 'retired'], ARRAY['', 'Active', 'purged']),
  ('quota_resource', ARRAY['documents', 'content_bytes', 'file_bytes', 'embedding_bytes'], ARRAY['', 'Documents', 'bytes']),
  ('file_link_kind', ARRAY['download', 'upload'], ARRAY['', 'Upload', 'secret']),
  ('upload_outcome', ARRAY['published', 'multipart', 'exhausted'], ARRAY['', 'Published', 'open']),
  (
    'token_hash', ARRAY['\x' || repeat('00', 32)],
    ARRAY['', '\x' || repeat('00', 31), '\x' || repeat('00', 33)]
  ),
  ('key_id', ARRAY['\x' || repeat('00', 8), '\x' || repeat('ff', 8)],
    ARRAY['', '\x' || repeat('00', 7), '\x' || repeat('00', 9)]),
  ('sealed_value', ARRAY['\x02' || repeat('00', 48), '\x02' || repeat('ff', 60)],
    ARRAY['\x02' || repeat('00', 47), '\x03' || repeat('00', 48), '', repeat('readable ', 9)]),
  (
    'maintenance_operation',
    ARRAY['daily', 'full', 'partial', 'expiry', 'drain', 'move', 'rotate', 'verify', 'backup'],
    ARRAY['', 'Daily', 'other']
  ),
  ('maintenance_target', ARRAY['a', 'store/blobs/key'], ARRAY['']),
  ('maintenance_evidence', ARRAY['a', 'provider confirmed'], ARRAY['']),
  ('maintenance_actor', ARRAY['myctx_owner', 'postgres'], ARRAY[]::text[]),
  ('page_number', ARRAY['1', '100'], ARRAY['0', '-1', '101']);

  SELECT string_agg(typname, ', ') INTO untested FROM pg_type
  WHERE typtype = 'd' AND typnamespace = 'context'::regnamespace AND typname NOT IN (SELECT name FROM cases);
  ASSERT untested IS NULL, 'add cases for ' || untested;

  FOR t IN SELECT * FROM cases LOOP
    FOREACH v IN ARRAY t.good LOOP
      EXECUTE format('SELECT %L::context.%I', v, t.name);
    END LOOP;
    FOREACH v IN ARRAY t.bad LOOP
      BEGIN
        EXECUTE format('SELECT %L::context.%I', v, t.name);
      EXCEPTION WHEN check_violation THEN CONTINUE;
      END;
      RAISE EXCEPTION '% accepts %', t.name, quote_literal(v);
    END LOOP;
  END LOOP;
END;
$$;

ROLLBACK;
