-- Accounts and sign-in. The server filters most of these tables itself: see docs/permissions.md.

-- These comments describe the grants below. Refresh them with the access rules.
COMMENT ON TABLE mcp.user_identities IS
'External OIDC (issuer, subject) -> context.users(id) bindings. The runtime login holds SELECT ONLY; mutations pass through SECURITY DEFINER RPCs.';
COMMENT ON TABLE mcp.user_invites IS
'Single-use SHA-256 hashed onboarding invites for binding external OIDC identities to context.users(id). The runtime login holds SELECT ONLY; creation/revocation/redemption pass through SECURITY DEFINER RPCs.';
COMMENT ON TABLE mcp.web_sessions IS
'Durable sliding Console BFF sessions keyed by SHA-256 hashed opaque session tokens. Accessed by the runtime login.';
COMMENT ON TABLE mcp.auth_transactions IS
'Durable single-use OIDC PKCE / invite / identity-link / fresh-reauth transactions bound to browser cookies. Accessed by the runtime login.';
COMMENT ON TABLE mcp.logout_token_jtis IS
'Replay-defense cache for OIDC Back-Channel Logout token JTIs. Accessed by the runtime login.';
COMMENT ON TABLE mcp.auth_audit_log IS
'Append-only always-on security lifecycle audit log (independent of [connectors].enabled). The runtime login holds SELECT and INSERT only.';

-- The new `tokens_valid_after`: later than now and than the old value.
CREATE FUNCTION mcp.next_cutoff(p_old timestamp with time zone) RETURNS timestamp with time zone
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT date_trunc('second', GREATEST(now(), p_old)) + interval '1 second';
$$;

-- Ends the browser sessions of a person. Returns how many were still valid.
CREATE FUNCTION mcp.revoke_web_sessions(p_user_id uuid) RETURNS bigint
LANGUAGE sql SET search_path = pg_catalog AS $$
  WITH revoked AS (
    UPDATE mcp.web_sessions
    SET revoked_at = now()
    WHERE user_id = p_user_id AND revoked_at IS NULL
    RETURNING idle_expires_at > now() AND absolute_expires_at > now() AS was_valid
  )
  SELECT count(*) FILTER (WHERE was_valid) FROM revoked;
$$;

-- `p_session_id` is the browser session that asks for it, and `p_provider_id` is where the person signed in to it. Both
-- are only for the log.
CREATE FUNCTION context.revoke_my_sessions(p_session_id uuid, p_provider_id text) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_uid    UUID := context._acting_enabled_user_id();
  v_cutoff TIMESTAMPTZ;
BEGIN
  IF v_uid IS NULL OR NOT context.has_scope('console:full') THEN
    RAISE EXCEPTION 'permission denied: console:full scope and active user required to revoke sessions'
      USING ERRCODE = '42501';
  END IF;

  UPDATE context.users
  SET tokens_valid_after = mcp.next_cutoff(tokens_valid_after)
  WHERE id = v_uid
  RETURNING tokens_valid_after INTO v_cutoff;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied: user account % is not active', v_uid
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  PERFORM mcp.revoke_web_sessions(v_uid);
  INSERT INTO mcp.auth_audit_log (user_id, action, actor, provider_id, session_id, details)
  VALUES (v_uid, 'session.revoked_all', 'console-ui', p_provider_id, p_session_id,
    jsonb_build_object('tokens_valid_after', v_cutoff));
  RETURN v_cutoff;
END;
$$;
GRANT EXECUTE ON FUNCTION context.revoke_my_sessions(uuid, text) TO myctx_request;

-- `p_logout_at` is the time of the logout by the clock of the provider. That clock also dates the access tokens, and it
-- can be ahead of ours.
CREATE FUNCTION mcp.advance_identity_tokens_valid_after(
  p_issuer text, p_subject text, p_logout_at timestamp with time zone
) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer   TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject  TEXT := COALESCE(p_subject, '');
  v_cutoff   TIMESTAMPTZ;
BEGIN
  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN
    RETURN NULL;
  END IF;

  UPDATE mcp.user_identities
  SET tokens_valid_after = mcp.next_cutoff(GREATEST(tokens_valid_after, p_logout_at))
  WHERE issuer = v_issuer
    AND subject = v_subject
  RETURNING tokens_valid_after INTO v_cutoff;

  RETURN v_cutoff;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.advance_identity_tokens_valid_after(text, text, timestamptz) TO myctx_runtime;

CREATE FUNCTION mcp.link_oidc_identity(
  p_user_id uuid, p_issuer text, p_subject text, p_email text DEFAULT ''::text, p_email_verified boolean
  DEFAULT false
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer         TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject        TEXT := COALESCE(p_subject, '');
  v_email          TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified BOOLEAN;
  v_app            TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason         TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_user           context.users%ROWTYPE;
  v_existing_uid   UUID;
  v_inserted       BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF v_issuer = ''
     OR char_length(v_issuer) > 1024
     OR v_issuer = '__legacy__'
     OR v_issuer ~ '[[:cntrl:]]'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer'
      USING ERRCODE = '22023';
  END IF;

  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 512
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Match mcp.provision_oidc_user lock partial order: 7105 -> 7104 -> context.users -> mcp.user_identities
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> p_user_id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
      AND ui.user_id <> p_user_id
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
  END IF;

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    p_user_id,
    CASE WHEN v_email_verified THEN v_email END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, record_id, revision, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    CASE WHEN v_inserted THEN 'INSERT' ELSE 'UPDATE' END,
    NULL,
    NULL,
    v_user.username,
    v_user.id,
    v_app,
    COALESCE(v_reason, 'Identity linked'),
    ARRAY['issuer', 'subject'],
    NULL,
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject)
  );
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.link_oidc_identity(uuid, text, text, text, boolean) TO myctx_runtime;

CREATE FUNCTION mcp.provision_oidc_user(
  p_issuer text, p_subject text, p_preferred_username text, p_display_name text, p_email text,
  p_email_verified boolean DEFAULT false, p_starter_circles text[] DEFAULT '{}'::text[]
) RETURNS TABLE (user_id uuid, username text, display_name text, enabled boolean, created boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp, public AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := COALESCE(p_subject, '');
  v_display_name    TEXT := btrim(COALESCE(p_display_name, ''));
  v_email           TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified  BOOLEAN;
  v_existing        RECORD;
  v_base            TEXT;
  v_candidate       TEXT;
  v_suffix          INTEGER;
  v_suffix_str      TEXT;
  v_user_id         UUID;
  v_username        TEXT;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
  v_prev_actor      TEXT;
  v_prev_reason     TEXT;
BEGIN
  -- 1. Strict input validation
  IF v_issuer = ''
     OR char_length(v_issuer) > 1024
     OR v_issuer = '__legacy__'
     OR v_issuer ~ '[[:cntrl:]]'
     OR v_issuer !~ '^https?://[^[:space:]]+$' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer'
      USING ERRCODE = '22023';
  END IF;

  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 512
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_display_name) > 120
     OR v_display_name ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid display name'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320
     OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email'
      USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- 2. Serialize concurrent logins/provisioning for the same (issuer, subject).
  --    Strict lock partial order: 7105 (per-identity) -> 7104 (slug alloc) -> 7101 (per-name).
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(v_issuer || chr(31) || v_subject, 7105)
  );

  -- 3. Fast path: check if (issuer, subject) is already bound
  SELECT u.id, u.username, u.display_name, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username::text,
      v_existing.display_name::text,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- 4. Acquire global provisioning lock so concurrent slug allocation and verified-email checks cannot race
  PERFORM pg_catalog.pg_advisory_xact_lock(7104::BIGINT);

  -- Re-check after acquiring 7104 in case mcp.redeem_invite or mcp.link_oidc_identity bound this identity
  SELECT u.id, u.username, u.display_name, u.enabled
  INTO v_existing
  FROM mcp.user_identities ui
  JOIN context.users u ON u.id = ui.user_id
  WHERE ui.issuer = v_issuer
    AND ui.subject = v_subject
  FOR UPDATE OF u;

  IF FOUND THEN
    IF NOT v_existing.enabled THEN
      RAISE EXCEPTION 'user account is disabled'
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    END IF;

    IF v_email_verified AND NOT EXISTS (
      SELECT 1
      FROM mcp.user_identities ui
      WHERE ui.email_verified
        AND ui.email <> ''
        AND lower(btrim(ui.email)) = lower(v_email)
        AND ui.user_id <> v_existing.id
    ) THEN
      UPDATE mcp.user_identities
      SET last_login_at  = now(),
          email          = v_email,
          email_verified = TRUE
      WHERE issuer = v_issuer
        AND subject = v_subject;
    ELSE
      UPDATE mcp.user_identities
      SET last_login_at = now()
      WHERE issuer = v_issuer
        AND subject = v_subject;
    END IF;

    RETURN QUERY
    SELECT
      v_existing.id,
      v_existing.username::text,
      v_existing.display_name::text,
      v_existing.enabled,
      FALSE;
    RETURN;
  END IF;

  -- Reject auto-provisioning a duplicate account when another user already holds this verified email
  IF v_email_verified AND EXISTS (
    SELECT 1
    FROM mcp.user_identities ui
    WHERE ui.email_verified
      AND ui.email <> ''
      AND lower(btrim(ui.email)) = lower(v_email)
  ) THEN
    RAISE EXCEPTION 'Verified email already belongs to an existing account'
      USING ERRCODE = '23505', DETAIL = 'verified_email_exists';
  END IF;

  -- 5. Derive a username from the preferred one (<= 63 chars)
  v_base := lower(public.unaccent(COALESCE(p_preferred_username, '')));
  v_base := regexp_replace(v_base, '[^a-z0-9_]+', '_', 'g');
  v_base := regexp_replace(v_base, '_+', '_', 'g');
  v_base := btrim(v_base, '_');

  IF v_base = '' THEN
    v_base := 'u_user';
  ELSIF v_base !~ '^[a-z]' THEN
    v_base := 'u_' || v_base;
  END IF;

  v_base := left(v_base, 63);

  -- 6. Deterministically allocate a non-colliding username across context.users AND context.circles
  v_username := NULL;
  v_candidate := v_base;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
  IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
     AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
    v_username := v_candidate;
  ELSE
    FOR v_suffix IN 2..10000 LOOP
      v_suffix_str := '_' || v_suffix::text;
      v_candidate := left(v_base, 63 - char_length(v_suffix_str)) || v_suffix_str;
      PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_candidate, 7101));
      IF NOT EXISTS (SELECT 1 FROM context.users u WHERE u.username = v_candidate)
         AND NOT EXISTS (SELECT 1 FROM context.circles c WHERE c.name = v_candidate) THEN
        v_username := v_candidate;
        EXIT;
      END IF;
    END LOOP;
  END IF;

  IF v_username IS NULL THEN
    RAISE EXCEPTION 'Unable to allocate unique username for preferred slug %', v_base
      USING ERRCODE = '53000';
  END IF;

  -- 7. Insert user, bind identity (storing email ONLY when verified), join starter circles
  v_prev_user_id := pg_catalog.current_setting('myctx.user_id', true);
  v_prev_actor   := pg_catalog.current_setting('myctx.actor', true);
  v_prev_reason  := pg_catalog.current_setting('myctx.reason', true);

  PERFORM pg_catalog.set_config('myctx.user_id', '', true);
  PERFORM pg_catalog.set_config('myctx.actor', 'oidc_auto_provision', true);
  PERFORM pg_catalog.set_config('myctx.reason', left('auto-provisioned via ' || v_issuer, 500), true);

  BEGIN
    INSERT INTO context.users (username, display_name, enabled)
    VALUES (v_username, v_display_name, TRUE)
    RETURNING id INTO v_user_id;

    INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
    VALUES (
      v_issuer,
      v_subject,
      v_user_id,
      CASE WHEN v_email_verified THEN v_email END,
      v_email_verified,
      now()
    );

    -- Non-secret audit row for identity binding (NEVER logs email)
    INSERT INTO context.audit_log (
      table_name, action, record_id, revision, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_username,
      NULL, 'oidc_auto_provision', left('auto-provisioned via ' || v_issuer, 500),
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user_id, 'issuer', v_issuer, 'subject', v_subject)
    );

    FOR v_circle IN
      SELECT DISTINCT lower(btrim(c))
      FROM unnest(COALESCE(p_starter_circles, '{}'::TEXT[])) AS c
      WHERE btrim(c) <> ''
      ORDER BY 1 ASC
    LOOP
      SELECT c.archived_at INTO v_circle_archived
      FROM context.circles c
      WHERE c.name = v_circle
      FOR SHARE;

      IF FOUND AND v_circle_archived IS NULL THEN
        INSERT INTO context.circle_members (circle, user_id, role)
        VALUES (v_circle, v_user_id, 'write')
        ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
      END IF;
    END LOOP;
  EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
    PERFORM pg_catalog.set_config('myctx.actor', COALESCE(v_prev_actor, ''), true);
    PERFORM pg_catalog.set_config('myctx.reason', COALESCE(v_prev_reason, ''), true);
    RAISE;
  END;

  PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
  PERFORM pg_catalog.set_config('myctx.actor', COALESCE(v_prev_actor, ''), true);
  PERFORM pg_catalog.set_config('myctx.reason', COALESCE(v_prev_reason, ''), true);

  RETURN QUERY
  SELECT
    v_user_id,
    v_username,
    v_display_name,
    TRUE,
    TRUE;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.provision_oidc_user(text, text, text, text, text, boolean, text[]) TO myctx_runtime;

CREATE FUNCTION mcp.redeem_invite(
  p_token_hash bytea, p_issuer text, p_subject text, p_email text DEFAULT ''::text, p_email_verified boolean
  DEFAULT false
) RETURNS TABLE (user_id uuid, username context.username, display_name context.display_name)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer          TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject         TEXT := COALESCE(p_subject, '');
  v_email           TEXT := btrim(COALESCE(p_email, ''));
  v_email_verified  BOOLEAN;
  v_app             TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason          TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_inv             mcp.user_invites%ROWTYPE;
  v_user            context.users%ROWTYPE;
  v_target_user_id  UUID;
  v_existing_uid    UUID;
  v_inserted        BOOLEAN;
  v_creator_uid     UUID;
  v_creator_enabled BOOLEAN;
  v_circle          TEXT;
  v_circle_archived TIMESTAMPTZ;
  v_prev_user_id    TEXT;
BEGIN
  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_issuer = ''
     OR v_issuer = '__legacy__'
     OR v_issuer !~ '^https?://[^[:space:]]+$'
     OR v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR v_subject ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid OIDC issuer or subject'
      USING ERRCODE = '22023';
  END IF;

  IF char_length(v_email) > 320 OR v_email ~ '[[:cntrl:]]' THEN
    RAISE EXCEPTION 'Invalid email' USING ERRCODE = '22023';
  END IF;

  v_email_verified := COALESCE(p_email_verified, FALSE) AND v_email <> '';

  -- Read target user_id unlocked first so we lock context.users BEFORE mcp.user_invites.
  SELECT inv.user_id INTO v_target_user_id
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = v_target_user_id
  FOR UPDATE;

  SELECT inv.* INTO v_inv
  FROM mcp.user_invites inv
  WHERE inv.token_hash = p_token_hash
  FOR UPDATE;

  IF NOT FOUND
     OR v_inv.redeemed_at IS NOT NULL
     OR v_inv.revoked_at IS NOT NULL
     OR v_inv.expires_at <= now() THEN
    RAISE EXCEPTION 'Invite is invalid or expired'
      USING ERRCODE = '23514', DETAIL = 'invite_invalid_or_expired';
  END IF;

  IF v_user.id IS NULL OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'Target user account is disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  -- Enforce optional issuer restriction
  IF NULLIF(btrim(COALESCE(v_inv.allowed_issuer, '')), '') IS NOT NULL
     AND btrim(v_inv.allowed_issuer) <> v_issuer THEN
    RAISE EXCEPTION 'Invite is restricted to a different identity provider'
      USING ERRCODE = '42501', DETAIL = 'invite_issuer_mismatch';
  END IF;

  -- Enforce optional verified-email restriction
  IF NULLIF(btrim(COALESCE(v_inv.expected_email, '')), '') IS NOT NULL
     AND (
       NOT v_email_verified
       OR lower(v_email) <> lower(btrim(v_inv.expected_email))
     ) THEN
    RAISE EXCEPTION 'Invite requires a verified email matching the invited address'
      USING ERRCODE = '42501', DETAIL = 'invite_email_mismatch';
  END IF;

  -- Check cross-user identity conflict BEFORE mutating invite so rollback leaves invite unconsumed
  SELECT ui.user_id INTO v_existing_uid
  FROM mcp.user_identities ui
  WHERE ui.issuer = v_issuer AND ui.subject = v_subject
  FOR UPDATE;

  IF FOUND AND v_existing_uid <> v_user.id THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified, last_login_at)
  VALUES (
    v_issuer,
    v_subject,
    v_user.id,
    CASE WHEN v_email_verified THEN v_email END,
    v_email_verified,
    now()
  )
  ON CONFLICT (issuer, subject) DO UPDATE
    SET email          = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN EXCLUDED.email
                           ELSE mcp.user_identities.email
                         END,
        email_verified = CASE
                           WHEN EXCLUDED.email_verified AND EXCLUDED.email <> '' THEN TRUE
                           ELSE mcp.user_identities.email_verified
                         END,
        last_login_at  = now()
    WHERE mcp.user_identities.user_id = EXCLUDED.user_id
  RETURNING (xmax = 0) INTO v_inserted;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OIDC identity is already linked to another user'
      USING ERRCODE = '23505', DETAIL = 'identity_already_linked';
  END IF;

  UPDATE mcp.user_invites
  SET redeemed_at = now()
  WHERE token_hash = p_token_hash;

  -- Non-secret audit rows (NEVER logs token_hash, raw token, or email)
  INSERT INTO context.audit_log (
    table_name, action, record_id, revision, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_invites', 'UPDATE', NULL, NULL, v_user.username,
    v_user.id, v_app, COALESCE(v_reason, 'Invite redeemed'),
    ARRAY['status'],
    jsonb_build_object('user_id', v_user.id, 'invite_id', v_inv.id, 'status', 'pending'),
    jsonb_build_object(
      'user_id',         v_user.id,
      'invite_id',       v_inv.id,
      'starter_circles', to_jsonb(v_inv.starter_circles),
      'expires_at',      v_inv.expires_at,
      'status',          'redeemed'
    )
  );

  IF v_inserted THEN
    INSERT INTO context.audit_log (
      table_name, action, record_id, revision, space,
      changed_by, actor_app, change_reason, changed_fields, old_data, new_data
    )
    VALUES (
      'mcp.user_identities', 'INSERT', NULL, NULL, v_user.username,
      v_user.id, v_app, COALESCE(v_reason, 'Identity linked via invite'),
      ARRAY['issuer', 'subject'],
      NULL,
      jsonb_build_object('user_id', v_user.id, 'issuer', v_issuer, 'subject', v_subject)
    );
  END IF;

  -- Apply starter_circles in canonical ORDER BY c ASC without downgrading existing circle owners
  IF cardinality(v_inv.starter_circles) > 0 THEN
    v_creator_uid := v_inv.created_by;
    -- No creator means the administrator.
    v_creator_enabled := v_creator_uid IS NULL OR EXISTS (
      SELECT FROM context.users cu WHERE cu.id = v_creator_uid AND cu.enabled
    );

    IF v_creator_enabled THEN
      v_prev_user_id := pg_catalog.current_setting('myctx.user_id', true);
      IF v_creator_uid IS NOT NULL THEN
        PERFORM pg_catalog.set_config('myctx.user_id', v_creator_uid::TEXT, true);
      ELSE
        PERFORM pg_catalog.set_config('myctx.user_id', '', true);
      END IF;
      BEGIN
        FOR v_circle IN
          SELECT DISTINCT lower(btrim(c))
          FROM unnest(v_inv.starter_circles) AS c
          WHERE btrim(c) <> ''
          ORDER BY 1 ASC
        LOOP
          SELECT c.archived_at INTO v_circle_archived
          FROM context.circles c
          WHERE c.name = v_circle
          FOR SHARE;

          IF FOUND
             AND v_circle_archived IS NULL
             AND (
               v_creator_uid IS NULL
               OR context._circle_access_for_user(v_circle, v_creator_uid) = 3
             ) THEN
            INSERT INTO context.circle_members (circle, user_id, role, invited_by)
            VALUES (v_circle, v_user.id, 'write', v_creator_uid)
            ON CONFLICT ON CONSTRAINT circle_members_pkey DO NOTHING;
          END IF;
        END LOOP;
      EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
        RAISE;
      END;
      PERFORM pg_catalog.set_config('myctx.user_id', COALESCE(v_prev_user_id, ''), true);
    END IF;
  END IF;

  RETURN QUERY SELECT v_user.id, v_user.username, v_user.display_name;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.redeem_invite(bytea, text, text, text, boolean) TO myctx_runtime;

CREATE FUNCTION mcp.touch_identity_login(p_issuer text, p_subject text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer  TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject TEXT := COALESCE(p_subject, '');
BEGIN
  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN
    RETURN;
  END IF;

  UPDATE mcp.user_identities
  SET last_login_at = now()
  WHERE issuer = v_issuer
    AND subject = v_subject;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.touch_identity_login(text, text) TO myctx_runtime;

CREATE FUNCTION mcp.unlink_oidc_identity(p_user_id uuid, p_issuer text, p_subject text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, mcp AS $$
DECLARE
  v_issuer        TEXT := btrim(COALESCE(p_issuer, ''));
  v_subject       TEXT := COALESCE(p_subject, '');
  v_app           TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason        TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.reason', true), '')), '');
  v_user          context.users%ROWTYPE;
  v_total_ids     INTEGER;
  v_target_exists BOOLEAN;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN
    RAISE EXCEPTION 'OIDC identity not found'
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  SELECT u.* INTO v_user
  FROM context.users u
  WHERE u.id = p_user_id
  FOR UPDATE;

  IF NOT FOUND OR NOT v_user.enabled THEN
    RAISE EXCEPTION 'User account is missing or disabled'
      USING ERRCODE = '42501', DETAIL = 'user_disabled';
  END IF;

  SELECT
    COUNT(*)::INTEGER,
    BOOL_OR(ui.issuer = v_issuer AND ui.subject = v_subject)
  INTO v_total_ids, v_target_exists
  FROM (
    SELECT issuer, subject
    FROM mcp.user_identities
    WHERE user_id = p_user_id
    ORDER BY issuer ASC, subject ASC
    FOR UPDATE
  ) ui;

  IF NOT COALESCE(v_target_exists, FALSE) THEN
    RAISE EXCEPTION 'OIDC identity not found for user %', p_user_id
      USING ERRCODE = '02000', DETAIL = 'identity_not_found';
  END IF;

  IF v_total_ids <= 1 THEN
    RAISE EXCEPTION 'Cannot unlink the last remaining OIDC identity'
      USING ERRCODE = '23514', DETAIL = 'last_identity';
  END IF;

  DELETE FROM mcp.user_identities
  WHERE user_id = p_user_id
    AND issuer = v_issuer
    AND subject = v_subject;

  UPDATE mcp.web_sessions
  SET revoked_at = now()
  WHERE user_id = p_user_id
    AND identity_issuer = v_issuer
    AND identity_subject = v_subject
    AND revoked_at IS NULL;

  INSERT INTO context.audit_log (
    table_name, action, record_id, revision, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'mcp.user_identities',
    'DELETE',
    NULL,
    NULL,
    v_user.username,
    v_user.id,
    v_app,
    COALESCE(v_reason, 'Identity unlinked'),
    ARRAY['issuer', 'subject'],
    jsonb_build_object('user_id', p_user_id, 'issuer', v_issuer, 'subject', v_subject),
    NULL
  );
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.unlink_oidc_identity(uuid, text, text) TO myctx_runtime;

CREATE VIEW context.user_directory WITH (security_invoker = false) AS
SELECT
  id,
  username,
  display_name,
  enabled
FROM context.users
WHERE context.acting_user_id() IS NOT null AND context.my_is_enabled() AND context.has_scope('context:read');
COMMENT ON VIEW context.user_directory IS
'Fail-closed non-privileged user directory view exposing only (id, username, display_name, enabled) to active authenticated app users holding context:read scope.';
GRANT SELECT ON context.user_directory TO myctx_request;

CREATE VIEW mcp.users_ro WITH (security_invoker = false) AS
SELECT
  id AS user_id,
  username,
  display_name,
  enabled,
  tokens_valid_after,
  merged_into_user_id,
  created_at,
  updated_at
FROM context.users;
COMMENT ON VIEW mcp.users_ro IS
'Read-only view owned by myctx_owner (security_invoker = false) exposing user_id and auth metadata to myctx_runtime with ZERO USAGE on schema context.';
GRANT SELECT ON mcp.users_ro TO myctx_runtime;

-- mcp.user_identities
GRANT SELECT ON mcp.user_identities TO myctx_runtime;

-- mcp.user_invites
GRANT SELECT ON mcp.user_invites TO myctx_runtime;

-- mcp.web_sessions
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.web_sessions TO myctx_runtime;

-- mcp.auth_transactions
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.auth_transactions TO myctx_runtime;

-- mcp.logout_token_jtis
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.logout_token_jtis TO myctx_runtime;

-- mcp.auth_audit_log
GRANT SELECT, INSERT ON mcp.auth_audit_log TO myctx_runtime;
GRANT USAGE, SELECT ON SEQUENCE mcp.auth_audit_log_id_seq TO myctx_runtime;

CREATE FUNCTION context.trg_users_after_rename_space_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
BEGIN
  IF NEW.username IS NOT DISTINCT FROM OLD.username THEN
    RETURN NEW;
  END IF;

  -- Lock the records of this space by ID before they move.
  -- Runs at pg_trigger_depth() = 2 inside context.records triggers, so the owner checks
  -- of trg_records_before_write are cleanly bypassed for legitimate username renames.
  PERFORM 1
  FROM context.records i
  WHERE i.space = OLD.username
  ORDER BY i.id ASC
  FOR UPDATE;

  -- Move the keys before the records, or trg_records_after_space_change would end them. Rows already under
  -- the new name are leftovers: no record can be in that space yet.
  DELETE FROM context.record_keys WHERE space = NEW.username;
  UPDATE context.record_keys SET space = NEW.username WHERE space = OLD.username;

  UPDATE context.records
  SET space = NEW.username
  WHERE space = OLD.username;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_users_after_rename_space_sync AFTER UPDATE OF username ON context.users
FOR EACH ROW EXECUTE FUNCTION context.trg_users_after_rename_space_sync();

CREATE FUNCTION context.trg_users_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
BEGIN
  NEW.display_name := COALESCE(NEW.display_name, '');

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.username, 7101));

    IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
      RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
        USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
    END IF;

    NEW.created_at := now();
    NEW.updated_at := now();
  ELSE
    IF NEW.id IS DISTINCT FROM OLD.id THEN
      RAISE EXCEPTION 'User id % is immutable and cannot be changed', OLD.id
        USING ERRCODE = '23514', DETAIL = 'user_id_immutable';
    END IF;

    IF NEW.username IS DISTINCT FROM OLD.username THEN
      -- Lock both names in deterministic order under shared 7101 namespace lock
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(LEAST(OLD.username, NEW.username), 7101)
      );
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(GREATEST(OLD.username, NEW.username), 7101)
      );

      IF EXISTS (SELECT 1 FROM context.circles WHERE name = NEW.username) THEN
        RAISE EXCEPTION 'Username % conflicts with an existing circle', NEW.username
          USING ERRCODE = '23514', DETAIL = 'username_conflicts_with_circle';
      END IF;
    END IF;

    NEW.created_at := OLD.created_at;
    IF NEW.username IS DISTINCT FROM OLD.username
       OR NEW.display_name IS DISTINCT FROM OLD.display_name
       OR NEW.enabled IS DISTINCT FROM OLD.enabled
       OR NEW.tokens_valid_after IS DISTINCT FROM OLD.tokens_valid_after
       OR NEW.merged_into_user_id IS DISTINCT FROM OLD.merged_into_user_id THEN
      NEW.updated_at := now();
    ELSE
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_users_before_write BEFORE INSERT OR UPDATE ON context.users
FOR EACH ROW EXECUTE FUNCTION context.trg_users_before_write();
