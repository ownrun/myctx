-- Verify that all SQL OIDC identity functions reject subjects with leading or
-- trailing whitespace instead of collapsing them via btrim.
BEGIN;

DO $$
DECLARE
  v_issuer     CONSTANT TEXT := 'https://id.example.com';
  v_alice_uid  UUID;
  v_bob_uid    UUID;
  v_invite_tok BYTEA := sha256('oidc-sub-no-trim-invite'::bytea);
  v_bad_sub    TEXT;
  v_sqlstate   TEXT;
  v_count      INTEGER;
  v_tva        TIMESTAMPTZ;
  v_last_login TIMESTAMPTZ;
BEGIN
  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('u43_alice', 'Alice', TRUE)
  RETURNING id INTO v_alice_uid;

  INSERT INTO context.users (username, display_name, enabled)
  VALUES ('u43_bob', 'Bob', TRUE)
  RETURNING id INTO v_bob_uid;

  INSERT INTO mcp.user_invites (token_hash, user_id, expires_at)
  VALUES (v_invite_tok, v_bob_uid, now() + interval '1 hour');

  SET LOCAL SESSION AUTHORIZATION myctx_runtime;

  -- Baseline: valid subjects without surrounding whitespace work as expected.
  PERFORM mcp.link_oidc_identity(v_alice_uid, v_issuer, 'alice', 'alice@example.com', TRUE);
  PERFORM mcp.link_oidc_identity(v_alice_uid, 'https://alt.example.com', rpad('alice-alt', 512, 'x'), '', FALSE);

  SELECT last_login_at, tokens_valid_after INTO v_last_login, v_tva
  FROM mcp.user_identities
  WHERE issuer = v_issuer AND subject = 'alice';

  -- Every padded subject must raise 22023 across all six identity functions
  -- and must never collapse onto or modify the existing 'alice' binding.
  FOREACH v_bad_sub IN ARRAY ARRAY['alice ', ' alice', '  ', E'\talice', E'alice\n'] LOOP
    v_sqlstate := '';
    BEGIN
      PERFORM * FROM mcp.provision_oidc_user(
        v_issuer, v_bad_sub, 'u43_other', 'Other', '', FALSE, '{}'
      );
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: provision_oidc_user accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;

    v_sqlstate := '';
    BEGIN
      PERFORM mcp.link_oidc_identity(v_bob_uid, v_issuer, v_bad_sub, '', FALSE);
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: link_oidc_identity accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;

    v_sqlstate := '';
    BEGIN
      PERFORM * FROM mcp.redeem_invite(v_invite_tok, v_issuer, v_bad_sub, '', FALSE);
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: redeem_invite accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;

    v_sqlstate := '';
    BEGIN
      PERFORM mcp.touch_identity_login(v_issuer, v_bad_sub);
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: touch_identity_login accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;

    v_sqlstate := '';
    BEGIN
      PERFORM mcp.advance_identity_tokens_valid_after(v_issuer, v_bad_sub, now());
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: advance_identity_tokens_valid_after accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;

    v_sqlstate := '';
    BEGIN
      PERFORM mcp.unlink_oidc_identity(v_alice_uid, v_issuer, v_bad_sub);
    EXCEPTION WHEN OTHERS THEN
      GET STACKED DIAGNOSTICS v_sqlstate = RETURNED_SQLSTATE;
    END;
    IF v_sqlstate <> '22023' THEN
      RAISE EXCEPTION 'FAIL: unlink_oidc_identity accepted padded subject % (sqlstate=%)', quote_literal(v_bad_sub), v_sqlstate;
    END IF;
  END LOOP;

  -- Confirm 'alice' was neither unlinked nor revoked by the rejected calls.
  SELECT count(*)::integer INTO v_count
  FROM mcp.user_identities
  WHERE user_id = v_alice_uid AND issuer = v_issuer AND subject = 'alice'
    AND tokens_valid_after IS NOT DISTINCT FROM v_tva
    AND last_login_at IS NOT DISTINCT FROM v_last_login;
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'FAIL: padded subject calls modified or removed existing alice identity';
  END IF;

  -- Valid redeem_invite with exact subject still succeeds.
  PERFORM * FROM mcp.redeem_invite(v_invite_tok, v_issuer, 'bob', '', FALSE);
  SELECT count(*)::integer INTO v_count
  FROM mcp.user_identities
  WHERE user_id = v_bob_uid AND issuer = v_issuer AND subject = 'bob';
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'FAIL: redeem_invite did not bind exact bob subject';
  END IF;
END $$;

ROLLBACK;
