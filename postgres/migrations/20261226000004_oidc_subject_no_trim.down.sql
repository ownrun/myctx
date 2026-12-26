-- Restore prior btrim behavior in SQL identity functions in place.
DO $migration$
DECLARE
  ddl text;
BEGIN
  -- 1. mcp.advance_identity_tokens_valid_after
  ddl := pg_get_functiondef('mcp.advance_identity_tokens_valid_after(text,text)'::regprocedure);
  IF strpos(ddl, $old$v_subject  TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.advance_identity_tokens_valid_after definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject  TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject  TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$,
    $new$  IF v_issuer = '' OR v_subject = '' THEN$new$
  );
  EXECUTE ddl;

  -- 2. mcp.link_oidc_identity
  ddl := pg_get_functiondef('mcp.link_oidc_identity(uuid,text,text,text,boolean)'::regprocedure);
  IF strpos(ddl, $old$v_subject        TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 255$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.link_oidc_identity definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject        TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject        TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 255$old$,
    $new$  IF v_subject = ''
     OR char_length(v_subject) > 255$new$
  );
  EXECUTE ddl;

  -- 3. mcp.provision_oidc_user
  ddl := pg_get_functiondef('mcp.provision_oidc_user(text,text,text,text,text,boolean,text[])'::regprocedure);
  IF strpos(ddl, $old$v_subject         TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 255$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.provision_oidc_user definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject         TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject         TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$  IF v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR char_length(v_subject) > 255$old$,
    $new$  IF v_subject = ''
     OR char_length(v_subject) > 255$new$
  );
  EXECUTE ddl;

  -- 4. mcp.redeem_invite
  ddl := pg_get_functiondef('mcp.redeem_invite(bytea,text,text,text,boolean)'::regprocedure);
  IF strpos(ddl, $old$v_subject         TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$     OR v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR v_subject ~ '[[:cntrl:]]' THEN$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.redeem_invite definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject         TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject         TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$     OR v_subject = ''
     OR v_subject <> btrim(v_subject)
     OR v_subject ~ '^[[:space:]]|[[:space:]]$'
     OR v_subject ~ '[[:cntrl:]]' THEN$old$,
    $new$     OR v_subject = '' THEN$new$
  );
  EXECUTE ddl;

  -- 5. mcp.touch_identity_login
  ddl := pg_get_functiondef('mcp.touch_identity_login(text,text)'::regprocedure);
  IF strpos(ddl, $old$v_subject TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.touch_identity_login definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$,
    $new$  IF v_issuer = '' OR v_subject = '' THEN$new$
  );
  EXECUTE ddl;

  -- 6. mcp.unlink_oidc_identity
  ddl := pg_get_functiondef('mcp.unlink_oidc_identity(uuid,text,text)'::regprocedure);
  IF strpos(ddl, $old$v_subject       TEXT := COALESCE(p_subject, '');$old$) = 0
     OR strpos(ddl, $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$) = 0 THEN
    RAISE EXCEPTION 'Unexpected mcp.unlink_oidc_identity definition';
  END IF;
  ddl := replace(
    ddl,
    $old$v_subject       TEXT := COALESCE(p_subject, '');$old$,
    $new$v_subject       TEXT := btrim(COALESCE(p_subject, ''));$new$
  );
  ddl := replace(
    ddl,
    $old$  IF v_subject <> btrim(v_subject) OR v_subject ~ '^[[:space:]]|[[:space:]]$' THEN
    RAISE EXCEPTION 'Invalid OIDC subject'
      USING ERRCODE = '22023';
  END IF;

  IF v_issuer = '' OR v_subject = '' THEN$old$,
    $new$  IF v_issuer = '' OR v_subject = '' THEN$new$
  );
  EXECUTE ddl;
END
$migration$;
