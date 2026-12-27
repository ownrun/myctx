-- Single-use links for downloads, uploads and source setup. The token is the permission.

CREATE FUNCTION mcp.issue_file_link(
  token_hash bytea, uid uuid, purpose text, target uuid, details jsonb, lifetime bigint, capacity bigint
) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    issued timestamptz;
    until_at timestamptz;
    is_upload boolean := purpose='upload';
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:links:'||uid,0));
    issued := clock_timestamp();
    IF (SELECT count(*) FROM mcp.link_issues i WHERE i.owner_id=uid AND i.upload=is_upload
        AND i.issued_at>issued-interval '1 minute') >=
        (CASE WHEN is_upload THEN 10 ELSE 60 END) THEN RETURN NULL; END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:links:capacity',0));
    issued := clock_timestamp();
    IF (SELECT count(*) FROM mcp.file_links WHERE outcome IS NULL
        AND (expires_at>issued OR lease_until>issued))>=capacity THEN
        IF is_upload THEN RETURN NULL; END IF;
        DELETE FROM mcp.file_links WHERE digest=(
            SELECT digest FROM mcp.file_links WHERE owner_id=uid AND kind IN ('download','secret')
                AND expires_at>issued ORDER BY issued_at,digest LIMIT 1 FOR UPDATE);
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    until_at := issued + lifetime * interval '1 second';
    INSERT INTO mcp.file_links(digest,owner_id,kind,target_id,payload,issued_at,expires_at)
        VALUES(token_hash,uid,purpose,target,details,issued,until_at);
    INSERT INTO mcp.link_issues VALUES(uid,is_upload,issued);
    RETURN until_at;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.issue_file_link(bytea, uuid, text, uuid, jsonb, bigint, bigint) TO myctx_mcp;

CREATE FUNCTION mcp.issue_setup_draft(
  token_hash bytea, uid uuid, details jsonb
) RETURNS timestamp with time zone
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    issued timestamptz;
    until_at timestamptz;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:drafts:'||uid,0));
    PERFORM pg_advisory_xact_lock(hashtextextended('myctx:drafts:capacity',0));
    issued := clock_timestamp();
    IF (SELECT count(*) FROM mcp.setup_drafts WHERE expires_at>issued AND owner_id=uid)>=20
       OR (SELECT count(*) FROM mcp.setup_drafts WHERE expires_at>issued)>=200 THEN
        DELETE FROM mcp.setup_drafts WHERE digest=(
            SELECT digest FROM mcp.setup_drafts WHERE owner_id=uid AND expires_at>issued
            ORDER BY issued_at,digest LIMIT 1 FOR UPDATE);
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    until_at := issued+interval '15 minutes';
    INSERT INTO mcp.setup_drafts VALUES(token_hash,uid,details,issued,until_at);
    RETURN until_at;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.issue_setup_draft(bytea, uuid, jsonb) TO myctx_mcp;

CREATE FUNCTION mcp.take_setup_draft(token_hash bytea, uid uuid) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM mcp.setup_drafts WHERE digest=token_hash AND owner_id=uid
        AND expires_at>clock_timestamp() RETURNING payload
$$;
GRANT EXECUTE ON FUNCTION mcp.take_setup_draft(bytea, uuid) TO myctx_mcp;

CREATE FUNCTION mcp.file_link(
  token_hash bytea, purpose text
) RETURNS TABLE (
  owner_id uuid,
  target_id uuid,
  payload jsonb,
  issued_at timestamp with time zone,
  expires_at timestamp with time zone,
  activation bytea,
  failures smallint,
  busy boolean,
  outcome text
)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT l.owner_id,l.target_id,l.payload,l.issued_at,l.expires_at,l.activation,l.failures,
        coalesce(l.lease_until>clock_timestamp(),false),l.outcome
    FROM mcp.file_links l JOIN context.users u ON u.id=l.owner_id
    WHERE l.digest=token_hash AND l.kind=purpose AND l.expires_at>clock_timestamp()
        AND u.enabled AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after)
$$;
GRANT EXECUTE ON FUNCTION mcp.file_link(bytea, text) TO myctx_mcp;

CREATE FUNCTION mcp.activate_download(token_hash bytea, cookie_hash bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mcp.file_links SET activation=cookie_hash
    WHERE digest=token_hash AND kind='download' AND expires_at>clock_timestamp() RETURNING true
$$;
GRANT EXECUTE ON FUNCTION mcp.activate_download(bytea, bytea) TO myctx_mcp;

-- Expiry limits admission. An accepted upload has its own progress lease.
CREATE FUNCTION mcp.claim_upload(token_hash bytea) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mcp.file_links SET attempt=gen_random_uuid(),
        lease_until=clock_timestamp()+interval '1 minute'
    WHERE digest=token_hash AND kind='upload' AND outcome IS NULL AND expires_at>clock_timestamp()
        AND (lease_until IS NULL OR lease_until<=clock_timestamp()) RETURNING attempt
$$;
GRANT EXECUTE ON FUNCTION mcp.claim_upload(bytea) TO myctx_mcp;

CREATE FUNCTION mcp.renew_upload(ticket uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mcp.file_links SET lease_until=clock_timestamp()+interval '1 minute'
    WHERE attempt=ticket AND lease_until>clock_timestamp() RETURNING true
$$;
GRANT EXECUTE ON FUNCTION mcp.renew_upload(uuid) TO myctx_mcp;

CREATE FUNCTION mcp.release_upload(ticket uuid, charge boolean) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mcp.file_links SET failures=failures+charge::integer, attempt=NULL, lease_until=NULL,
        outcome=CASE WHEN charge AND failures>=4 THEN 'exhausted' END
    WHERE attempt=ticket AND lease_until>clock_timestamp()
$$;
GRANT EXECUTE ON FUNCTION mcp.release_upload(uuid, boolean) TO myctx_mcp;

-- Called inside the same RLS transaction as file publication or secret redemption.
CREATE FUNCTION context.spend_file_link(target uuid, ticket uuid, secret_hash bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := context._acting_enabled_user_id();
    cutoff timestamptz;
BEGIN
    SELECT tokens_valid_after INTO cutoff FROM context.users WHERE id=uid;
    IF ticket IS NOT NULL AND secret_hash IS NULL THEN
        -- A receipt lasts until link expiry, without counting against capacity.
        UPDATE mcp.file_links SET outcome='published', attempt=NULL, lease_until=NULL
            WHERE owner_id=uid AND kind='upload' AND target_id IS NOT DISTINCT FROM target AND attempt=ticket
                AND lease_until>clock_timestamp() AND (cutoff IS NULL OR issued_at>=cutoff);
    ELSIF ticket IS NULL AND secret_hash IS NOT NULL THEN
        DELETE FROM mcp.file_links WHERE owner_id=uid AND kind='secret'
            AND target_id=target AND digest=secret_hash AND expires_at>clock_timestamp()
            AND (cutoff IS NULL OR issued_at>=cutoff);
    ELSE
        RETURN false;
    END IF;
    RETURN FOUND;
END;
$$;
GRANT EXECUTE ON FUNCTION context.spend_file_link(uuid, uuid, bytea) TO myctx_user;

CREATE FUNCTION mcp.spend_multipart_link(token_hash bytea, ticket uuid, session_id uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mcp.file_links l SET outcome='multipart', attempt=NULL, lease_until=NULL
    FROM mcp.blob_uploads b,context.users u
    WHERE l.digest=token_hash AND l.attempt=ticket AND l.lease_until>clock_timestamp()
        AND l.kind='upload'
        AND b.id=session_id AND b.status='initializing' AND b.capability_token_hash=l.digest
        AND coalesce(b.replace_file_id,b.document_id) IS NOT DISTINCT FROM l.target_id AND b.user_id=l.owner_id AND u.id=l.owner_id AND u.enabled
        AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after) RETURNING true
$$;
GRANT EXECUTE ON FUNCTION mcp.spend_multipart_link(bytea, uuid, uuid) TO myctx_mcp;

CREATE FUNCTION mcp.prune_links() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM mcp.file_links WHERE digest IN (SELECT digest FROM mcp.file_links
        WHERE expires_at<=statement_timestamp() AND (lease_until IS NULL OR lease_until<=statement_timestamp())
        ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED);
    DELETE FROM mcp.setup_drafts WHERE digest IN (SELECT digest FROM mcp.setup_drafts
        WHERE expires_at<=statement_timestamp() ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED);
    DELETE FROM mcp.link_issues WHERE ctid IN (SELECT ctid FROM mcp.link_issues
        WHERE issued_at<=statement_timestamp()-interval '1 minute' ORDER BY issued_at LIMIT 1000 FOR UPDATE SKIP LOCKED);
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.prune_links() TO myctx_mcp;

-- mcp.blob_uploads
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.blob_uploads TO myctx_mcp;

-- mcp.blob_upload_parts
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.blob_upload_parts TO myctx_mcp;

-- mcp.file_links has row security and no policy, so only its owner can use it.
-- mcp.link_issues has row security and no policy, so only its owner can use it.
-- mcp.setup_drafts has row security and no policy, so only its owner can use it.
