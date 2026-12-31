-- Uploads: the contents that they store, their sessions, and single-use links for downloads, uploads and setup of
-- connected accounts. The token is the permission.

-- Record contents that the server has just stored and hashed. The new copy replaces an
-- older one, which repairs contents that were lost or damaged. gc-blobs removes the old copy.
CREATE FUNCTION context.add_blob(p_sha256 text, p_size bigint, p_uri text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT coalesce(context.my_is_enabled() AND context.has_scope('vault:write'), false) THEN
    RAISE insufficient_privilege;
  END IF;
  INSERT INTO context.blobs AS b (sha256, size_bytes, uri) VALUES (p_sha256, p_size, p_uri)
  ON CONFLICT (sha256) DO UPDATE SET size_bytes = EXCLUDED.size_bytes, uri = EXCLUDED.uri, data = NULL
    WHERE b.uri IS DISTINCT FROM EXCLUDED.uri;
END;
$$;
GRANT EXECUTE ON FUNCTION context.add_blob(text, bigint, text) TO myctx_user;

-- Remember which version has the contents of an upload. It is not the one that the session reserved if the file had
-- the same contents before. The transaction that publishes the contents calls this, so later answers name the same one.
-- Only the first call counts, because two requests can finish the same upload.
-- Returns whether the upload is published now. It is not if purge_trash ended it while this transaction waited for the
-- file. Then the caller must undo everything: add_blob has given these contents a new place in the store, which the
-- server deletes with the upload, and other files can have the same contents.
CREATE FUNCTION context.note_upload_published(p_file_id uuid, p_version uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE mcp.blob_uploads u SET published_version_id = v.id FROM context.record_versions v
  WHERE u.user_id = context.acting_user_id() AND u.file_id = p_file_id AND u.status = 'object_committed'
    AND u.published_version_id IS NULL AND v.id = p_version AND v.checksum = u.computed_sha256
    AND (v.id = u.file_id OR v.replaced_at IS NULL
      AND v.record_id = (SELECT x.record_id FROM context.record_versions x WHERE x.id = u.replace_file_id));
  SELECT EXISTS (SELECT FROM mcp.blob_uploads u
    WHERE u.user_id = context.acting_user_id() AND u.file_id = p_file_id AND u.published_version_id IS NOT NULL);
$$;
GRANT EXECUTE ON FUNCTION context.note_upload_published(uuid, uuid) TO myctx_user;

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
            SELECT digest FROM mcp.file_links WHERE owner_id=uid AND kind='download'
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

CREATE FUNCTION mcp.file_link(
  token_hash bytea, purpose text
) RETURNS TABLE (
  owner_id uuid,
  target_id uuid,
  payload jsonb,
  issued_at timestamp with time zone,
  expires_at timestamp with time zone,
  failures smallint,
  busy boolean,
  outcome text
)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT l.owner_id,l.target_id,l.payload,l.issued_at,l.expires_at,l.failures,
        coalesce(l.lease_until>clock_timestamp(),false),l.outcome
    FROM mcp.file_links l JOIN context.users u ON u.id=l.owner_id
    WHERE l.digest=token_hash AND l.kind=purpose AND l.expires_at>clock_timestamp()
        AND u.enabled AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after)
$$;
GRANT EXECUTE ON FUNCTION mcp.file_link(bytea, text) TO myctx_mcp;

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

-- Called inside the same RLS transaction as file publication.
CREATE FUNCTION context.spend_file_link(target uuid, ticket uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    -- A receipt lasts until link expiry, without counting against capacity.
    UPDATE mcp.file_links l SET outcome='published', attempt=NULL, lease_until=NULL
    FROM context.users u
    WHERE u.id=context._acting_enabled_user_id() AND l.owner_id=u.id AND l.kind='upload'
        AND l.target_id IS NOT DISTINCT FROM target AND l.attempt=ticket AND l.lease_until>clock_timestamp()
        AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after) RETURNING true
$$;
GRANT EXECUTE ON FUNCTION context.spend_file_link(uuid, uuid) TO myctx_user;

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
    -- Few, because a person clicks for each.
    DELETE FROM ingest.password_sign_ins WHERE ends_at<=statement_timestamp();
    DELETE FROM mcp.link_issues WHERE ctid IN (SELECT ctid FROM mcp.link_issues
        WHERE issued_at<=statement_timestamp()-interval '1 minute' ORDER BY issued_at LIMIT 1000 FOR UPDATE SKIP LOCKED);
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.prune_links() TO myctx_mcp;

-- mcp.blob_uploads
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.blob_uploads TO myctx_mcp;

-- The description for a sensitive file arrives encrypted, also an empty one. Without this, the file would get no
-- description and nobody would hear of it. Only new uploads are checked, because the trash empties it later.
CREATE FUNCTION mcp.check_sealed_upload() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.sensitive AND NEW.sealed_description IS NULL THEN
    RAISE EXCEPTION 'The description for a sensitive file must be encrypted'
      USING ERRCODE = '23514', DETAIL = 'text_not_sealed';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER check_sealed_upload BEFORE INSERT ON mcp.blob_uploads
FOR EACH ROW EXECUTE FUNCTION mcp.check_sealed_upload();

-- mcp.blob_upload_parts
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.blob_upload_parts TO myctx_mcp;

-- mcp.file_links has row security and no policy, so only its owner can use it.
-- mcp.link_issues has row security and no policy, so only its owner can use it.
