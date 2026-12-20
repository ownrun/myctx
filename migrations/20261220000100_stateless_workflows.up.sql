-- Anonymous endpoints present high-entropy tokens. Keep only their digests.
-- Entry points below own the rows. No runtime role can enumerate link data.
CREATE TABLE mcp.file_links (
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('download','secret','upload')),
    target_id uuid NOT NULL,
    payload jsonb NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    activation bytea CHECK (kind='download' AND octet_length(activation)=32 OR activation IS NULL),
    failures smallint NOT NULL DEFAULT 0 CHECK (failures>=0),
    outcome text CHECK (outcome IN ('published','multipart','exhausted')),
    CHECK (outcome IS NULL OR (kind='upload' AND attempt IS NULL)),
    attempt uuid UNIQUE,
    lease_until timestamptz,
    CHECK ((attempt IS NULL) = (lease_until IS NULL)),
    CHECK (attempt IS NULL OR kind='upload')
);
CREATE INDEX file_links_owner ON mcp.file_links(owner_id,issued_at);
CREATE INDEX file_links_expiry ON mcp.file_links(expires_at);
-- Redemption and eviction must not refund the rolling rate budget.
CREATE TABLE mcp.link_issues (
    owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
    upload boolean NOT NULL,
    issued_at timestamptz NOT NULL
);
CREATE INDEX link_issues_owner ON mcp.link_issues(owner_id,upload,issued_at);
CREATE INDEX link_issues_time ON mcp.link_issues(issued_at);
CREATE TABLE mcp.setup_drafts (
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
    payload jsonb NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>issued_at)
);
CREATE INDEX setup_drafts_owner ON mcp.setup_drafts(owner_id,issued_at);
CREATE INDEX setup_drafts_expiry ON mcp.setup_drafts(expires_at);
ALTER TABLE mcp.file_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.link_issues ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.setup_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp.blob_uploads ADD COLUMN declaration_digest bytea;

CREATE FUNCTION mcp.issue_file_link(token_hash bytea, uid uuid, purpose text, target uuid,
    details jsonb, lifetime bigint, capacity bigint)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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

CREATE FUNCTION mcp.issue_setup_draft(token_hash bytea, uid uuid, details jsonb)
RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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

CREATE FUNCTION mcp.take_setup_draft(token_hash bytea,uid uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    DELETE FROM mcp.setup_drafts WHERE digest=token_hash AND owner_id=uid
        AND expires_at>clock_timestamp() RETURNING payload
$$;

CREATE FUNCTION mcp.file_link(token_hash bytea, purpose text)
RETURNS TABLE(owner_id uuid,target_id uuid,payload jsonb,issued_at timestamptz,expires_at timestamptz,
              activation bytea,failures smallint,busy boolean,outcome text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT l.owner_id,l.target_id,l.payload,l.issued_at,l.expires_at,l.activation,l.failures,
        coalesce(l.lease_until>clock_timestamp(),false),l.outcome
    FROM mcp.file_links l JOIN context.users u ON u.id=l.owner_id
    WHERE l.digest=token_hash AND l.kind=purpose AND l.expires_at>clock_timestamp()
        AND u.enabled AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after)
$$;

CREATE FUNCTION mcp.activate_download(token_hash bytea, cookie_hash bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE mcp.file_links SET activation=cookie_hash
    WHERE digest=token_hash AND kind='download' AND expires_at>clock_timestamp() RETURNING true
$$;

-- Expiry limits admission. An accepted upload has its own progress lease.
CREATE FUNCTION mcp.claim_upload(token_hash bytea)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE mcp.file_links SET attempt=gen_random_uuid(),
        lease_until=clock_timestamp()+interval '1 minute'
    WHERE digest=token_hash AND kind='upload' AND outcome IS NULL AND expires_at>clock_timestamp()
        AND (lease_until IS NULL OR lease_until<=clock_timestamp()) RETURNING attempt
$$;

CREATE FUNCTION mcp.renew_upload(ticket uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE mcp.file_links SET lease_until=clock_timestamp()+interval '1 minute'
    WHERE attempt=ticket AND lease_until>clock_timestamp() RETURNING true
$$;

CREATE FUNCTION mcp.release_upload(ticket uuid, charge boolean)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE mcp.file_links SET failures=failures+charge::integer, attempt=NULL, lease_until=NULL,
        outcome=CASE WHEN charge AND failures>=4 THEN 'exhausted' END
    WHERE attempt=ticket AND lease_until>clock_timestamp()
$$;

-- Called inside the same RLS transaction as file publication or secret redemption.
CREATE FUNCTION context.spend_file_link(target uuid, ticket uuid, secret_hash bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    uid uuid := context._acting_enabled_user_id();
    cutoff timestamptz;
BEGIN
    SELECT tokens_valid_after INTO cutoff FROM context.users WHERE id=uid;
    IF ticket IS NOT NULL AND secret_hash IS NULL THEN
        -- A receipt lasts until link expiry, without counting against capacity.
        UPDATE mcp.file_links SET outcome='published', attempt=NULL, lease_until=NULL
            WHERE owner_id=uid AND kind='upload' AND target_id=target AND attempt=ticket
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

CREATE FUNCTION mcp.spend_multipart_link(token_hash bytea,ticket uuid,session_id uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    UPDATE mcp.file_links l SET outcome='multipart', attempt=NULL, lease_until=NULL
    FROM mcp.blob_uploads b,context.users u
    WHERE l.digest=token_hash AND l.attempt=ticket AND l.lease_until>clock_timestamp()
        AND l.kind='upload'
        AND b.id=session_id AND b.status='initializing' AND b.capability_token_hash=l.digest
        AND b.document_id=l.target_id AND b.user_id=l.owner_id AND u.id=l.owner_id AND u.enabled
        AND (u.tokens_valid_after IS NULL OR l.issued_at>=u.tokens_valid_after) RETURNING true
$$;

-- updated_at is the revision observed by both sync and the header cache.
CREATE FUNCTION ingest.bump_source_revision() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    NEW.updated_at := greatest(clock_timestamp(), OLD.updated_at + interval '1 microsecond');
    RETURN NEW;
END;
$$;
CREATE TRIGGER bump_source_revision BEFORE UPDATE ON ingest.sources
    FOR EACH ROW EXECUTE FUNCTION ingest.bump_source_revision();

CREATE FUNCTION context.lock_sync_source(src uuid, revision timestamptz, mailbox text,
    generation bigint, watermark bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    current_generation bigint;
    current_uid bigint;
BEGIN
    PERFORM FROM ingest.sources s WHERE s.id=src AND s.enabled AND s.updated_at=revision
        AND s.owner_user_id=context._acting_enabled_user_id()
        AND current_setting('myctx.actor',true)='email-sync' AND context.has_scope('sources:write')
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT uidvalidity,last_uid INTO current_generation,current_uid
        FROM ingest.imap_cursors WHERE source_id=src AND folder=mailbox;
    RETURN current_generation IS NOT DISTINCT FROM generation
        AND current_uid IS NOT DISTINCT FROM watermark;
END;
$$;

-- Lock the job after the input rows, in the same order as edit triggers.
-- Even an unchanged document can have a new worker after a lease timeout.
CREATE FUNCTION context.lock_embedding_claim(ticket uuid, parent uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF context.embedding_work_document(ticket) IS DISTINCT FROM parent THEN RETURN false; END IF;
    -- ready_at permits takeover. Only a replacement ticket or an edit
    -- invalidates the existing worker, even when inference ran slowly.
    PERFORM FROM context.embedding_work w
        WHERE w.document_id=parent AND w.lease=ticket
            AND w.writer=context._acting_enabled_user_id() FOR UPDATE;
    RETURN FOUND;
END;
$$;

CREATE FUNCTION mcp.prune_links()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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

REVOKE ALL ON FUNCTION mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint),
    mcp.issue_setup_draft(bytea,uuid,jsonb), mcp.take_setup_draft(bytea,uuid),
    mcp.file_link(bytea,text), mcp.activate_download(bytea,bytea),
    mcp.claim_upload(bytea), mcp.renew_upload(uuid), mcp.release_upload(uuid,boolean),
    mcp.spend_multipart_link(bytea,uuid,uuid), mcp.prune_links(),
    context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
    context.lock_embedding_claim(uuid,uuid), context.spend_file_link(uuid,uuid,bytea) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_stateless;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_stateless();
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint),
            mcp.issue_setup_draft(bytea,uuid,jsonb), mcp.take_setup_draft(bytea,uuid),
            mcp.file_link(bytea,text), mcp.activate_download(bytea,bytea),
            mcp.claim_upload(bytea), mcp.renew_upload(uuid), mcp.release_upload(uuid,boolean),
            mcp.spend_multipart_link(bytea,uuid,uuid), mcp.prune_links() TO myctx_mcp;
    END IF;
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.lock_embedding_claim(uuid,uuid), context.spend_file_link(uuid,uuid,bytea) TO myctx_vault;
    END IF;
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.lock_embedding_claim(uuid,uuid), context.spend_file_link(uuid,uuid,bytea) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
