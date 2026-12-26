-- Exercise the same narrow entry points used on independent connections.
BEGIN;
INSERT INTO context.users (username) VALUES ('links_a'), ('links_b');
DO $$
DECLARE
    a uuid := context.resolve_user_id('links_a');
    b uuid := context.resolve_user_id('links_b');
    target uuid := gen_random_uuid();
    first bytea := sha256('first');
    other bytea := sha256('other');
    ticket uuid;
    next_ticket uuid;
    token bytea;
    src uuid;
    revision timestamptz;
BEGIN
    SET LOCAL ROLE myctx_mcp;
    ASSERT NOT has_table_privilege(current_user,'mcp.file_links','SELECT');
    ASSERT NOT has_table_privilege(current_user,'mcp.setup_drafts','SELECT');
    ASSERT mcp.issue_file_link(first,a,'download',target,'{}',600,1) IS NOT NULL;
    ASSERT mcp.issue_file_link(other,b,'download',target,'{}',600,1) IS NULL;
    ASSERT mcp.issue_file_link(other,a,'upload',target,'{}',600,1) IS NULL;
    ASSERT mcp.issue_file_link(other,a,'download',target,'{}',600,1) IS NOT NULL;
    ASSERT NOT EXISTS (SELECT FROM mcp.file_link(first,'download'));
    ASSERT mcp.activate_download(other,first);
    ASSERT mcp.activate_download(other,other);
    ASSERT (SELECT activation=other FROM mcp.file_link(other,'download'));
    RESET ROLE;
    UPDATE context.users SET tokens_valid_after=clock_timestamp() WHERE id=a;
    ASSERT NOT EXISTS (SELECT FROM mcp.file_link(other,'download'));
    DELETE FROM mcp.file_links WHERE owner_id=a;
    UPDATE context.users SET tokens_valid_after=now()-interval '1 hour' WHERE id=a;

    SET LOCAL ROLE myctx_mcp;
    ASSERT mcp.issue_file_link(first,a,'upload',target,'{}',600,1) IS NOT NULL;
    ticket := mcp.claim_upload(first);
    ASSERT ticket IS NOT NULL AND mcp.renew_upload(ticket);
    ASSERT mcp.claim_upload(first) IS NULL;
    RESET ROLE;
    UPDATE mcp.file_links SET lease_until=clock_timestamp() WHERE attempt=ticket;
    next_ticket := mcp.claim_upload(first);
    ASSERT next_ticket IS NOT NULL AND next_ticket<>ticket;
    ASSERT mcp.renew_upload(ticket) IS NULL;
    PERFORM mcp.release_upload(ticket,true);
    PERFORM set_config('myctx.user_id',b::text,true);
    SET LOCAL ROLE myctx_vault;
    ASSERT NOT context.spend_file_link(target,next_ticket,NULL);
    PERFORM set_config('myctx.user_id',a::text,true);
    ASSERT NOT context.spend_file_link(target,ticket,NULL);
    ASSERT context.spend_file_link(target,next_ticket,NULL);
    ASSERT NOT context.spend_file_link(target,next_ticket,NULL);
    RESET ROLE;
    ASSERT (SELECT outcome='published' AND failures=0 FROM mcp.file_link(first,'upload'));
    ASSERT mcp.claim_upload(first) IS NULL;

    -- Exhaust the retry budget. No active link remains after each iteration.
    FOR i IN 2..10 LOOP
        token := sha256(convert_to(i::text,'utf8'));
        ASSERT mcp.issue_file_link(token,a,'upload',target,'{}',600,1) IS NOT NULL;
        FOR retry IN 1..5 LOOP
            ticket := mcp.claim_upload(token);
            ASSERT ticket IS NOT NULL;
            PERFORM mcp.release_upload(ticket,true);
        END LOOP;
        ASSERT (SELECT outcome='exhausted' AND failures=5 FROM mcp.file_link(token,'upload'));
        ASSERT mcp.claim_upload(token) IS NULL;
    END LOOP;
    PERFORM mcp.prune_links();
    ASSERT mcp.issue_file_link(other,a,'upload',target,'{}',600,1) IS NULL;
    UPDATE mcp.link_issues SET issued_at=now()-interval '2 minutes' WHERE owner_id=a;
    PERFORM mcp.prune_links();
    ASSERT mcp.issue_file_link(other,a,'upload',target,'{}',600,1) IS NOT NULL;

    -- Only an attempt admitted before expiry may still make progress.
    ticket := mcp.claim_upload(other);
    UPDATE mcp.file_links SET issued_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute'
        WHERE digest=other;
    ASSERT mcp.renew_upload(ticket);
    PERFORM mcp.prune_links();
    ASSERT mcp.issue_file_link(token,b,'upload',target,'{}',600,1) IS NULL;
    ASSERT context.spend_file_link(target,ticket,NULL);
    ASSERT mcp.claim_upload(other) IS NULL;
    ASSERT mcp.issue_file_link(sha256('idle'),b,'upload',target,'{}',600,1) IS NOT NULL;
    UPDATE mcp.file_links SET issued_at=now()-interval '2 minutes',expires_at=now()-interval '1 minute'
        WHERE digest=sha256('idle');
    ASSERT mcp.claim_upload(sha256('idle')) IS NULL;
    PERFORM mcp.prune_links();
    ASSERT NOT EXISTS (SELECT FROM mcp.file_links WHERE digest IN (other,sha256('idle')));

    ASSERT mcp.issue_setup_draft(first,a,'{}') IS NOT NULL;
    FOR i IN 1..20 LOOP
        ASSERT mcp.issue_setup_draft(sha256(convert_to(i::text,'utf8')),a,'{}') IS NOT NULL;
    END LOOP;
    ASSERT mcp.take_setup_draft(first,a) IS NULL;
    ASSERT mcp.issue_setup_draft(other,b,'{}') IS NOT NULL;
    ASSERT mcp.take_setup_draft(other,a) IS NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NOT NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NULL;

    INSERT INTO ingest.sources(owner_user_id,aad_owner,name,kind,config,credentials_enc,credentials_nonce)
        VALUES (a,a::text,'Mail','imap','{}','x','012345678901') RETURNING id,updated_at INTO src,revision;
    SET LOCAL myctx.actor='email-sync';
    SET LOCAL myctx.scopes='sources:read,sources:write';
    SET LOCAL ROLE myctx_vault;
    ASSERT context.lock_sync_source(src,revision,'INBOX',NULL,NULL);
    RESET ROLE;
    INSERT INTO ingest.imap_cursors(source_id,folder,uidvalidity,last_uid) VALUES(src,'INBOX',5,12);
    ASSERT NOT context.lock_sync_source(src,revision,'INBOX',NULL,NULL);
    ASSERT NOT context.lock_sync_source(src,revision,'INBOX',4,12);
    ASSERT NOT context.lock_sync_source(src,revision,'INBOX',5,11);
    ASSERT context.lock_sync_source(src,revision,'INBOX',5,12);
    UPDATE ingest.sources SET name='New mailbox' WHERE id=src;
    DELETE FROM ingest.imap_cursors WHERE source_id=src;
    ASSERT NOT context.lock_sync_source(src,revision,'INBOX',NULL,NULL);
END;
$$;
ROLLBACK;
