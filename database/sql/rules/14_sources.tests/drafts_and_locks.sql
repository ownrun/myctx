-- Setup drafts, and the lock that a sync takes on its source.
BEGIN;
INSERT INTO context.users (username) VALUES ('links_a'), ('links_b');
DO $$
DECLARE
    a uuid := context.resolve_user_id('links_a');
    b uuid := context.resolve_user_id('links_b');
    first bytea := sha256('first');
    other bytea := sha256('other');
    src uuid;
    revision timestamptz;
BEGIN
    SET LOCAL ROLE myctx_mcp;
    ASSERT NOT has_table_privilege(current_user,'mcp.setup_drafts','SELECT');
    ASSERT mcp.issue_setup_draft(first,a,'{}') IS NOT NULL;
    FOR i IN 1..20 LOOP
        ASSERT mcp.issue_setup_draft(sha256(convert_to(i::text,'utf8')),a,'{}') IS NOT NULL;
    END LOOP;
    ASSERT mcp.take_setup_draft(first,a) IS NULL;
    ASSERT mcp.issue_setup_draft(other,b,'{}') IS NOT NULL;
    ASSERT mcp.take_setup_draft(other,a) IS NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NOT NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NULL;

    RESET ROLE;
    PERFORM set_config('myctx.user_id',a::text,true);
    INSERT INTO ingest.sources(owner_user_id,name,kind,config,login)
        VALUES (a,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id,updated_at INTO src,revision;
    SET LOCAL myctx.actor='email-sync';
    SET LOCAL myctx.scopes='sources:read,sources:write';
    SET LOCAL ROLE myctx_user;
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
