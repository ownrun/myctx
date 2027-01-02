-- Setup drafts, and the lock that a sync takes on its connected account.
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
    ASSERT to_regprocedure('mcp.issue_setup_draft(bytea,uuid,jsonb)') IS NULL;
    ASSERT NOT has_function_privilege('myctx_runtime','context.issue_setup_draft(bytea,jsonb)','EXECUTE');
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',a::text,true);
    ASSERT context.issue_setup_draft(first,'{}') IS NOT NULL;
    FOR i IN 1..20 LOOP
        ASSERT context.issue_setup_draft(sha256(convert_to(i::text,'utf8')),'{}') IS NOT NULL;
    END LOOP;
    PERFORM set_config('myctx.user_id',b::text,true);
    ASSERT context.issue_setup_draft(other,'{}') IS NOT NULL;
    RESET ROLE;
    SET LOCAL ROLE myctx_runtime;
    ASSERT NOT has_table_privilege(current_user,'mcp.setup_drafts','SELECT');
    ASSERT mcp.take_setup_draft(first,a) IS NULL;
    ASSERT mcp.take_setup_draft(other,a) IS NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NOT NULL;
    ASSERT mcp.take_setup_draft(other,b) IS NULL;

    RESET ROLE;
    PERFORM set_config('myctx.user_id',a::text,true);
    INSERT INTO context.agents (user_id,agent_id,default_name) VALUES (a,repeat('a',64),'Helper');
    INSERT INTO ingest.connected_accounts(owner_user_id,name,kind,config,login)
        VALUES (a,'Mail','imap','{}',decode('02' || repeat('00', 48), 'hex')) RETURNING id,updated_at INTO src,revision;
    SET LOCAL ROLE myctx_request;
    PERFORM set_config('myctx.user_id',b::text,true);
    BEGIN
        PERFORM context.issue_setup_draft(first,jsonb_build_object('connected_account_id',src));
        RAISE EXCEPTION 'another owner edited this account';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    PERFORM set_config('myctx.user_id',a::text,true);
    PERFORM set_config('myctx.agent_id',repeat('a',64),true);
    SET LOCAL myctx.scopes='context:read';
    BEGIN
        PERFORM context.issue_setup_draft(first,'{}');
        RAISE EXCEPTION 'a read-only assistant created a draft';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    SET LOCAL myctx.scopes='context:read,context:write';
    BEGIN
        PERFORM context.issue_setup_draft(first,jsonb_build_object('connected_account_id',src));
        RAISE EXCEPTION 'the assistant edited an account without permission';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    ASSERT context.issue_setup_draft(first,'{}') IS NOT NULL;
    SET LOCAL myctx.agent_id='';
    RESET ROLE;
    ASSERT EXISTS (SELECT FROM mcp.setup_drafts WHERE digest=first AND owner_id=a);

    SET LOCAL myctx.caller='background';
    SET LOCAL myctx.actor='email-sync';
    SET LOCAL myctx.scopes='context:read,context:write';
    SET LOCAL ROLE myctx_request;
    ASSERT context.lock_sync_connected_account(src,revision,'INBOX',NULL);
    -- The sync works for the person, also if an assistant started it.
    PERFORM set_config('myctx.agent_id',repeat('a',64),true);
    ASSERT context.has_scope('context:write'), 'the rights of the assistant';
    ASSERT NOT context.lock_sync_connected_account(src,revision,'INBOX',NULL), 'an assistant asks for the place of a sync';
    SET LOCAL myctx.agent_id='';
    RESET ROLE;
    INSERT INTO ingest.sync_places(connected_account_id,part,place) VALUES(src,'INBOX','{"last": 12}');
    ASSERT NOT context.lock_sync_connected_account(src,revision,'INBOX',NULL);
    ASSERT NOT context.lock_sync_connected_account(src,revision,'INBOX','{"last": 11}');
    ASSERT context.lock_sync_connected_account(src,revision,'INBOX','{"last": 12}');
    ASSERT context.lock_sync_connected_account(src,revision,'Sent',NULL);
    UPDATE ingest.connected_accounts SET name='New mailbox' WHERE id=src;
    DELETE FROM ingest.sync_places WHERE connected_account_id=src;
    ASSERT NOT context.lock_sync_connected_account(src,revision,'INBOX',NULL);
END;
$$;
ROLLBACK;
