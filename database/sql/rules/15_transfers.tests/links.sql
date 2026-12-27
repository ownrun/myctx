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
    item record;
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
    SET LOCAL ROLE myctx_user;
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

    -- A file on its own has no target. An upload in parts must fit what its link is for.
    DELETE FROM mcp.link_issues;
    DELETE FROM mcp.file_links;
    FOR item IN SELECT * FROM (VALUES
        ('nothing',NULL::uuid,NULL::uuid,NULL::uuid,true),
        ('a document',target,target,NULL,true),
        ('a version',target,NULL,target,true),
        ('nothing, but the link has a target',target,NULL,NULL,false),
        ('a document, but the link has no target',NULL,target,NULL,false)
    ) x (what,link_for,document,replaced,fits) LOOP
        SET LOCAL ROLE myctx_mcp;
        token := sha256(convert_to(item.what,'utf8'));
        ASSERT mcp.issue_file_link(token,a,'upload',item.link_for,'{}',600,9) IS NOT NULL, item.what;
        ticket := mcp.claim_upload(token);
        INSERT INTO mcp.blob_uploads (user_id,actor,space,prefix,document_id,replace_file_id,capability_token_hash,store_name,
            store_id,blob_id,s3_key,chunks_per_part,gen_id,gen_commitment,encrypted_dek,filename,reason,total_size_bytes,
            part_size_bytes,total_parts,expires_at)
          VALUES (a,'agent','links_a','House',item.document,item.replaced,token,'store',gen_random_uuid(),gen_random_uuid(),'key',
            16,1,repeat('a',64),sha256('1')||sha256('2')||'\x0000000000000000','lease.pdf','Upload',1000,16777216,1,now()+interval '1 day')
          RETURNING id INTO src;
        ASSERT coalesce(mcp.spend_multipart_link(token,ticket,src),false) = item.fits, item.what;
        RESET ROLE;
    END LOOP;
    PERFORM set_config('myctx.user_id',a::text,true);
    DELETE FROM mcp.link_issues;
    SET LOCAL ROLE myctx_mcp;
    ASSERT mcp.issue_file_link(first,a,'upload',NULL,'{}',600,9) IS NOT NULL;
    ticket := mcp.claim_upload(first);
    SET LOCAL ROLE myctx_user;
    ASSERT NOT context.spend_file_link(target,ticket,NULL), 'the link was for something else';
    ASSERT context.spend_file_link(NULL,ticket,NULL), 'upload a file on its own';
    RESET ROLE;
    BEGIN
        PERFORM mcp.issue_file_link(other,a,'download',NULL,'{}',600,9);
        RAISE EXCEPTION 'a download of nothing' USING ERRCODE = 'P0002';
    EXCEPTION WHEN check_violation THEN NULL; END;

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
