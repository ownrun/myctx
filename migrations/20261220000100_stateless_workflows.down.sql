DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_stateless() RENAME TO grant_static_roles;
DROP FUNCTION mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint),
    mcp.issue_setup_draft(bytea,uuid,jsonb), mcp.take_setup_draft(bytea,uuid),
    mcp.file_link(bytea,text), mcp.activate_download(bytea,bytea),
    mcp.claim_upload(bytea), mcp.renew_upload(uuid), mcp.release_upload(uuid,boolean),
    mcp.spend_multipart_link(bytea,uuid,uuid), mcp.prune_links(),
    context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
    context.lock_embedding_claim(uuid,uuid), context.spend_file_link(uuid,uuid,bytea);
ALTER TABLE mcp.blob_uploads DROP COLUMN declaration_digest;
DROP TABLE mcp.file_links,mcp.setup_drafts,mcp.link_issues;
DROP TRIGGER bump_source_revision ON ingest.sources;
DROP FUNCTION ingest.bump_source_revision();
