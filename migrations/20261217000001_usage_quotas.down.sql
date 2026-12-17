DROP TRIGGER track_document_quota ON context.items;
DROP TRIGGER track_file_quota ON vault.files;
DROP FUNCTION context.remaining_file_bytes(BOOLEAN);
DROP FUNCTION context.reserve_embedding_bytes(BIGINT, UUID);
DROP FUNCTION context.track_storage_quota();
DROP FUNCTION context._quota_charge(UUID, TEXT, BIGINT);
DROP FUNCTION context._quota_limits(UUID, TEXT);
DROP TABLE context.quota_usage, context.quota_objects;
