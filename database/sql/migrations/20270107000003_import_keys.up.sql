-- A save with an import key looks for its document in every space, also in the archive.
CREATE INDEX records_import ON context.records (external_key) WHERE external_key IS NOT null;

-- From now on a key also stays taken after its document was archived or moved. Before, another document could take it,
-- and the old row stayed. Keep one row for each key: that of the document in use, or else of the one that changed last.
DELETE FROM context.record_keys k USING (
  SELECT
    o.record_id,
    o.user_id,
    row_number() OVER (
      PARTITION BY o.user_id, o.space, o.key
      ORDER BY r.deleted_at IS null DESC, o.current DESC, r.updated_at DESC, r.id DESC
    ) AS place
  FROM context.record_keys o JOIN context.records r ON r.id = o.record_id
) s
WHERE s.record_id = k.record_id AND s.user_id = k.user_id AND s.place > 1;
