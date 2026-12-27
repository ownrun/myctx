# Limit storage and embedding usage

[Operations hub](../operations.md) | [Configuration template](../../examples/config/config.toml)

Limit retained records and files or set a recurring budget for text sent to the encoder. All limits are optional.

<a name="set-limits"></a>

## 1. Set limits

1. On an existing installation, [upgrade](../operations.md#upgrade) and [inspect current usage](#inspect-usage) before choosing limits.
2. In your `config.toml`, enable the quota sections you need from the [configuration template](../../examples/config/config.toml) and adjust the example values.
3. Restart every myctx process using this database with the same configuration.

- `[quotas.server]` sets the total across the database, including shared records.
- `[quotas.per_user]` sets an independent allowance for each account.
- `[quotas.users.alice]` overrides just the listed settings for the username `alice`. The server limit still applies. Update the name if the account is renamed. Usage follows the account ID.

An omitted limit is unlimited unless inherited. Zero blocks any increase. Lowering a limit leaves existing data readable. You can still shorten a document or make changes that do not increase the affected resource.

<a name="what-counts"></a>

## 2. What counts

| Setting | Measure | Charged to |
| --- | --- | --- |
| `documents` | Number of retained documents | Original creator |
| `content_bytes` | UTF-8 bytes of current titles and texts of documents | Original creator, including edits by collaborators |
| `file_bytes` | Plaintext bytes of each version of a file, in any store | Uploader of that version |
| `embedding_bytes` | UTF-8 input to the encoder during the period | Creator of the document or uploader of the file for indexing, person searching for queries |

**Storage.** Archiving a document or replacing a file retains the old data and its charge. So does deleting it: what lies in the [trash](../using.md#delete-and-restore) counts until the [daily clean-up](../operations.md#background-jobs) removes it. Restoring an earlier file version charges its full size again, to the person restoring it. Sharing or moving a document does not create another charge. A link without a stored copy uses no file bytes. Files with the same contents each count in full, although they share [one stored copy](../decisions/0015-shared-contents.md). Quotas exclude the earlier versions of documents, names and descriptions of files, metadata, indexes, extracted text, encryption overhead, staging and backups. Monitor free disk space separately.

Over-limit writes return `QUOTA_EXCEEDED`. Uploads also have [per-file limits](../../examples/config/config.toml). A concurrent upload may consume remaining capacity between the initial check and the final database write. The final write checks again and rolls back on failure. Unreferenced staged blobs may need [garbage collection](storage.md#migrate-verify-and-collect-blobs).

**Embeddings.** Choose a calendar `hour`, `day` or `month` in UTC with `quotas.period`. Only embeddings reset. Before each encoder call of the worker, the server reserves the passages that it is about to send, including repeated titles and overlapping text. A long text is reserved step by step. A failed request can still incur provider charges, so reservations remain spent after failures and retries need a new reservation. Bytes are independent of provider token prices.

If an input would exceed either allowance, the server skips that encoder call. Search still returns keyword results. The worker revisits pending documents automatically. If the allowance ends in the middle of a long text, the finished steps stay and the rest follows in the next period. An allowance that is smaller than one step, a few hundred kilobytes, needs a higher limit. Setting a budget does not enable [semantic search](search.md#optional-semantic-search) or enroll anyone.

<a name="inspect-usage"></a>

## 3. Inspect usage

Run this query as the [database owner](../operations.md#run-administration-commands). Compare the account and `[server]` rows with their respective limits in `config.toml`. The server total already includes the account's usage. Each embedding row shows the last period used. Ignore older periods when checking current usage. Embedding metering starts when an embedding limit is configured.

```sql
SELECT CASE WHEN q.user_id IS NULL THEN '[server]' ELSE u.username END AS account,
       q.resource, q.used, q.period_start AS period_start_utc
FROM context.quota_usage q
LEFT JOIN context.users u ON u.id = q.user_id
ORDER BY q.resource, u.username;
```

Records and files with no identifiable creator count toward server limits only, including when those records are indexed. If an old managed file lacks a recorded size, it contributes zero until its size is recorded. Check for these before relying on a file limit.

```sql
SELECT count(*) AS missing_sizes
FROM context.record_versions
WHERE kind = 'file' AND checksum IS NOT NULL AND size_bytes IS NULL;
```
