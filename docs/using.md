# Using lifecontext

[Documentation map](README.md) | [Sharing and access](sharing.md) | [Connect an agent](agent-setup.md) | [Try a demo](../examples/README.md#choose-a-local-experiment)

Core terms and everyday workflows, using the demo cast.

<!-- contents -->
**Contents** &nbsp; [1. Record anatomy and glossary](#1-record-anatomy-and-glossary) | [2. Document, structured context, and renewals](#2-document-structured-context-and-renewals) | [3. Multi-agent continuity and conflict safety](#3-multi-agent-continuity-and-conflict-safety) | [4. Split-scope vault hygiene and sharing](#4-split-scope-vault-hygiene-and-sharing) | [5. Optional: email or Paperless-ngx invoice to searchable PDF page](#5-optional-email-or-paperless-ngx-invoice-to-searchable-pdf-page) | [6. Bring a document from a cloud drive](#6-bring-a-document-from-a-cloud-drive)
<!-- /contents -->

<a name="record-anatomy"></a>
<a name="glossary"></a>

## 1. Record anatomy and glossary

![Anatomy of a Home insurance 2026 record showing ordinary context, vault boundary, Household access, and a supersedes link to Home insurance 2025](assets/record-anatomy.svg)

- **Record:** one versioned unit of context (title, Markdown note, `starts_on`/`ends_on` dates, tags, `search_aliases`, access, history); *document* in the Web Console, `item` in MCP tools.
- **Space:** a record's home: your personal space or a circle.
- **Circle:** a shared group with roles, such as **Household** or **Billing**.
- **Vault:** the `vault:read` / `vault:write` boundary around attachments and optional secrets.
- **Attachment:** a record's file, kept behind the vault.
- **Link:** a typed, directional relation between two records (`supersedes`, `part_of`, `evidence_for`); never grants access.

<a name="document-and-structured-context"></a>
<a name="find-a-source"></a>
<a name="files"></a>
<a name="household-records-and-direct-shares"></a>

## 2. Document, structured context, and renewals

<a name="first-document"></a>

**Try your first document.** On your own installation, use the fictional [home-policy.pdf](../examples/demo/home-policy.pdf). No AI account or text indexing is needed.

1. Open **Files > Upload file > New private document**. Choose the PDF, keep the filename and select **Save privately**.
2. Search **Files** for `policy`. Preview the PDF and check the October 1 renewal date.
3. Click the document title under the filename. Open the **...** menu and choose **Access**. Under **People with access**, look for **Private** and **Only you**.

You can now [find the title in chat](agent-setup.md#read-only-search). Searching inside the PDF requires [optional indexing](operations/search.md#index-pdf-text-and-scans).

**Share a policy and track renewals**

1. **Upload.** As **Mom**, open **Files > Upload file** and choose **New private document** or an existing record such as **Home insurance 2026** in **Household**. Check **Document actions and views > Access** first: record readers with vault access can open its attachments.
2. **Enrich.** An agent with `context:write` adds a summary (no raw policy numbers), `starts_on`/`ends_on` dates, lowercase tags, and `search_aliases` for synonyms or translations.
3. **Query.** **Dad** asks another assistant what expires within 60 days: `orient` lists `expiring_soon` and `search_items` takes `expiring_within_days: 60`. With `vault:read`, `search_files` finds `home-policy.pdf` and `get_file` returns a short-lived download link.
4. **Renew.** Create **Home insurance 2027**, link it `supersedes` **Home insurance 2026**, and archive the old record.

If search misses, try a specific name or an `"exact phrase"`, or see [semantic search](operations/search.md#optional-semantic-search). If only the agent misses a record, check its [account and `effective_scopes`](agent-setup.md#check-the-connection).

<a name="multi-agent-continuity"></a>
<a name="links"></a>
<a name="project-records-and-ticket-links"></a>

## 3. Multi-agent continuity and conflict safety

1. **Create.** **Harvey**'s coding agent (`claude-code`) creates ticket **EXP-42** in the **Billing** circle, linked `part_of` the CSV export project.
2. **Edit.** **Lee**'s assistant (`codex`) saves with `expected_version: 1`, creating v2. Harvey's save with the same version is rejected; his agent rereads v2, merges, and saves with `expected_version: 2` and a `reason`.
3. **Inspect.** **History** shows `changed_by`, `actor_app`, and `reason` per revision, with diffs.
4. **Link private evidence.** Harvey imports a customer email into his personal space (check the destination selector; a shared ticket can preselect its circle) and links it `evidence_for` **EXP-42**. Lee can read **EXP-42** but sees neither the email nor the link.

Demo: [Trace a project decision](../examples/demo/README.md#trace-a-project-decision). Rules: [Links and visibility](sharing.md#links-and-visibility).

<a name="split-scope-vault-hygiene"></a>
<a name="share"></a>

## 4. Split-scope vault hygiene and sharing

Context and vault data sit behind separate OAuth scopes:

- **Hosted chat app (`context:read`, `context:write`):** reads your passport renewal note, `ends_on`, and `has_secret: true`, but not the `passport_number` secret or scans.
- **Trusted local agent or Web Console (`vault:read` / `vault:write`):** also gets `search_files`, `get_file`, uploads, and audited secret access when `server.allow_secrets = true`.

To share one record without a circle, an owner reviews its note, attachments, and secret, then adds a username with **read** or **write** under **Access**. Put sensitive parts on a separate, narrower record. Revoking cannot recall downloaded copies. See [Sharing and access](sharing.md) for circles, overlap, and joint ownership.

<a name="import"></a>

## 5. Optional: email or Paperless-ngx invoice to searchable PDF page

*Requires [source connectors](operations.md#enable-imap-or-paperless-ngx); page search needs [PDF indexing](operations/search.md#index-pdf-text-and-scans).*

1. **Connect.** Use **Settings > Connectors > Add connector**, or have an agent mint a single-use setup link with `manage_source`. Never paste credentials into chat.
2. **Triage.** Pick the destination space, check **Access**, and confirm the PDF is stored, not **Reference only**.
3. **Search.** With `vault:read`, find an invoice number by page text; verify OCR excerpts against the PDF.

<a name="move-one-document-from-a-drive"></a>

## 6. Bring a document from a cloud drive

1. Export the file, open **Files > Upload file > New private document**, check the filename (it becomes the title), and choose **Save privately**.
2. Download the stored copy and compare it with the original before sharing.
3. If you share the document, verify the download from the recipient's account and check that an unrelated account cannot open it.

If an upload returns `QUOTA_EXCEEDED`, ask your server operator to [check usage](operations/quotas.md#inspect-usage) before retrying.

Keep your drive for desktop sync and live editing. Folders, permissions, share links and old versions stay on the drive. Keep the original until your operator has [tested backup recovery](operations/backup-and-restore.md#restore-a-backup).
