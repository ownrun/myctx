# Using myctx

[Connect your agent](agent-setup.md) to a server or [try the local demo](../examples/integrations/rauthy-external-as/README.md). These examples use fictional data.

An assistant creates notes. You can also upload or import a file. The web console can edit a note but cannot start an empty one.

<a name="save-a-note"></a>
<a name="3-multi-agent-continuity-and-conflict-safety"></a>
<a name="multi-agent-continuity"></a>
<a name="project-records-and-ticket-links"></a>

## 1. Save a decision and find it in a new chat

Ask an agent with permission to save notes.

> Save a private note in myctx called "CSV export". Keep the old id column alongside invoice_id until the importer is updated. Tag it billing.

Open a new chat with a different agent connected to the same account.

> Check myctx. Can I remove id from the next CSV export? Cite the note.

The agent should find **CSV export** and explain why the importer still needs `id`. To change the decision, update the same note.

> The importer now uses invoice_id. Update "CSV export" in myctx so the next export drops id.

Ask the question again. The answer should now be yes. If two agents edit the same version, the second agent must reread the note before retrying. The web console's **History** shows who changed it and why.

<a name="share"></a>
<a name="links"></a>
<a name="4-split-scope-vault-hygiene-and-sharing"></a>
<a name="split-scope-vault-hygiene"></a>
<a name="household-records-and-direct-shares"></a>

## 2. Share only the decision

[Give someone read access](sharing.md#share-one-note) to **CSV export**. They can ask their own agent about the current decision. Keep private evidence, such as a customer email, in a separate document. A [link between documents](sharing.md#links-and-visibility) leaves each document's permissions intact.

<a name="2-document-structured-context-and-renewals"></a>
<a name="document-and-structured-context"></a>
<a name="files"></a>
<a name="first-document"></a>

## 3. Add a file

On your own server, try the fictional [home-policy.pdf](../examples/demo/home-policy.pdf). In the web console:

1. Open **Files** and click **Upload**.
2. Choose the file.
3. Keep **New private document** selected and keep the filename.
4. Click **Upload privately**.
5. Open the new document, click **Access and sharing** and check that only you are listed.

Search for `policy` in the main search box or [ask an agent to find the title](agent-setup.md#read-only-search). Opening the file requires [vault access](sharing.md#vault-access-and-attachments). Searching inside PDFs requires [text extraction](operations/search.md#index-pdf-text-and-scans).

<a name="replace-or-restore-a-file"></a>

### 3.1 Replace or restore a file

Open the document's **Files** view and choose **Replace** beside the attachment. Choose a file, check its name and protection, then select **Replace file**. The new file can have a different name. **Upload file** adds a separate attachment, even when the name matches.

Choose **History** beside a replacement to download earlier versions you can see. Writers can choose **Restore** to make a new current version. For example, restoring v1 while v2 is current creates v3 and keeps v2. Restores use [file storage quota](operations/quotas.md#what-counts). [Protection and approval](sharing.md#protect-an-attachment) apply to the new version.

<a name="6-bring-a-document-from-a-cloud-drive"></a>
<a name="move-one-document-from-a-drive"></a>

**From a cloud drive**, export the file and upload it as above. Compare a downloaded copy with the original. Folders, sharing permissions and version history stay on the drive. Keep the original until you have [tested a restore](operations/backup-and-restore.md#restore-a-backup). If an upload returns `QUOTA_EXCEEDED`, ask the operator to [check usage](operations/quotas.md#inspect-usage).

<a name="5-optional-email-or-paperless-ngx-invoice-to-searchable-pdf-page"></a>
<a name="import"></a>

**From email or Paperless-ngx**, first [enable connectors](operations.md#enable-imap-or-paperless-ngx). Open **Settings > Connectors > Add connector** or ask your agent for a single-use setup link. Keep credentials out of chat. Check the destination space. Paperless can supply searchable text even when you keep the PDF in Paperless. New replies are added to an already imported thread only when everyone who can read that document can also read the destination you chose. The import must also include every message the document already holds. Otherwise nothing changes and you can import the new messages one at a time.

<a name="find-a-source"></a>

## 4. Make a note easier to find

The main search box and the MCP tool `search_documents` search documents, filenames, file descriptions and [indexed file text](operations/search.md#index-pdf-text-and-scans). Expand a result to see all matching files and fields. Open a file match to jump to the attachment. The **Files** library also lets you filter by file type.

You can search by title or filename as soon as you save. With results sorted by relevance, `review repo` puts "Review repo" ahead of "How to review a repository", even while indexing is in progress. Searching inside files and finding matches by meaning can take longer. If you just uploaded a file, try its name first.

Try `wifi` to find a note, a file named `wifi.pdf` or a secret field named `wifi_password`. Results show where the match came from. Opening a field takes you to the locked secret. [Your access](sharing.md#vault-access-and-attachments) determines which files can match by content.

> Add "spreadsheet download" as a search alias for "CSV export" in myctx. Keep the existing aliases.

Everyone with access can search the aliases. Keep sensitive details out of them. For exact matches, quote a phrase. For paraphrases, ask the operator about [semantic search](operations/search.md#optional-semantic-search).

<a name="1-record-anatomy-and-glossary"></a>
<a name="record-anatomy"></a>
<a name="glossary"></a>

## 5. Terms

A **document** is a versioned note with optional files, dates, tags and secret fields. The console and MCP use the same document ID. Its **space** is your personal space or a shared group called a **circle**. The **vault** controls access to files and secrets. Try [a fictional door code](agent-setup.md#studio-vault) on a test server with secret tools enabled.
