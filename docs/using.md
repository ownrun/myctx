# Using myctx

[Connect your agent](connect-assistant.md) to a server or [try the local demo](../demo/README.md). These examples use fictional data.

<a name="save-a-note"></a>
<a name="3-multi-agent-continuity-and-conflict-safety"></a>
<a name="multi-agent-continuity"></a>
<a name="project-records-and-ticket-links"></a>

## 1. Save a decision and find it in a new chat

Connect two agents to the same myctx account. Check that they appear separately under **Assistants** in the console. Chats under the same entry share its [access limits](permissions.md#limits-set-by-the-person).

The first agent needs permission to create and edit notes. Ask it to save a decision.

> Save a private note in myctx called "CSV export". Keep the old id column alongside invoice_id until the importer is updated. Tag it billing.

The second agent only needs to read this note. To try that with a dedicated agent, [set its access](sharing.md#agent-access) to **Read** and select only **CSV export**. Open a fresh chat with the second agent.

> Check myctx. Can I remove id from the next CSV export? Cite the note.

The second agent should cite **CSV export** and explain why the importer still needs `id`. The saved note gives it the reason without a copy of the first chat.

When the importer changes, ask the first agent to update the same note.

> The importer now uses invoice_id. Update "CSV export" in myctx so the next export drops id.

Ask the second agent to check myctx again. It should now say yes and cite the updated note. The web console's **Version history** shows who changed it and why.

If two agents with write access try to edit the same version, the second must reread the note before retrying.

<a name="write-in-console"></a>

### 1.1 Write a document in the console

In the console, open **All records** and choose **New**. Enter a title and text, choose **Mark as sensitive** if needed and click **Create document**. It starts in your personal space, even when you were looking at a circle.

If your assistant saves to the same document by key, open **Edit** and enter an **External key** such as `journal`. Clear the field to remove your keys for the document. If it shows an import key, clearing it removes that key too. Save the empty field before switching from an import key to your own key.

<a name="share"></a>
<a name="links"></a>
<a name="4-split-scope-vault-hygiene-and-sharing"></a>
<a name="split-scope-vault-hygiene"></a>
<a name="household-records-and-direct-shares"></a>

## 2. Share only the decision

[Give someone read access](sharing.md#share-one-note) to **CSV export**. They can ask their own assistant about the current decision. Keep private evidence, such as a customer email, in a separate document or as a file. Neither a [link](sharing.md#links-and-visibility) nor an [attached file](sharing.md#files) gives them access to it.

<a name="2-document-structured-context-and-renewals"></a>
<a name="document-and-structured-context"></a>
<a name="files"></a>
<a name="first-document"></a>

## 3. Add a file

On your own server, try the fictional [home-policy.pdf](../demo/home-policy.pdf). In the web console, open **All records** and choose **Upload**. Pick the file, leave **On its own** selected, keep the filename and choose **Upload file**. Open the file and check under **Access and sharing** that only you have access.

A file can stand on its own or be **attached** to documents, one or several. To attach one, open a document's **Attached files** and choose **Upload file** or **Attach existing file**, or open the file and choose **Attach to a document**. **Detach** only removes it from the document. A file has its own name, description, prefix, tags, dates and [readers](sharing.md#files). You can give it all of these but the readers while you upload it. A new file in your personal space is private until you share it. One in the space of a circle is open to the members of the circle.

Search for `policy` in the main search box or [ask an agent to find the file](connect-assistant.md#read-only-search). An assistant can find a file by its name without more rights. Opening it requires [file access](sharing.md#two-locks). Search also finds words inside text files, unless they are encrypted or sensitive and your server is not set up to read those. PDFs are found by their name and description. See [searching inside files](operations/search.md#index-pdf-text-and-scans).

**Copy link** gives the address of the page of a document or file. Only people with access can open it.

<a name="replace-or-restore-a-file"></a>

### 3.1 Replace or restore a file

Open the file, or the document's **Attached files**, and choose **Replace**. Choose the new contents and select **Replace file**. The file keeps its name, description, tags, dates, readers and links, also if the new contents had another name. Only the ending of the name follows another type of file. To rename it, choose **Edit** on its page. **Upload file** adds a separate file, even when the name or the contents match.

Every saved change of a file makes a version, like that of a document: other contents, or another name, description, tag or date. **Version history** shows what each one changed, compares two of them, and opens the earlier versions you can see. Writers can choose **Restore** to make a new current version. It brings back all that the earlier one holds. Before that, the console says who can open the file and who of them cannot read that version now, because they got access later. If the file is already like that, nothing changes. For example, restoring v1 while v2 is current creates v3 and keeps v2. A restore uses no more [file storage quota](operations/quotas.md#what-counts). A sensitive file stays sensitive, and approvals stay in force.

Earlier versions that v0.2.0 or an older release saved do not know their tags and dates. If you restore one, the file keeps the tags and dates that it has.

<a name="6-bring-a-document-from-a-cloud-drive"></a>
<a name="move-one-document-from-a-drive"></a>

**From a cloud drive**, export the file and upload it as above. Compare a downloaded copy with the original. Folders, sharing permissions and version history stay on the drive. Keep the original until you have [tested a restore](operations/backup-and-restore.md#restore-a-backup). If an upload returns `QUOTA_EXCEEDED`, ask the operator to [check usage](operations/quotas.md#inspect-usage).

<a name="5-optional-email-or-paperless-ngx-invoice-to-searchable-pdf-page"></a>
<a name="import"></a>

**From email or Paperless-ngx**, first [check that connected accounts are on](operations.md#enable-imap-or-paperless-ngx). Open **Settings > Connected accounts > Add connected account** or ask your assistant for a single-use setup link. Keep credentials out of chat. Your assistants can search and import there at once, and [move mails to the archive of a mailbox and back, and save drafts there](permissions.md#move-mails), unless you choose [**Ask** or **Deny**](sharing.md#agent-access) for the account. Check the destination space. Paperless can supply searchable text even when you keep the PDF in Paperless. New replies are added to an already imported thread only when everyone who can read that document can also read the destination you chose. The import must also include every message the document already holds. Otherwise nothing changes and you can import the new messages one at a time.

If the mail server refuses your login during a sync, myctx stops automatic sync for that mailbox. Open **Settings > Connected accounts** and change the username or password. Saving the same login or turning the account off and on leaves automatic sync paused. You can still ask for a sync. If the server times out, myctx tries again later.

<a name="password-manager"></a>

**Nobody has tried the connection to Bitwarden or Vaultwarden with a real server and phone yet.** Only tests against a copy of the protocol exist.

**The list of a password manager.** With Bitwarden or Vaultwarden, the server can know which logins, cards, notes and personal details you have. For each item it keeps, encrypted, what kind it is, its name, username, folder and collections, the names of your own fields, which secrets it has, and whether Bitwarden asks for the master password again before it shows them. It also keeps the web addresses and apps of a login, but of an address only the server and not the rest. It does not keep passwords, codes, the text of notes or any other secret. An assistant has to [ask you once](sharing.md#agent-access) before it can search the list, unless you choose something else for the account.

1. In the web vault, open the security settings of your account and show the personal API key. It signs in, but it cannot open the vault. Never enter your master password in myctx.
2. In myctx, open **Settings > Connected accounts > Add connected account**. Enter the address of the server, the email of the account and the two parts of the key.
3. Choose **Update the list**. Bitwarden on your phone shows a login request with five words. Approve only if the console shows the same words, and only if you asked just now. Whoever is approved can open the whole vault.

The server reads the list once and then forgets the key of the vault. It never updates the list on its own, so ask again after you changed something. A new server or account removes the list. To end the access, delete the connected account and make a new API key in the web vault.

<a name="a-secret-for-an-assistant"></a>

**A secret for an assistant.** An assistant that [may use the account](sharing.md#agent-access) can ask for one secret, such as the password of a login, and gives you a link. The page says which assistant asks, for which secret of which item, and with which username.

1. Choose **Allow**, or **Deny**. After a no, it cannot ask about this item again for a day. Until it has the secret, you can still open the link and choose **Deny**.
2. Your phone shows a login request. Approve only if the page shows the same five words. If the request got lost or its time is over, choose **Ask the phone again** on the page. A no on the phone counts for a day too, but only if the server hears it. It looks when the assistant calls again, and Vaultwarden can answer a no as if the request got lost. To be sure, choose **Deny** on the page.
3. Tell the assistant to go on. It gets this secret once, and for the next one you do all this again. If you change the item in between, the assistant has to ask again after you updated the list.

The server does not save the secret, but the assistant and its provider have it from then on, and it can stay in the chat. Change it if you do not want that. If Bitwarden asks for your master password again before it shows an item, no assistant gets a secret of it. Turn that on in Bitwarden for what no assistant should ever see.

<a name="find-a-source"></a>
<a name="4-make-a-note-easier-to-find"></a>

## 4. Find things again

The main search box looks for documents and files. It searches titles, filenames, tags, prefixes, the text of notes, descriptions of files and [indexed file text](operations/search.md#index-pdf-text-and-scans). Each file is a result of its own: a note is not found by the text of a file on it. Under **Filter** you can narrow the list, for example to documents, to files of one type, or to files on no document. Assistants use `search` for both.

You can search by title, filename and every word of a note as soon as you save, however long the note is. With results sorted by relevance, `review repo` puts "Review repo" ahead of "How to review a repository", even while indexing is in progress. Searching inside files and finding matches by meaning can take longer. If you just uploaded a file, try its name first.

[Your access](sharing.md#two-locks) determines what can match by content. A [sensitive](sharing.md#sensitive) note or file is found only by title, tags and prefix, also by you.

**Prefixes** sort the documents and files of a space, like folders: `Travel/2026/Rome`. Set one in the details of a document or file, or ask your assistant. The sidebar lists them, and a search or list can be limited to one and everything below it. A prefix gives no access. Everyone who can see the record sees it, so keep private names out of it.

**Dates** say when something starts and ends to apply, such as an insurance. Set **Starts on** and **Ends on** when you edit. **Expiring soon** lists documents and files by their end. Nothing is hidden or deleted when a date passes.

**Search aliases** are other words that a document or file is found by. Set them under **Other words to find it by** when you edit, one on each line, or ask your assistant:

> Add "spreadsheet download" as a search alias for "CSV export" in myctx. Keep the existing aliases.

Everyone with access can search the aliases. Keep sensitive details out of them. They stay when the title or text changes, until you ask for others. A sensitive note cannot have any. For exact matches, quote a phrase. For paraphrases, ask the operator about [semantic search](operations/search.md#optional-semantic-search).

<a name="keep-a-password"></a>

## 5. Keep a password or a code

Put it in the text of a note and mark the note as sensitive. Your assistants can then find the note by its title, but have to ask you before they read it. People you share it with can open it in the console.

1. Ask your assistant to save an empty private note called "Studio key". Do not tell it the code.
2. In the web console, open the note, choose **Access and sharing** and then **Mark as sensitive**.
3. Choose **Edit** and type the code into the text. Keep it out of the title and tags.

An assistant that knows the code already can also save it in a sensitive note itself. It then has to ask you before it reads the note again. The code stays in that chat.

The code is [encrypted](operations/secrets.md#what-is-encrypted) in the database and its backups. The title and tags are not. [Approvals](sharing.md#vault-access-and-attachments) explains what happens when an assistant asks. Try it with [a fictional door code](connect-assistant.md#studio-vault).

If a password was in an ordinary note before, assistants may have read it. Change the password, and [delete the earlier versions](#delete-and-restore) of the note if you like.

<a name="delete-and-restore"></a>

## 6. Archive, delete and restore

**Archive** what you no longer use but want to keep. It leaves the list, and everyone keeps their access. The filter **Archived** shows only what is archived, and **With archived** shows everything. An owner can **Restore** it on its page. To edit, move or share it with somebody new, restore it first. [All places where it still appears](actions.md#archived-and-deleted).

**Delete** what should go away. Only an owner can, in the web console or by [allowing it](sharing.md#allow-a-change) when their assistant asks. Nobody can open it any more, and it lies in the **Trash** for some days, where its owners can **Restore** it. After that it is gone for good, with its versions. The console says for how many days before you delete, and until when afterwards. If your server has no trash, it says that nobody can restore it. It comes back as it was, so an archived one is archived again. The console says before who can open it then. **Delete now** does not wait for the last day. It is only there if no other owner can restore it.

- Deleting a document leaves its files where they are, unless you tick them in the dialog.
- In **Version history** you can delete one earlier version of a document or file. Use this for a text that should never have been saved.
- To delete the current text, save a new one first. Then delete the earlier version.
- Copies that others made, chats and [backups](operations/backup-and-restore.md) keep what was in them. A password that got out must still be changed.
- A deleted mail or Paperless document does not come back by automatic sync, also not after its last day. You find it in the feed under **Skipped** and can import it again.
- What waits in the trash still counts against your [quota](operations/quotas.md#what-counts).

<a name="1-record-anatomy-and-glossary"></a>
<a name="record-anatomy"></a>
<a name="glossary"></a>
<a name="5-terms"></a>

## 7. Terms

![Anatomy of a Home insurance 2026 record showing its text, two attached files with their own access, Household access, and a supersedes link to Home insurance 2025](assets/record-anatomy.svg)

A **document** is a versioned note with a title, text, tags, dates and a prefix. A **file** is a PDF, picture or any other file, with a name, a description, tags, dates and versions. It can be on several documents or on none. Both have an ID that never changes and that the console and MCP share. Their **space** is your personal space or a shared group called a **circle**. A document or file is **sensitive** if an assistant has to ask before it opens it.
