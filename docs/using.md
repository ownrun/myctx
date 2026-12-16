# Using lifecontext with your agent and browser

[Component map](README.md) | [Connect an agent](agent-setup.md) | [Try a demo](../examples/README.md#choose-a-local-experiment)

A **document** is the record your agent saves. It can hold a note, files and links to other documents. A **space** is its home. You have a personal space and can join groups called **circles**. A new document you save privately belongs to you. Check **Access** before adding sensitive details to an existing document.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Find the source of an answer](#1-find-the-source-of-an-answer) |  |
| [2. Work with files](#2-work-with-files) | [2.1 Bring a document from a cloud drive](#21-bring-a-document-from-a-cloud-drive) &middot; [2.2 Import email or a scan](#22-import-email-or-a-scan) |
| [3. Share one document](#3-share-one-document) | [3.1 Share a pickup plan with grandparents](#31-share-a-pickup-plan-with-grandparents) |
| [4. Link a decision to its evidence](#4-link-a-decision-to-its-evidence) |  |
<!-- /contents -->

<a name="find-a-source"></a>

## 1. Find the source of an answer

1. Try the [two-chat example](../README.md#try-it-in-two-chats). The second agent should name the document it used. Ask for the source if it only gives you the answer.
2. Sign in to the web console with the same account. Open **All documents**, search for `Kitchen filter test` and open the note. Compare the model number with the answer.
3. Open **Document actions and views**. Choose **History** to see edits or **Access** to see who can read it.

**Try a different search.** Ask the agent to search for `滤芯`. It can find the English note because the first agent saved that Chinese term as a search alias. Ask your agent to add product names or translations that everyone who can read the document may see. Keyword and alias search work without an embedding model.

If a paraphrase misses, try a name or an exact phrase in quotes. [Search by meaning](../examples/demo/README.md#try-semantic-search) depends on server configuration and enrollment. If only the browser finds a document, check the [agent's account](agent-setup.md#3-check-the-connection) and [permissions](agent-setup.md#client-permissions).

<a name="files"></a>

## 2. Work with files

**Save a private copy.** Open **Files > Upload file > New private document**. Choose a file, review its name and select **Save privately**. To add it to an existing document, check **Access** first. Readers of the document can open its attachments in the console.

**Find it again.** In **Files**, filter by type and search by filename or document title. Select **Preview** when available or **Download** for a stored copy. Open the parent document to check access. **Reference only** means lifecontext has a link to the original. You can also [ask your agent for a file](agent-setup.md#work-with-an-attachment).

<a name="move-one-document-from-a-drive"></a>

### 2.1 Bring a document from a cloud drive

Download a copy from Google Drive, OneDrive, Dropbox or Box, or export it as a PDF. Save it privately on your own server using the steps above. Download the result and compare it with the original before sharing.

You can now store, find and share that copy in lifecontext. Folders, permissions, shared links and file versions stay on the drive. Keep using the drive for desktop sync or live editing. Keep the original until your operator has [tested recovery](operations.md#restore-a-backup).

<a name="import"></a>

### 2.2 Import email or a scan

Open **Settings > Connectors > Add connector**. Choose a mailbox or Paperless-ngx. Enter credentials in the console and keep them out of chat. If **Connectors** is missing, ask your operator to [enable imports](operations.md#enable-imap-or-paperless-ngx).

Review the feed, choose your personal space for a private import and check **Access** on the saved document. For an invoice, check that the PDF is stored. If your server [indexes PDF pages](operations.md#index-pdf-text-and-scans), search **Files** for an invoice number and verify the result against the original page.

<a name="share"></a>

## 3. Share one document

As the owner, open **Document actions and views > Access**. Check the note, attachments and any attached **vault secret** first. A reader may be able to reveal that secret. If you only want to share part of the document, save that part in a separate document.

1. Under **People with access**, select or enter the person's username, choose **read** and click **Add**. Choose **write** if they should edit it.
2. Ask the recipient to search for the document from their account. Their agent also needs [permission to read it](agent-setup.md#client-permissions).
3. To withdraw a direct grant, choose **Remove** next to the person. Check **Shared circles** too. They may [still have access through a group](architecture.md#when-permissions-overlap). Copies they already downloaded remain with them.

<a name="household-records-and-direct-shares"></a>

### 3.1 Share a pickup plan with grandparents

[See the family example](assets/family.svg). The parents keep a pickup plan and an insurance policy in their Household circle. They give each grandparent direct read access to the plan. Check that both names appear on the plan and neither appears on the policy. The grandparents can see future edits to the plan without joining Household.

For a policy both parents should manage, make both parents owners under **Settings > Circles** and review [joint ownership](architecture.md#joint-ownership) before creating the document in Household. Attach the PDF and put the insurer and effective dates in the note. When the policy renews, link the new document to the old one with **supersedes**. Each keeps its own dates, permissions and history.

<a name="links"></a>
<a name="project-records-and-ticket-links"></a>

## 4. Link a decision to its evidence

[See the project example](assets/project.svg). Harvey and Gilbert share a CSV export project in the Billing circle. Harvey needs to explain a decision without sharing a customer's email.

1. From ticket **EXP-42**, choose **Links > Link document > part of** and select the project.
2. [Import the email](#import) into Harvey's personal space. An import started from the ticket can preselect Billing, so check the destination before saving.
3. From the private email, choose **Links > Link document > evidence for** and select **EXP-42**.

Gilbert can read the ticket's **History** to learn why the team kept both ID columns. He cannot see the private email or its link. [Try this in the demo](../examples/demo/README.md#trace-a-project-decision) or read [how link permissions work](architecture.md#project-records-and-ticket-links).
