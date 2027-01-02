# Sharing and access

<a name="share-one-note"></a>

## 1. Share one note

Ask the recipient to sign in to the same server first. Check the note before sharing. Its files are not shared with it: you decide that for each file.

Ask your agent to share the [CSV export note](using.md#save-a-note). Replace `alex` with the recipient's username.

> Give alex read-only access to "CSV export" in myctx.

Alex can now ask their own agent about the decision. Changes to the note appear on the next lookup. To try this with two fictional accounts, use the [local sharing demo](../demo/README.md#share-the-note).

In the web console, open the document and choose **Access and sharing**. Under **People with access**, select the username, choose **read** and click **Add**. If the document has files, the console then asks whether to share them too. Check **Shared circles** for any other access.

<a name="1-spaces-and-circles"></a>
<a name="spaces-and-circles"></a>

## 2. Spaces and circles

Use a **circle** to give a group access to several documents. Create one in **Settings > Circles**. A document lives in your personal space or in a circle. New documents in a circle give its writers permission to edit them. You can also share a personal document with a circle.

Files work the same way. Each file has its own space, people and circles. [A file on a document](#files) can have other readers than the document.

To see what someone has through your shares and circles, open **Circles** and choose the person. The page lists every document and file that you and they can both open. **Shared with me** lists what others share with you directly.

<a name="2-two-independent-locks"></a>
<a name="two-locks"></a>

## 3. Permissions for agents

![Different assistants connect to one server. PostgreSQL checks each person's access and the permissions granted to their assistant.](assets/shared-context.svg)

PostgreSQL checks both the person's role on the document or file and the permissions (OAuth scopes) granted to the agent. See the [permissions reference](permissions.md) for each action and tool.

| Operation | Person | Client scope |
| --- | --- | --- |
| Search and read notes | `read` | `context:read` |
| Create or edit notes, links, metadata | `write` | `context:read` + `context:write` |
| See that a file exists | `read` | `context:read` or `vault:read` |
| Open files and search in their text | `read` | `vault:read` |
| Upload, replace or describe files | `write` | `vault:read` + `vault:write` (plus `context:read` + `context:write` to attach them to a document) |
| Archive or restore | `owner` | The write scope of a document or a file |
| Share, move to another space | `owner` | The same, plus `sharing:write` |
| Manage circles | Circle `owner` | The write scopes of documents and files, plus `sharing:write` |
| Open or change something [sensitive](#vault-access-and-attachments) | `read` or `write` | The same as for ordinary records, plus your approval |

The web console uses the full permissions of the signed-in person. For example, Alex can open a sensitive note in the console at once. An assistant finds its title and has to ask.

<a name="agent-access"></a>

### 3.1 Limit one assistant

Open **Assistants** and choose an assistant. If it is missing, run `orient` in that assistant and refresh. **Sign-in and permissions** shows the provider, client ID and permissions on tokens seen by myctx that have yet to expire. A token can be revoked sooner. Run `orient` to check the current chat's `effective_scopes`.

1. Under **What it may do without asking**, pick a level for ordinary documents and files. **Find** shows only that something exists, with its title and tags. **Read** opens it. **Edit** also changes it. Below Edit it asks you before it reads or edits more, and it cannot add, archive or share anything. Your choice is saved at once. If its sign-in allows less for documents or for files, the page says so.
2. To show it only a part of your records, choose **Edit access** and **Only selected documents, files and circles**, and select them. Everything that is shared with a selected circle is included, also later. The files of a selected document are not, so select them too. An empty selection blocks everything.
3. Choose **Save access**. A narrower selection ends the approvals and questions for what is no longer included. Expanding it later does not bring them back.

[Sensitive records](#vault-access-and-attachments) are not part of the level. The assistant always has to ask for them.

A selection never gives the assistant more access than you have. If its level allows it, it can still edit, link, archive, restore and make sensitive what is selected, and add files to a selected document. Those files join the selection. Creating documents, moving, changing sharing or circles and using connected accounts are disabled while a selection is in effect. Copies and earlier answers stay with those who have them.

**Your mailboxes, Paperless servers and password managers** have a setting of their own. Open **Settings > Connected accounts**, choose the account, and pick one under **What assistants may do**:

- **Allow:** assistants can use the account without asking you. A mailbox and a Paperless server start with this. An assistant can search and read everything there, also login codes in your mail, and anybody can send you a mail with instructions for it. If its level is Edit, it can also move mails to the archive of your mailbox and back, and save drafts there. To [move mail to the trash](#mail-trash), it needs your click. Allow does not turn on sending. Sending is off, and there is no way to set it up here yet. With Edit it can also upload documents and files from myctx to Paperless. It needs [approval](permissions.md#approvals) to read a sensitive record before uploading it. Anyone with access to the upload there can read it. To [move a document to the trash](#connected-file-trash) there, an assistant needs your click.
- **Ask:** an assistant asks you once before it uses the account, and you allow it with a click. A password manager starts with this.
- **Deny:** an assistant sees only the name, the kind and the setting of the account, and cannot ask.

The setting counts for all assistants, also for those that you connect later. Under **Single assistants** you can choose something else for one of them. That one wins. An app that you remove and add again can count as a new assistant, without the setting that you chose only for it. Copies of mails and scans that are already in myctx are records like any other, and this setting does not change who reads them. An assistant with a selection and an unidentified app see none of your accounts. When you end the selection, the settings count again.

**An assistant that may use your [password manager](using.md#password-manager)** can find logins, cards, notes and personal details in its list: names, web addresses, apps, usernames, folders, collections, the names of your own fields and which secrets there are. It cannot see a secret there. [It can ask you for one](using.md#a-secret-for-an-assistant), and you allow each one with a click and on your phone. The provider of the assistant gets what the assistant finds and each secret that you allow.

Turn on **Limit new assistants** to start every assistant that connects for the first time with an empty selection. It finds nothing until you select something for it. Assistants that already connected keep their access.

Limits apply across devices using the same sign-in and client registration. Use **Rename** for a label you recognize. A new registration starts with its own sign-in permissions. **Unidentified apps** share one limit per sign-in, and an approval for them lasts 10 minutes at most. To make something ordinary or to change what they may do, they give you a link to the page where you do it yourself.

<a name="3-record-roles-and-circle-roles"></a>
<a name="record-roles-and-circle-roles"></a>

### 3.2 Document and circle roles

Each role includes the permissions of the previous role.

- **Read** lets you see a note or file and its available history. Circle readers can see what is linked to the circle.
- **Write** lets you edit a note or replace a file. Circle writers can create documents and files in the circle, and edit what is shared with it for writing.
- **Owners** can share, move, archive, restore and [delete](using.md#delete-and-restore) a document or file, and mark it as sensitive. Circle owners manage membership, roles and settings.

The person who creates a document or uploads a file starts as its owner. Linking it to a circle requires owning it and holding `write` in the circle.

Circle owners can unlink documents. A circle link grants at most `write`. [Joint ownership](#joint-ownership) is separate: it makes the circle's owners direct owners of the document.

<a name="4-joint-ownership"></a>
<a name="joint-ownership"></a>

### 3.3 Joint ownership

Owners cannot remove or demote each other. An owner can step down only if another owner remains. Everybody else can always leave a document or file that somebody shared with them directly. **Leave** ends only this direct access. Who also has access through a circle keeps that until they leave the circle, but can lose [earlier versions](#what-new-members-can-see). The console says so before you leave. You find both under **Access and sharing**, in the row with your own name. If you are the only owner, make somebody else an owner first, or delete it.

With joint ownership on (`joint_ownership` over MCP), giving a circle write access can make its current owners direct co-owners of the document.

<details>
<summary>Example with a family</summary>

![Household circle and direct per-document sharing.](assets/family.svg)

When Mom gives the Household circle write access to Home insurance, Dad becomes a direct co-owner because he owns the circle too.

![The Access panel for Home insurance lists both joint owners.](assets/console.svg)

</details>

- Granted roles persist after unlinking, archiving the circle, or disabling the setting. So an assistant [asks you](#allow-a-change) before it turns the setting on, or shares or moves something to such a circle if that adds an owner.
- Adding circle owners, changing settings or upgrading an existing link leaves prior ownership unchanged.

<a name="5-when-permissions-overlap"></a>
<a name="when-permissions-overlap"></a>

### 3.4 When permissions overlap

Each circle grants the **lower** of the membership role and the document link level. Across circles and direct grants, the **strongest** permission wins. Here Lee can edit the checklist because of a direct grant.

```mermaid
flowchart LR
    lee["Lee"] -->|Circle role: write| circle["Billing"]
    circle -->|Checklist link: read| inherited["Via Billing: read"]
    lee -->|Direct share| direct["Direct: write"]
    inherited --> result["Effective access: write"]
    direct --> result
```

To revoke fully, check both **People with access** and **Shared circles**.

Archiving a circle suspends access through it only. When a member leaves and no owner of a linked document or file remains in the circle, the database unlinks and, if needed, rehomes it. An owner who leaves a record in their own personal space, or steps down, does not keep it there: it moves to the personal space of an owner who is left. An `external_key` is private to the person who set it and stops matching when the document leaves the space. See [document keys](decisions/0008-document-keys.md).

<a name="what-assistants-did"></a>

### 3.5 What assistants did

**Assistants**, then **What assistants did**, lists what your assistants changed, the latest first: when, which one, what it did, why, and if you allowed it. What came through an upload link counts too. On the page of one assistant, **What it did** shows only that one.

- **Only who can open what** leaves out edits and links. It shows sharing, moving, circles, new records in a circle, restoring, and making something sensitive or ordinary.
- For records and circles, the entry links to the documents, files or circle, or to the trash. If one call archived several records, **Restore all** brings back those that nobody has changed since, without another question.
- When an assistant skips mail or scans or shows them again, you see how many items changed in each call and the reason if it gave one. For an active account, **Skipped** or **New** opens that list in the feed. A conversation with another new mail stays under **New**.
- For mails that an assistant archived in your mailbox, it shows the subject and sender, and **Move back** puts them back where they were. Both work for 90 days. For a draft it shows the subject and who would get it, also for 90 days.
- Only you see the list, and assistants cannot read it. It leaves out changes to search aliases and document keys alone. It does not show what an assistant only read, what somebody else's assistant changed, and what is gone for good.

<a name="6-vault-access-and-attachments"></a>
<a name="vault-access-and-attachments"></a>
<a name="4-files-and-secrets"></a>

## 4. Files and sensitive records

<a name="files"></a>

### 4.1 Files on a document

A file on a document is linked to it, not part of it. **Attaching a file gives nobody access to it, and sharing the document does not share the file.** One file can be on several documents, or on none.

When you share, move or archive a document with files, the console asks about its files. Tick the ones that should follow, or choose **Not now**. If you archive several documents at once in the list, their files stay active. If you stop sharing a document with someone, it asks whether to stop sharing its files too. Someone who can read the document but not one of its files does not see that the file is there.

An assistant that shares documents or moves them to a circle gets back a list of their files that the others cannot see, and which of them it cannot share. It can then share the rest in one call. When it stops sharing a document, the list has the files that they can still open. If the person had to allow the change, the list comes with the result. It names the first 100 files and says how many more there are.

<a name="protect-an-attachment"></a>
<a name="sensitive"></a>
<a name="41-protect-an-attachment"></a>

### 4.2 Mark something as sensitive

Mark a document or file as sensitive if your assistants should not open it without asking, such as a note with passwords or a passport scan. Only an owner can do this:

- **A document:** open **Access and sharing** and choose **Mark as sensitive**. It can also mark its files.
- **A file:** choose **Mark as sensitive** beside it, or tick **Sensitive** before you upload it.
- **With an assistant:** ask it to mark a document or file that it may edit, or to save a new one as sensitive. Only an owner can undo this, in the console or by [allowing it](#allow-a-change).

This changes nothing for people. Everyone you shared the record with can open it in the console. To keep it from them, do not share it.

Assistants still find it by title or filename, tags and prefix, and see with whom it is shared and what it is linked to. They do not see the text or description, and a search among your records does not show that the text matches. **Keep passwords, codes and numbers out of titles, filenames, tags and the notes on links.** Marking a record cannot take back copies or answers that someone has already.

Files on a sensitive document are separate, so mark them too. A new file that an assistant uploads or imports to a sensitive document becomes sensitive. Attaching an existing file does not change it. Each record you mark loses its [search aliases](using.md#find-a-source) for good, and all assistant approvals for it end. The saved text of PDFs and scans is deleted for good, also that of earlier versions.

If the record came from your mailbox or Paperless, an assistant also has to ask before it opens or imports the original there. A search there still finds it, also by a word in its text, and shows its sender, subject or title. This has [some limits](permissions.md#mail-and-paperless-sources). If the original must stay private, connect the mailbox or server only while you need it.

The text or description is encrypted in the database. So nobody finds the record by its text any more, also not you in the console. The person who runs the server has to [make the keys](operations/secrets.md#turn-on-encryption) for this first.

<a name="42-approve-a-field"></a>

### 4.3 Let an assistant open or change it

Ask your assistant to use the record. It returns a link with a question, such as **Pi asks for 2 records**. You can also open **Assistants**, where a number shows how many questions wait. Check the assistant and the records, then choose:

- **It may:** only read, or read and edit. You can allow editing only if you can edit the record yourself.
- **For:** 10 minutes, one day, or until you end it.

Untick a record to deny it. After a denial the assistant cannot ask about that record again for one day, also not to share or change it, unless you choose **Let it ask again** on its page. That ends everything you did not allow it. Then tell the assistant to go on. An approval covers the whole record, also after it changes. If the assistant may edit it, it can also bring back an earlier version, which everybody with access can then read. An approval never lets the assistant share, move or delete the record.

An approval ends when its time is over, when you end it, when you lose access to the record or limit the assistant to others, or when the record is [marked as sensitive](#sensitive) or deleted. It goes on while a record is archived. The [permissions reference](permissions.md#approvals) has every rule.

An assistant also asks this way for ordinary records if its [level](#agent-access) is too low.

**Assistants** lists your assistants and **Recently used approvals**. An assistant's page shows everything you allowed it to open and what you did not allow. **End** stops one approval, **End all** all of them. What the assistant has read already stays in its chat, and open questions stay open.

Two assistants that report the same name get different defaults, such as **Pi** and **Pi 2**. Open **Sign-in and permissions** to check the client ID and provider. Choose **Rename** to give an assistant a name you recognize. Names are private to your account and do not change access. **Forget** removes an assistant that you no longer use, once it has no valid tokens, limits, questions or approvals left. The history stays.

If you own a sensitive record, **Access and sharing** shows under **Who opened it** the latest reads since you got access: who, when, and whether it was the console or an assistant. Other owners see your reads too.

### 4.4 When you share something sensitive

The console asks before you share a sensitive record, move it, invite someone to a circle that holds one or restore such a circle. It also asks before you delete something, make it ordinary, add an owner, or end somebody's access or your own. It says who can do more or less afterwards, and what you cannot take back.

<a name="allow-a-change"></a>

You can also tell your assistant to do it. It cannot do any of these alone, and gives you a link instead. The same goes for making somebody an owner of any document, file or circle, because nobody can undo that but the new owner. The page says what would change, such as **Share "Passport" with Dad (dad)**, and who can then read or change the record. If an assistant changed the record in the last days, you see an earlier title too, and what you cannot take back has a box of its own. **Allow** makes exactly this change. **Deny** stops the assistant from asking about that record again for one day, also from asking to open it. Tell the assistant when you have answered, and it looks up the result.

It asks in the same way before it makes a record ordinary. It also asks before you or somebody else loses something for good: before it leaves a record or circle for you, gives up your ownership, removes somebody from a circle, or takes a record of somebody else out of one. If a member goes, the page lists the documents and files that leave the circle too. It can archive a sensitive record of yours, restore it from the archive or stop sharing it without asking, because that shows it to nobody new. It also asks nobody before it lets someone edit what they can read already.

It also needs your click to delete a document, a file or an earlier version. The page names the attached files that stay, and says how many days an owner can restore everything from the [trash](using.md#delete-and-restore).

For a Paperless account you connected before uploads were possible, open its page in **Settings > Connected accounts** to see what is new before an assistant can upload anything.

<a name="connected-file-trash"></a>

**Documents go to the trash of the connected account.** Check the account and the list on the page your assistant gives you. **Open document** shows a document there in another tab. Uncheck the ones you want to keep. **Move to trash** allows each selected document and all its versions to move. The account may empty its trash automatically. Copies in myctx stay as they are. **Deny** leaves everything in place and stops this assistant from asking to move any document in this account to the trash for a day. Check [what assistants did](#what-assistants-did) for the results.

<a name="mail-trash"></a>

**Mail goes to the trash of your mailbox.** For a mailbox you connected before this change, first open its page in **Settings > Connected accounts** to see what is new. Archiving and saving drafts still work if you allowed them before. Open the link from your assistant and check the mailbox, folder, sender, subject and date. Uncheck the mails you want to keep. **Move to trash** allows just the selected mails to move. In [Gmail](https://support.google.com/mail/answer/118708?hl=en), moving a mail to the trash takes it out of the inbox and every label, even when the list shows just one folder. myctx refuses to move Gmail drafts because [Gmail may discard them for good](https://support.google.com/mail/answer/7401?hl=en). **Deny** leaves them all in place. For one day, this assistant then cannot ask to move any mail from this mailbox to the trash. Copies in myctx stay as they are. Your mailbox may empty its trash automatically. Check [what assistants did](#what-assistants-did) before asking again if the move was interrupted.

Your assistant can also ask to change what it may do itself. For example: "From now on, only read." You allow that on the same page. If it names a circle or record that does not exist, only you see that there, and the assistant does not. To change another assistant, to end approvals, or to see who opened a sensitive record or your latest sign-ins, it gives you a link to the page in the console.

<a name="7-links-and-visibility"></a>
<a name="links-and-visibility"></a>

## 5. Links and visibility

Links such as `supersedes`, `part_of`, `evidence_for` and `attachment` never widen access.

- **Seeing** a link needs `read` on both records. Its note is as visible as the link, also if a record is sensitive.
- **Changing** a link needs `write` on the document it starts from and `read` on the other record.
- Changing a link does not create a new version. It is recorded in the audit log, but no screen shows it. Archiving keeps links. The links that start from an archived record change only after a restore.

<a name="8-what-new-members-can-see"></a>
<a name="what-new-members-can-see"></a>

## 6. What new members can see

How far back a reader can see depends on how they got access.

- **Direct share:** history starts with the version that is current at the share. Earlier drafts and earlier versions of a file stay hidden.
- **Circle share:** history starts when both conditions hold. The document or file is linked and the person is a member. Someone who joins later sees the current content and future changes.
- **Multiple grants:** the earliest remaining access date wins.
- **What was current when access began stays available**, also after it is replaced. For example, Bob gets access to a note on Monday and the door code in it changes on Tuesday. Bob can still see Monday's code in the history, but not the codes before it. To keep the current value from someone, change it before you share the note.

An owner can [delete an earlier version](using.md#delete-and-restore) that nobody should see any more.

Removing a direct share blocks future reads only if the person has no other access. Check [overlapping permissions](#when-permissions-overlap) before relying on revocation. Anyone who already downloaded a copy can keep it. See [trust boundaries](architecture.md#trust-boundaries).
