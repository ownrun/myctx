# Let assistants do what the console does, and ask the person for what matters

**Accepted.** The code follows it. This page has the rules and the reasons. What each action does is in
[the list of actions](../actions.md), who may do it in [permissions](../permissions.md), and what an upgrade changes in the
[changelog](../../CHANGELOG.md). [Decision 0022](0022-connected-accounts.md#replaced) changes parts of
sections 1, 2.2, 2.5, 3 and 4. Of these, only the setting of each account, which replaces the two switches in section 4, is built.

[Decision](#decision) | [The rules in detail](#rules) | [One click](#one-click) | [Connected accounts and passwords](#connected-accounts) | [Limits](#limitations) |
[Alternatives](#alternatives) | [What changed](#replaced)

<a name="decision"></a>

## 1. Decision

Before, the console and assistants had two APIs with different names. The person often had to repeat by hand what they had just asked an assistant for. An
assistant could make somebody an owner without a question, although nobody can undo that. And no page showed what an assistant did.

1. **One function for each change.** The console calls it over the web, assistants over MCP, with the same inputs and the same rules.
   [A document and a file](#documents-and-files) have the same rules too.
2. **An assistant can start everything that the console can do.** Nothing is refused only because it comes from an assistant. Most of it happens at once.
3. **What matters does not happen silently.** The tool then changes nothing, and the person decides in the console. Five rules say when:

   | | What | Answer |
   | --- | --- | --- |
   | 1 | Work with ordinary records, archive anything or restore a record from the archive, stop sharing, and use mail and Paperless or find a login once the person has turned that on | It happens at once |
   | 2 | Read or edit something sensitive | **approval:** the person allows it for a time that they choose. A new sensitive record needs none |
   | 3 | Give somebody more: share or move something sensitive, invite somebody to a circle that holds it, restore such a circle, make it ordinary, add an owner to a record or circle that exists, turn on [joint ownership](../sharing.md#joint-ownership) of a circle that exists. Or change the rights of the assistant, or show it one secret of a password manager | **click:** the page shows this one change, and the person allows or denies it |
   | 4 | Lose something: delete (only a link if the server has no trash), leave, step down as an owner, remove a member of a circle, or take a record that the person does not own out of a circle | **click** |
   | 5 | Enter a password for a connected account, settings of connected accounts, everything else about assistants, the trash, logs and the account | **link:** the person does it there |

4. **Nothing else asks**, because people stop reading questions that come often.
5. **The person can see [what their assistants did](#actions-list).**

```mermaid
flowchart LR
    accTitle: What happens when an assistant calls a tool
    accDescr: When an assistant calls a tool, there are three outcomes. Finding records, reading, editing and sharing what is ordinary, archiving and making something sensitive happen at once. For what is sensitive, new owners, leaving, deleting and the rights of the assistant, the tool returns a link and the person allows it in the console. For passwords, connected accounts, the trash, deleting for good, other assistants, logs and the account, the tool returns a link and the person does it in the console.
    A(["Assistant<br/>calls a tool"])
    A --> B["<b>It happens at once</b><br/>Find records<br/>Read, edit and share<br/>what is ordinary<br/>Archive, make sensitive"]
    A -- "returns a link" --> K["<b>The person allows it</b><br/>Read or edit what is<br/>sensitive, for some time<br/>Share it, once<br/>Make somebody an owner<br/>Leave, or delete<br/>Change its own rights"]
    A -- "returns a link" --> L["<b>The person does it</b><br/>Enter a password<br/>Connect an account<br/>Restore from the trash<br/>Delete for good<br/>Manage other assistants<br/>See logs and sign-ins<br/>Change the account"]
    K --> C(["Console"])
    L --> C
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef link fill:#dbeafe,stroke:#1d4ed8,color:#111827
    class B now
    class K person
    class L link
```

The picture shows the usual cases, and [the list of actions](../actions.md) all of them.

**Sensitive** is about assistants: they find such a record by its title, but do not read it without the person. Which people can read it depends only on sharing.
The server encrypts its text. Every other record is **ordinary**.

<a name="rules"></a>

## 2. The rules in detail

### 2.1 What needs no click, although it matters

The person sees all of it afterwards in [the list](#actions-list), except changes to search aliases and document keys.

- **Stopping to share something sensitive.** The person can share it again, but the others then do not see the earlier versions any more, and the approvals of
  their assistants have ended. The same goes for taking a record that the person owns out of a circle where they can only read: they still own it, but cannot
  put it back there alone.
- **Letting somebody edit something sensitive that they can read already.** They see nothing new, an earlier text stays in the history, and an owner can take the
  right back.
- **Archiving**, also many records at once. It deletes nothing, and people who could open a record still can. But when a circle is archived or a record is taken out
  of it, members can lose access, and so can assistants that are limited to the circle. Approvals that depended on it end.
- **Sharing something ordinary with one person.** This assumes that the people on the server know each other. Where they do not, limit assistants to a
  selection, or do not give them `sharing:write`.
- **Sharing, moving or writing something ordinary into a circle.** The members see it at once, and assistants that a member limited to this circle can use it
  too. With joint ownership the owners of the circle own what is written there.
- **Making something sensitive.** It protects the record at once, but the search aliases are lost, and the text that Paperless read from a scan. The PDF stays,
  and so does the document in Paperless. It also ends the approvals of all assistants for it. The answer says all that, and that whoever runs the server can
  still read it.

<a name="limited"></a>

### 2.2 When the person has limited the assistant

- **A lower level:** with Find, reading and editing something ordinary needs an approval too. With Read, only editing does. Every other change is refused. There is
  one level for documents and files. What an assistant should not read without asking can be sensitive, no matter which of the two it is.
- **A selection of records and circles:** it works only with these. It cannot write new documents, share, move, change circles or use connected accounts and passwords.
- **An app that cannot be identified** counts as one assistant with all others like it. So it cannot use connected accounts or passwords, an approval lasts 10 minutes at
  most and works only for the connection that asked, and for some clicks it gets a link to the page instead.

The level and the selection are a choice of the person, so a call beyond them is refused. The assistant can always ask for more rights.
[Permissions](../permissions.md#limits-set-by-the-person) has the exact limits.

<a name="archived-and-deleted"></a>

### 2.3 Archived and deleted records

1. **Archiving only hides a record from the everyday lists.** Nobody loses access, and everything about it can still be read. Who gets access later, for example
   as a new member of a circle, can open it too, no matter if it is a document or a file. So restoring it opens it for nobody new.
2. **To change an archived record, restore it first.** Ending or changing its shares, leaving it, making it sensitive or ordinary, and deleting it still work, for
   the same people as always.
3. **Deleting hides a record from everybody.** Only its owners still see it, and only in the console. An assistant gets the same answer as for a record that
   never existed.
4. **Restoring from the trash brings a record back as it was.** If it was archived, it is archived again. Approvals ended with the deletion and do not come back.
5. **The import key of a document (`external_key`) stays taken** while it is archived, and where it was before it moved. A save with it is refused. Deleting frees it.

[The list of actions](../actions.md#archived-and-deleted) says where archived and deleted records appear.

<a name="documents-and-files"></a>

### 2.4 Documents and files

**Both are records and follow the same rules:** versions, one list and one search, the archive, limits, and the pages in the console. Every saved change of the
title, text, tags, dates or contents makes a version. What stays different:

- **Contents** are uploaded, replaced and downloaded, and a text is edited.
- **`external_key`** is only for documents. No assistant has needed one for a file so far.
- **Search by meaning** covers files only if the administrator turns that on, because their text goes to a model.
- **The scopes** `context:*` for documents and `vault:*` for files stay apart. With one pair, a sign-in from before would give an assistant more than the person agreed to.

<a name="actions-list"></a>

### 2.5 What assistants did

A page of the console lists what the person's assistants changed, why in their own words, and if the person allowed it. This is what makes it possible to ask
rarely. Each entry leads to where it can be undone. Only the person sees the list, and only for their own assistants. It does not have what an assistant read:
for something sensitive, the record shows that.

<a name="one-click"></a>

## 3. How one click works

```mermaid
sequenceDiagram
    accTitle: One click for one request
    accDescr: The assistant calls a tool. The server tries the change, undoes it and returns a link. The person allows it, the server makes the change, and the assistant asks for the result with the ID of the request.
    participant A as Assistant
    participant M as myctx
    participant P as Person, in the console
    A->>M: manage_record_access: share
    M->>M: Try it with the person's rights and undo it
    M-->>A: PERSON_REQUIRED with approval_url and request_id
    A->>P: Show the link
    P->>M: Open the page: who asks, why, what changes
    P->>M: Allow, with what the page showed
    M->>M: Make the change, only if it is still the same
    A->>M: The same call with request_id
    M-->>A: The result
```

- **The page shows what would really happen**, because the server tried it. It names what matters first, and what the person cannot take back.
  Three things are not tried: making a record ordinary, because PostgreSQL may not get a readable text for a look, the rights of the assistant, and a secret.
- **The server makes the change itself**, with the rights of the person. The assistant does not get the right, except when it asks for other rights of its own.
  If the change would not do exactly what the page showed, nothing happens, and the page has to be loaded again.
- **What cannot work is refused at once**, and the person gets no question. Only when it asks for other rights of its own, it always
  gets a link, also if it names a circle or record that does not exist. Otherwise a limited assistant could find out what there is.
- **A call with `request_id` only returns the result.** It never changes a record, so it can be repeated safely. Only a [secret](#password-managers) is there
  just once.
- **If one of several records needs a click, the whole call does.** It is one request.
- **After a denial**, the assistant cannot ask for anything about the same records for a day, no matter if for an approval or a click. After several
  denied requests in one day it cannot ask for anything for a day. A request for several records counts there once, and only if the person allowed none of them.
- **The console uses the same questions.** It gets the words from the server, and sends back what the page showed.

[The list of actions](../actions.md#one-click) has the steps, and [permissions](../permissions.md#requests) all limits of a request.

**MCP is the interface for other programs.** The web API belongs to the console and can change with every release. Before version 1.0 names can change. An old
name is refused, not ignored. From 1.0 on, MCP only gets additions, and something is removed or gets another meaning only in a new major version,
announced before. A program has to expect new fields, actions and values, and must not treat an unknown one as one that it knows. Some apps let a person allow a
tool forever by its name. So the search and read tools change nothing, and no rule here depends on what the app asks.

<a name="connected-accounts"></a>
<a name="plugins"></a>
<a name="plugins-and-mail"></a>

## 4. Connected accounts and passwords

A connected account is one mailbox or server that a person connected, such as the mailbox of Mom. "Source" and "plugin" mean the same in older texts, and so does
"connector" in texts from before [decision 0022](0022-connected-accounts.md). The person connects it and enters the password in the console, and it belongs only to them.

- **"Use connected accounts" is off at first for each assistant**, because mail holds login codes, and anybody can send one. One click turns it on for all mailboxes and
  Paperless servers of the person, also later ones.
- **All settings of a connected account are a link.** An assistant can search, import, test and sync.
- **Automatic sync** runs for the person, not for an assistant. Every assistant that can read documents can read what it saved, also with "Use connected accounts" off.
- **What is saved as something sensitive** needs the approval of that record, also to open the mail or scan it came from.

<a name="password-managers"></a>

**A password manager is a connected account with a switch of its own**, "Use passwords", off at first. Who lets an assistant read mail did not agree to show it all their
logins. An assistant with the switch on can find an item by its name, website or username, but sees no secret. For one secret all of this is needed:

1. The assistant asks, and gets a link.
2. The person opens the link in the console. The page names the assistant, the item and the kind of secret, and the person allows it.
3. Only then the server asks the phone of the person. The page and the phone show the same five words, and the person approves there too.
4. The assistant gets this one secret, once. The server does not keep it, and forgets the key of the vault right after. But the assistant and the service that runs
   it have it from then on, and it can stay in the chat.

Nothing about this can be allowed for a longer time or for several secrets. If the person marked an item so that the password manager asks for the master password
again, no assistant ever gets a secret of it. PostgreSQL has the list of items only encrypted, so the server searches it, and does not log the words or names.
[Permissions](../permissions.md#use-passwords) has the details.

<a name="limitations"></a>

## 5. Limits

**What nobody can take back**

- What a person or an assistant read. What an assistant gets goes to the service that runs it.
- The old prefix of a record and old search aliases. They are not kept. The same goes for changes of a file from before this is built, except for the name and
  description that it had at each upload.
- The search aliases and the text from Paperless of a record that was made sensitive, and approvals that ended.
- The history of a person who lost access. If they get it back, they do not see the earlier versions any more.

**What the rules do not prevent**

- An assistant that read something sensitive, or a mail, can write it into another record that more people can open. The server cannot see that it is a copy. A
  mail can also contain text that tricks the assistant into that.
- With an approval to edit, an assistant can bring back an earlier text, for example one with an old password. Everybody who can open the record can then read it. To
  prevent that, delete the earlier version.
- Search aliases stay when the text changes. So a word that was taken out of the text can still find the record.
- An assistant that was tricked can share something ordinary with a person who has an account on the server, archive records, take away access, or make many records
  sensitive. The person can change most of that back, but gets no message. They have to open [the list](#actions-list).
- It can also send the person a link. The page shows what would really happen, but cannot know whether the person wanted it. A link can also lead to a copy of
  the console: check the address before you sign in or enter a password. Open requests are in the console too.
- Everybody who can read a record can read the `reason` of each change, and for a circle all its members. It is not encrypted, also not for something
  sensitive, so an assistant must not write a password, a number or something private from the conversation there.
- Over MCP only the calls that need `expected_revision`, the state that the assistant read, notice that a record changed since then. Sharing and moving do not.
- When a record becomes ordinary, assistants can share it without asking, and the assistants of everybody who has access can read it, if their level allows
  reading, with the earlier versions that this person can see.
- Whoever has an open console session can allow a request, as they can make the same change there. That includes an assistant that controls the browser of the
  person.

**What can be a nuisance**

- An assistant cannot withdraw a request or end its own approval, and lowers its own level only with a click. If the person denies a mistaken one, they have to let it ask again in the console, or make the change themselves.
- Without the `request_id`, or after a day, the assistant has to look at the record to learn what happened.
- Apps that cannot be identified share their requests and denials.
- A link opens a page, but not always at the one connected account or entry that it is about.

To keep **New** from overwriting another document, the console sets an `external_key` only when editing a document by ID at the revision the person saw.

<a name="alternatives"></a>

## 6. Alternatives

**Who confirms**

- **Ask for more.** In a [test with 1,053 paid testers](https://claude.com/blog/auto-mode-default-in-claude-code), people stopped about 17% of the dangerous
  commands early in a session, and about 5% after 50 or more questions. That was about programming, but a question that comes often is read less here too.
- **Ask before something ordinary is shared with somebody new.** It would probably be the most frequent question, and only people with an account on the server
  can get the record. If the list shows wrong shares, a setting for each assistant is the next step.
- **Refuse what only the person may decide.** The assistant would say that it cannot do it, and the person would have to find the page and start again.
- **Let an assistant delete without a click, because the trash keeps it.** Nobody may notice before the days are over, and the others lose the record at once.
- **One click to delete for good.** Nothing brings that back, so the person does it in the trash, where they see what is there. The same goes for a connected account: its
  login and the list of hidden items are gone, and a mailbox that is connected again can import the same mails twice.
- **One click to change, rename or forget another assistant.** The assistant that asks does not know the limits of the other one, and with another name it could
  look like one that the person trusts. The page shows all of it.
- **A click before a new sensitive document is written into a circle.** The assistant could write the same text as an ordinary one without a click, so this
  would only punish marking it.
- **A click before something is made sensitive, because search aliases and scan text are lost.** Until the person answers, assistants could go on reading it.
- **A tool that returns the link to a page.** It would open the page at the right entry, but be one more tool to learn. The assistant has to pick the page from a
  list either way.
- **A click only when the server finds that somebody new can open something, or that a record cannot come back.** That needs a comparison of dates, roles and all
  other ways to a record. Nobody could predict the question.
- **A click to share only if the others cannot open it yet.** The owners of a circle can add people later.
- **One level for documents and one for files.** They are the same kind of thing, and a passport can be either. What matters is if it is sensitive.
- **Let an assistant lower its own rights without a click.** It would need a rule for what is lower, for a case that is rare.
- **A denial that counts only for the same request.** The assistant could ask for almost the same thing again at once.
- **Give the assistant the right for some minutes, or let an approval to edit cover sharing.** It could use it for something else than what the person saw.
- **Let the assistant learn the result by the same call, without an ID.** The server could not tell a question about the result from a new instruction.
- **Let the app of the person open the page itself.** MCP has this as URL mode elicitation, but not every client supports it, so the link has to work anyway. It
  can be added later.
- **Ask for a new sign-in before lasting changes.** Whoever has the open session can make the same changes in the console without one.
- **Describe the effects without trying the change.** Triggers add owners, move records and end approvals. A second description of that would become wrong.

**Archived records**

- **Leave them out of what somebody else can open.** The page would then hide that this person can still open them.
- **Let approvals rest, or end, when a record is archived.** Then nobody could let an assistant read an old policy without putting it back into all lists, and
  an approval that starts again needs a question of its own. The person can end an approval at any time.
- **Hide an archived file from people who got access later.** Documents never had this rule. It made restoring a question, because only then the file opened for them.
- **Free the `external_key` when a document is archived.** An assistant that writes a journal would start a second one without a word.
- **A status `deleted` for mail.** An assistant would learn what the person deleted, and after the last day in the trash the mail would look new again.

**Documents and files**

- **Versions only for new contents of a file.** Then nobody can undo a wrong name, description or date, also not after an assistant changed them.
- **Leave files out of a list without `kind`, because there are many.** The same search would find files as soon as somebody adds a tag. Whoever wants only
  documents says so.

**The API**

- **Keep two APIs and only align the names.** Each change would still be written, checked and tested twice.
- **A new web address for each action, with the name of the MCP action.** Only the console uses them, so nobody would notice, and every one of them would have to change.
- **One tool for all changes of a record.** Then a client that always allows archiving also always allows sharing. For the same reason `move` is in
  `manage_record_access`: it can show an ordinary record to more people without a click.
- **One `share` that sets exactly this role.** Sharing 12 notes for reading would take away the right to write where somebody had it.
- **`expected_revision` for every change.** An assistant would have to load each record before it archives it.
- **Effects as data instead of sentences.** That is needed when the console gets translated, and can be added beside the sentences then.
- **A public web API with versions, tokens and an OpenAPI description.** It would be a second interface to keep stable. The code does not have to rule it out
  for later.

**Connected accounts**

- **Keep the word source, or use plugin only in the console.** People, assistants and contributors would have several words for one thing. "Source" also does
  not fit a later kind that holds no documents, such as a password manager.
- **`search_plugins` as the name of the tool.** It sounds like a search for plugins to install.
- **Own scopes, such as `plugins:read`.** Each administrator would have to add them at the sign-in provider and in the configuration, and each person would have
  to connect the assistants again. A switch does the same with one click.
- **A click to sync a mailbox without automatic sync.** The person chose that not everything is imported. An assistant that needs more can import single items, or
  give the person the page to turn automatic sync on.
- **"Use connected accounts" on from the start, or a question when a mailbox is connected.** Every new assistant could read login codes without a question. A question
  while connecting does not cover assistants that come later.
- **One switch for mail and password managers.** Everybody who turned it on for mail would have shown all their logins with it.
- **An approval for some time instead of a click for each secret.** One click would open many logins, and the person would no longer know which.

<a name="replaced"></a>

## 7. What changed

**This decision itself changed after it was first written on 2026-12-28.** These rules were different at first, or in decision 0019:

| Rule | At first | Now | Why |
| --- | --- | --- | --- |
| An archived file, for people who get access later | Hidden | Opens | Archived documents always opened. The difference made every restore a question |
| Approvals while a record is archived | They rest | They go on | Nobody could let an assistant read an old policy without putting it back into all lists |
| Going back to an earlier version of something sensitive | One click, if somebody got access since | Part of an approval to edit | An assistant that may edit can save the old text anyway |
| Letting somebody edit something sensitive that they can read | One click | At once | They see nothing new, and an owner can take it back |
| Search aliases after a new title or text | Removed | They stay | They were lost without a word |
| Turning on a connected account or its automatic sync | One click | A link | One rule for all settings of a connected account |
| Removing a member of a circle | One click, if records leave with them | Always one click | Nobody could predict the question |
| An assistant that lowers its own rights | At once | One click | It would need a rule for what is lower, for a rare case |
| Levels of an assistant | One for documents, one for files | One for both | What matters is if something is sensitive |
| Detaching a sensitive file, or changing an import key | Refused for assistants | An edit of the document like the others | The server now [remembers what it imported](0021-crate-layering.md#28-the-text-belongs-to-the-person) |
| Passwords | Not covered | [One secret for a click and the phone](#password-managers) | Added on 2026-12-29 |

**It replaces these parts of [decision 0019](0019-standalone-files.md):**

- Only the console deletes.
- An assistant needs a click to restore something sensitive from the archive, and to raise a role in a circle that holds it.
- It can go back to an earlier version only of something ordinary.
- An archived file stays hidden from people who got access later, and approvals rest while a record is archived.
- Documents and files have separate levels.
- Only new contents make a version of a file, and going back brings back only the contents.
- A file does not count as a document in the quota.
- A new version of a file loses the text that was read from it.
- A list without a filter has only documents.
- A restore from the trash always puts a record in use.

In [decision 0008](0008-document-keys.md) it replaces that a save with the key of a document that is archived or moved away makes a new one.

**It also means:**

- The access rules stay in PostgreSQL.
- One type describes a change. MCP, the web API and a stored request read the same one, and one function makes the change, decides if somebody has to confirm it,
  and returns the description.
- A new tool action needs a row in [the list of actions](../actions.md), and a test fails if one is missing. It cannot check if the row is right. This decision
  does not change for later actions.
