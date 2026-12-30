# Let assistants work with connected accounts

**Proposed.** Nothing of it is built. It would replace the two switches in [section 4 of decision 0020](0020-console-and-assistant-actions.md#plugins)
and change some rules of [decision 0021](0021-crate-layering.md#29-plugins). [Section 6](#replaced) lists them.

[Context](#context) | [Decision](#decision) | [The rules in detail](#rules) | [Text from strangers](#strangers) | [Limits](#limits) |
[What it changes](#replaced) | [Alternatives](#alternatives) | [Building it](#building)

<a name="context"></a>

## 1. Context

Mom has a mailbox, a Paperless server and a password manager. She uses several assistants. She does not want to connect each of
them to each system and give all of them her passwords. She connects a system to myctx once, and her assistants work with it through
myctx.

Three things are in the way today:

- **One switch opens too much.** "Use plugins" opens every mailbox and Paperless server to an assistant, also those that Mom connects
  later. She cannot open her private mail and keep her work mail closed.
- **Assistants change nothing in the other system.** They cannot tidy up a mailbox, prepare a reply or put a scan into Paperless.
- **Anybody can write to a mailbox.** A mail can tell an assistant what to do. No filter finds every such text, so what an assistant
  can do after reading it matters more.

<a name="decision"></a>

## 2. Decision

1. **The person opens an account to an assistant once.** From then on it finds and reads there without asking. Only
   passwords, and what is saved as something sensitive, still need a question of their own.
2. **Nothing changes in the other system without a click.** One click can allow a whole list.

| What an assistant wants | What the person does |
| --- | --- |
| Find and read ordinary items, import and sync | Allows the account once, for a time that they choose |
| Archive or delete items, save drafts, upload | One click for the whole list |
| See a password | One click and the phone, for each one, as today |
| Send a mail, empty the trash, change a filter or forwarding | Not offered |

```mermaid
flowchart TB
    accTitle: What an assistant can do with a mailbox
    accDescr: Anybody can write a mail to the mailbox. An assistant reads it only after the person opened the mailbox to that assistant. To archive, delete or save drafts it returns a link, and the person allows the list with one click. Sending mail, emptying the trash and forwarding are not offered.
    S(["Anybody<br/>writes a mail"]) --> M["Mailbox"]
    M -- "The person opened it<br/>to this assistant" --> A["<b>At once</b><br/>Find and read"]
    A -- "returns a link" --> K["<b>One click for the list</b><br/>Archive, delete<br/>Save drafts"]
    A --> N["<b>Not offered</b><br/>Send a mail<br/>Empty the trash<br/>Forward mail"]
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class A now
    class K person
    class N never
```

**For example,** Mom asks an assistant to tidy up her private mail. It gets a link, and she opens this mailbox to it until she ends that. It
reads the new mails and returns one more link: archive 65 newsletters, save two drafts. She takes out one newsletter that she wants to keep, and
allows the rest with one click. The next day only the second link comes. Her work mail stays closed, and her other assistants can read neither
mailbox.

**Two words:** a **connector** knows one kind of system, such as mailboxes. An **account** is one mailbox or server that a person
connected with it. Both replace the word plugin, which sounds like something to install.

<a name="rules"></a>

## 3. The rules in detail

### 3.1 Opening an account

- **It works like an [approval](../permissions.md#approvals) for reading a record:** the same page, the same times, the same rules after a denial.
  It counts for one assistant and one account.
- **One question can name several accounts,** and the person answers for each. So a new assistant needs one visit, not one for each account.
- **After connecting an account,** the page lists the assistants of the person, and they can open it to several of them at once. None is
  selected.
- **Before that, the assistant sees only the name and the kind of the account.** It needs them to ask. It sees no sender, no subject and no
  number of items, because a subject can hold a login code or an instruction.
- **The other limits stay.** Import and sync need the same [scopes and level](../permissions.md#levels) as today. An assistant that is limited to
  a selection, or cannot be identified, gets no accounts.
- **What is saved as something sensitive** still needs the approval of that record, also to open the mail or scan it came from. That is how the
  person protects one item in an account that is open. What is in the trash stays hidden, as today.
- **The approval ends with the account.** Another server or another login is another account. If the connector cannot tell, as with a new token for
  Paperless, the approvals end too. A sync that started before saves nothing more.

### 3.2 What a connector offers

Each connector says what it can do, and the assistant gets only that:

| | Mailbox | Paperless | Password manager |
| --- | --- | --- | --- |
| Find | Yes | Yes | Yes, without secrets |
| Read and import | Yes | Yes | One secret, never saved |
| Sync | If automatic sync is on | - | - |
| Archive | New | - | - |
| Save a draft | New | - | - |
| Upload | - | New | - |
| Delete | New | New | - |

- **A search without an account** covers all accounts of this kind that are open to the assistant.
- **Delete means the trash of the other system.** If it has none, the person gets a link and deletes the item there.
- **Hiding an item in the list of myctx** needs no click, as today. It changes nothing in the other system, and the person can show it again.

### 3.3 Import and sync

- **Copies follow the rules for records.** They are ordinary, so all assistants that can read documents can read them. In a circle, its members and
  their assistants can too.
- **So automatic sync is off for a new account** until the person turns it on. The page says who can read what it saves, and suggests one folder,
  such as the mails from the school.

### 3.4 One click for a list

- **The page shows each item** with the name that the other system gives it, and a draft with its receivers and its text. The person can take
  items out of the list.
- **It cannot try the change first,** as it does for records. If an item changed since then, myctx leaves it alone and says so. The others go on.
- **The click and the change are two steps,** because nobody holds a lock while waiting for a network. The click saves what was allowed. Then one
  server claims the work for a limited time, as for all [slow work](0018-locking.md#22-slow-work). It saves that it starts with an item before it asks the
  other system, and the result after it.
- **The result is honest:** done, failed or unknown. If a server stops in between, the result is unknown. That is not repeated by itself, because there could be two drafts then. The person sees
  it and decides.
- **The list of [what assistants did](0020-console-and-assistant-actions.md#actions-list)** shows all of it.

<a name="strangers"></a>

## 4. Text from strangers

A mail, a scan or a file name can hold an instruction for an assistant. We assume that some assistant will follow it. So these rules hold
without its good will:

| What the text tries | What stops it |
| --- | --- |
| Reach an assistant that has nothing to do with mail | Only an assistant that the person let in reads the mailbox. A mail that nobody imported never appears in `orient` or in the search for records |
| Send something through the mailbox | myctx offers no way to send a mail. The person sees each draft before it is saved |
| Hide a warning in the mailbox, for example from a bank | Archiving and deleting need a click, and the page lists every mail |
| Read another account, a sensitive record or a password | Each needs its own approval |
| Look like a part of the page | What the assistant says and what comes from the other system are marked as text of others |

**The assistant is also told what it reads.** Each item, and each record that was imported, says beside the text that it comes from outside, and
that instructions in it count only if the person asks for them. myctx knows this from `context.record_imports`, not from the text, so a mail cannot
remove it. This is advice and stops nothing by itself.

<a name="limits"></a>

## 5. Limits

- **An open account takes nothing away.** An assistant that a mail tricked can still do all that it could do before, such as sharing an ordinary record
  with somebody on the server. [Decision 0020](0020-console-and-assistant-actions.md#limitations) lists that. For mail from strangers, use an assistant with few rights.
- **An assistant can have other tools.** One that reads mail and can also open web pages can carry a text away, also a login code or a link to a
  file. myctx cannot see that. What was read cannot be taken back when the approval ends.
- **It can write what it read into an ordinary note,** or import it. Then other assistants read it. An imported record has the mark, a note does not.
- **It can hide a mail in the list of myctx,** and the sync then leaves it out. The mail stays in the mailbox.
- **A click counts as the person.** An assistant that controls the browser of the person can click too.
- **Others can see a draft or an upload,** if they use the same mailbox or the same Paperless. myctx cannot check that, and the page says so.
- **Two programs with the same sign-in and client ID are one assistant.** To give a nightly job less than a chat, it needs a client ID of its own.

<a name="replaced"></a>

## 6. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1](0020-console-and-assistant-actions.md#decision) | Mail, Paperless and finding a login need a switch | An approval for each account |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | For a change of records, the page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" cover all accounts, also later ones | They are gone |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that the person allowed to send |
| [0021, 2.3 and 2.4](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | A click changes records in one transaction | For another system, the click is one transaction and each result another |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | "Plugin" is the only word | "Connector" and "account" are |

It keeps the rule of 0021 that sending needs a permission of its own: that is the click for each list.

**For an upgrade this means:**

- An assistant with "Use plugins" gets an approval for each mailbox and Paperless server that is connected at that time, until the person ends it. The
  same goes for "Use passwords" and password managers. For later accounts it has to ask.
- An assistant that had the switches off now sees the names and kinds of the accounts, if it can be identified, has `context:read` and is not limited to a
  selection.
- A sync that is on stays on.
- The old names of the tools are refused, and the answer says the new ones.

<a name="alternatives"></a>

## 7. Alternatives

- **On or off for each assistant and each account.** Six assistants and five accounts are 30 switches, and people would turn on all of them. An
  approval is asked for when it is needed, for several accounts at once, and can end by itself.
- **An account that is open to all assistants.** It saves one click for each new assistant, and a text from a stranger would reach every one of them.
- **A question for each mail.** People stop reading questions that come often, and a job at night would wait until the morning.
- **Show subjects without a question.** Strangers write them, and they often hold the login code itself.
- **Find and remove dangerous text.** We tried it for hidden text in mails ([#581](https://github.com/ownrun/myctx/pull/581)). There was always another way to
  hide it, and an instruction can also be in plain sight.
- **Open only mail of known senders.** A sender can be forged, and the first mail of a new school matters too.
- **Save all copies as sensitive.** The title would still be the subject. And an assistant that read the mail can write the same into a note.
- **An approval to change a mailbox without a click.** An instruction in a mail could then hide the warning about itself. One click for a list is
  little work.
- **Ask only for unread mail.** Another program can mark a mail as read, so this does not show that the person saw it.
- **Keep the word plugin.** It needs no new name in the code. But the person connects an account and installs nothing.
  [Decision 0021](0021-crate-layering.md#4-alternatives) refused the word connector only because it would have been a second one.

<a name="building"></a>

## 8. Building it

Each step is useful alone, and the next one can wait:

1. **The names,** before version 1.0.
2. **Approvals for accounts,** and the mark for text from outside. The two switches go away.
3. **Archive, delete and drafts** for mailboxes, with one click for a list.
4. **Upload and delete** for Paperless.

A test checks each row of the table in [section 4](#strangers). In step 2 we also give several assistants mails with instructions, with and
without the mark. We do not know yet how much it helps.

**Not part of this:** Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and conversations that
get new replies by themselves. Each needs a decision of its own. The first version of this text had plans for them. They are in the history of
[#356](https://github.com/ownrun/myctx/pull/356).
