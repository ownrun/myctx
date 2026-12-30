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

1. **Items of a connected account follow the rules for records.** All assistants of the person see that they are there. The connector marks them as
   sensitive, so an assistant asks before it reads one.
2. **Nothing changes in the other system without a click.** One click can allow a whole list.

| What an assistant wants | What the person does |
| --- | --- |
| See that an item is there, by its [short title](#titles) | Nothing |
| Read it, import it | Allows these items or the whole account, for a time that they choose |
| Archive or delete items, save drafts, upload | One click for the whole list |
| See a password | One click and the phone, for each one, as today |
| Send a mail, empty the trash, change a filter or forwarding | Not offered |

```mermaid
flowchart TB
    accTitle: What an assistant can do with a mailbox
    accDescr: Anybody can write a mail to the mailbox. Each assistant of the person sees at once who wrote and when. To read the mail it returns a link, and the person allows it. To archive, delete or save drafts it returns a link too, and the person allows the list with one click. Sending mail, emptying the trash and forwarding are not offered.
    S(["Anybody<br/>writes a mail"]) --> F["<b>At once</b><br/>See who wrote<br/>and when"]
    F -- "returns a link" --> A["<b>The person allows it<br/>for some time</b><br/>Read these mails or<br/>the whole mailbox"]
    A -- "returns a link" --> K["<b>One click for the list</b><br/>Archive, delete<br/>Save drafts"]
    A --> N["<b>Not offered</b><br/>Send a mail<br/>Empty the trash<br/>Forward mail"]
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class F now
    class A,K person
    class N never
```

**For example,** Mom asks an assistant to tidy up her private mail. It sees 90 new mails, with sender and date, and returns a link. She allows reading
the whole mailbox until she ends it. The assistant reads the mails and returns one more link: archive 65 newsletters, save two drafts. She takes out one
newsletter that she wants to keep, and allows the rest with one click. The next day only the second link comes. Her other assistants still see only
senders and dates, and her work mailbox is not open to any of them.

**Two words:** a **connector** knows one kind of system, such as mailboxes. An **account** is one mailbox or server that a person
connected with it. Both replace the word plugin, which sounds like something to install.

<a name="rules"></a>

## 3. The rules in detail

### 3.1 What is sensitive

- **The connector decides it for its kind, not for each item.** It does not guess from the text, because a stranger writes the text. All mails, all
  scans and all entries of a password manager start as sensitive.
- **The person can make a Paperless server ordinary.** Then assistants read it as they read ordinary records. A mailbox and a password manager stay
  sensitive, because anybody can write to the first and the second has all logins.
- **An [approval](../permissions.md#approvals) works as for a record:** the same page, the same times, the same rules after a denial. It counts for one
  assistant. New is only that it can also name a whole account, with everything that arrives later. Otherwise the person would get a question for every
  few mails.
- **The other limits stay.** The [scopes and the level](../permissions.md#levels) count as for records, and import and sync need the same as today. An
  assistant that is limited to a selection, or cannot be identified, sees no accounts.
- **A sensitive copy keeps its own approval,** as today, also to open the mail or scan it came from. An approval for the whole account does not cover it.
- **What is in the trash stays hidden,** as today.
- **An approval for an account ends with it.** Another server or another login is another account. If the connector cannot tell, as with a new
  token for Paperless, the approvals end too. A sync that started before saves nothing more.

<a name="titles"></a>

### 3.2 Short titles

Every assistant sees the title of something sensitive. So the connector gives each item a title with as little from a stranger as
possible:

| | Seen and searched without an approval | Only with an approval |
| --- | --- | --- |
| Mailbox | Address of the sender, date | Subject, name of the sender, text, attachments and their names |
| Paperless | Title, date | Text and PDF |
| Password manager | Name of the entry | Username, address, folder. A secret always needs a click and the phone |

A subject often holds the login code itself, or an instruction. The title of a scan can have words of a stranger too, but without
it nobody finds the scan. The person can change it in Paperless.

### 3.3 What a connector offers

Each connector says what it can do, and the assistant gets only that:

| | Mailbox | Paperless | Password manager |
| --- | --- | --- | --- |
| Find | Yes | Yes | Yes, without secrets |
| Read and import | Yes | Yes | Read, never saved |
| Sync | If automatic sync is on | - | - |
| Archive | New | - | - |
| Save a draft | New | - | - |
| Upload | - | New | - |
| Delete | New | New | - |

- **A search** covers all accounts of this kind. In what the assistant may not read, it searches only the short titles.
- **Delete means the trash of the other system.** If it has none, the person gets a link and deletes the item there.
- **Hiding an item in the list of myctx** needs no click, as today. It changes nothing in the other system, and the person can show it again.

### 3.4 Import and sync

- **A copy keeps the mark and the short title.** What was sensitive in the mailbox is a sensitive record in myctx, with its files. These get
  a plain name, such as "Attachment 1", and the original name is part of the protected text. The person can make it
  ordinary or give it another title, as with every record.
- **For automatic sync, the person can choose ordinary records.** That fits one folder, such as the mails from the school. Then search finds every word in
  them, and all assistants that may read ordinary records can read them. The page says so. For a new account, sync is off until the person turns it on.

### 3.5 One click for a list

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
| Reach an assistant that has nothing to do with mail | Without an approval, an assistant sees only the short title. What the person lets the sync save as ordinary is the exception |
| Reach the other assistants through an imported copy | The copy is sensitive too, with the same exception |
| Send a mail | myctx offers no way to send a mail. The person sees each draft before it is saved |
| Hide a warning in the mailbox, for example from a bank | Archiving and deleting need a click, and the page lists every mail |
| Read another account, a sensitive record or a password | The text gives the assistant no new right. Each needs an approval of its own, if there is none yet |
| Look like a part of the page | What the assistant says and what comes from the other system are marked as text of others |

**The assistant is also told what it reads.** Each item, and each record that was imported, says beside the text that it comes from outside, and
that instructions in it count only if the person asks for them. myctx knows this from `context.record_imports`, not from the text, so a mail cannot
remove it. This is advice and stops nothing by itself.

<a name="limits"></a>

## 5. Limits

- **All assistants see who writes to the person, and when.** The same goes for the titles in Paperless and the names in a password manager. An address
  or a title can hold a short instruction.
- **An approval for a mailbox covers what arrives later,** also login codes. For a short task, choose a short time.
- **An approval takes nothing away.** An assistant that a mail tricked can still do all that it could do before, such as sharing an ordinary record
  with somebody on the server. [Decision 0020](0020-console-and-assistant-actions.md#limitations) lists that. For mail from strangers, use an assistant with few rights.
- **An assistant can have other tools.** One that reads mail and can also open web pages can carry a text away, also a login code or a link to a
  file. myctx cannot see that. What was read cannot be taken back when the approval ends.
- **It can write what it read into an ordinary note,** or import a mail into a circle where the person can write. Others can read it then. A note does not
  have the mark for text from outside.
- **The words of a search go to the other system,** as today. A search over all accounts sends them to each of these servers.
- **The words of a sensitive copy are not in the search,** because its text is encrypted. With an approval, the search in the mailbox itself still finds them.
- **It can hide a mail in the list of myctx,** and the sync then leaves it out. The mail stays in the mailbox.
- **A click counts as the person.** An assistant that controls the browser of the person can click too.
- **Others can see a draft or an upload,** if they use the same mailbox or the same Paperless. myctx cannot check that, and the page says so.
- **Two programs with the same sign-in and client ID are one assistant.** To give a nightly job less than a chat, it needs a client ID of its own.

<a name="replaced"></a>

## 6. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1](0020-console-and-assistant-actions.md#decision) | Mail, Paperless and finding a login need a switch, and then everything there is open | Finding needs nothing. Reading needs an approval, as for a sensitive record |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | For a change of records, the page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" cover all accounts, also later ones | They are gone |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | What the sync saves is ordinary | It is sensitive, unless the person chose ordinary |
| [0019, 2.9](0019-standalone-files.md#29-what-an-assistant-may-do) | No approval covers future records | One for an account covers items that arrive later |
| [0021, 2.8](0021-crate-layering.md#28-the-text-belongs-to-the-person) | The sender of a sensitive mail is encrypted | The name still is. The address is in the title, which is not |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that the person allowed to send |
| [0021, 2.3 and 2.4](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | A click changes records in one transaction | For another system, the click is one transaction and each result another |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | "Plugin" is the only word | "Connector" and "account" are |

It keeps the rule of 0021 that sending needs a permission of its own: that is the click for each list.

**For an upgrade this means:**

- All accounts start as sensitive. An assistant with "Use plugins" gets an approval for each mailbox and Paperless server that is connected at that
  time, until the person ends it. The same goes for "Use passwords" and password managers.
- **An assistant that had the switches off sees something new:** the short titles. The changelog has to say that. It needs `context:read`, must be
  one that can be identified, and must not be limited to a selection.
- A sync that is on stays on, and goes on saving ordinary records.
- The old names of the tools are refused, and the answer says the new ones.

<a name="alternatives"></a>

## 7. Alternatives

- **On or off for each assistant and each account.** Six assistants and five accounts are 30 switches, and people would turn on all of them.
- **Hide an account until the person opens it to an assistant.** Nobody would see who wrote. But it is a second rule beside the one for sensitive records, and
  an assistant could not say that a mail has arrived.
- **A question for each mail.** People stop reading questions that come often, and a job at night would wait until the morning.
- **Show subjects without a question.** They would be the usual title. But strangers write them, and they often hold the login code itself.
- **Let the connector judge each mail.** It would have to find codes and private things in every language, and a stranger could word a mail so that it
  passes.
- **Find and remove dangerous text.** We tried it for hidden text in mails ([#581](https://github.com/ownrun/myctx/pull/581)). There was always another way to
  hide it, and an instruction can also be in plain sight.
- **Open only mail of known senders.** A sender can be forged, and the first mail of a new school matters too.
- **An approval to change a mailbox without a click.** An instruction in a mail could then hide the warning about itself. One click for a list is
  little work.
- **Ask only for unread mail.** Another program can mark a mail as read, so this does not show that the person saw it.
- **Keep the word plugin.** It needs no new name in the code. But the person connects an account and installs nothing.
  [Decision 0021](0021-crate-layering.md#4-alternatives) refused the word connector only because it would have been a second one.

<a name="building"></a>

## 8. Building it

Each step is useful alone, and the next one can wait:

1. **The names,** before version 1.0.
2. **Sensitive items with short titles,** approvals for a whole account, and the mark for text from outside. The two switches go away.
3. **Archive, delete and drafts** for mailboxes, with one click for a list.
4. **Upload and delete** for Paperless.

A test checks each row of the table in [section 4](#strangers). In step 2 we also give several assistants mails with instructions, with and
without the mark. We do not know yet how much it helps.

**Not part of this:** Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and conversations that
get new replies by themselves. Each needs a decision of its own. The first version of this text had plans for them. They are in the history of
[#356](https://github.com/ownrun/myctx/pull/356).
