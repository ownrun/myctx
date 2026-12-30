# Let assistants work with connected accounts

**Proposed.** The new parts are not built.

A user connects a mailbox, a Paperless server or a password manager to myctx once. From then on they work with it through their assistants, in the
chat, and not by hand. The assistants never get its password.

[How it works](#decision) | [Details](#rules) | [Risks](#strangers) | [What it changes](#replaced) | [Alternatives](#alternatives) |
[Building it](#building)

<a name="decision"></a>

## 1. How it works

**A connector offers actions, and the assistant chooses the one that fits what the user said.** Connecting an account copies nothing into myctx. A mail
gets there when the assistant imports it.

For example, a user writes in the chat:

| The user says | The assistant does |
| --- | --- |
| "What did the school write about the trip?" | Finds the mail, pulls the whole thread and reads it |
| "Keep that, with the form" | Imports the thread and its attachment into the context |
| "Say that we are coming" | Writes the answer. The user sees it and clicks **Send** |
| "Delete the old newsletters" | Shows one list. The user clicks once |

### 1.1 What a connector offers

| Action | Mailbox | Paperless | Password manager | Does it ask? |
| --- | --- | --- | --- | --- |
| Find | Yes | Yes | Yes | Never |
| Read | Yes | Yes | - | Only something sensitive |
| Pull a whole thread | New | - | - | Only something sensitive |
| Import into the context | Yes | Yes | - | Only something sensitive |
| Archive | New | - | - | Only something sensitive |
| Save a draft | New | - | - | Only if it answers something sensitive |
| Upload from the context | - | New | - | Only something sensitive |
| Delete | New | New | - | Every time |
| Send | New | - | - | Every time |
| See a password | - | - | Yes | Every time, and on the phone |

"Yes" works today, for "New" see [the steps](#building). Another connector can offer other actions. Each new one says in this way if it asks.

### 1.2 What does asking mean?

The assistant returns a link, and the user clicks. To read something sensitive, the user allows it for some time. Each change is allowed once, also for a
whole list. How often an assistant asks depends on the harm, so that ordinary work is not interrupted.

```mermaid
flowchart TB
    accTitle: How a user works with a mailbox through an assistant
    accDescr: The user tells the assistant what they want. The assistant chooses an action of the connector. Ordinary actions happen at once. For something sensitive, and to delete or send, the user clicks first. Then the connector does it in the mailbox.
    U(["The user says<br/>what they want"]) --> A["The assistant<br/>chooses an action"]
    A --> N["<b>At once</b><br/>Find, read, import,<br/>archive, save a draft"]
    A --> E["<b>The user clicks</b><br/>Something sensitive,<br/>delete, send"]
    N --> M(["Mailbox"])
    E --> M
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef asks fill:#fef3c7,stroke:#b45309,color:#111827
    class N now
    class E asks
```

### 1.3 What is sensitive?

When connecting an account, the user says what is sensitive in it: everything, certain folders, senders or tags, or nothing. An assistant can still find
it by its headline. What is inside stays protected:

| | Headline, always visible | Inside |
| --- | --- | --- |
| Mail | Sender, subject, date | Text and attachments |
| Paperless | Title, tags, date | Text and PDF |
| Password manager | Name, website, username | The password. Always sensitive |

### 1.4 Which assistants can use the account?

All of them, also new ones, unless the user removes one on the page of the account. For example, a travel assistant can use the private mailbox, but not
the one from work. This is a setting. No assistant asks for it.

<a name="rules"></a>

## 2. Details

- **A connector** knows one kind of system, such as mailboxes. **An account** is one mailbox or server that a user connected. These words replace
  "plugin", which sounds like something to install.
- **The connector marks each item** by what the user chose. It does not guess from the text. The user can change the choice at any time.
- **The rules for documents count here too:** the [approvals](../permissions.md#approvals), and the [level](../permissions.md#levels) of the assistant. With the level Read it
  changes nothing, and with Find it asks before it reads anything. An assistant that is limited to a selection, or cannot be identified, uses no
  accounts, as today.
- **A search in the text** finds only ordinary items. Something sensitive is found by its headline.
- **An approval counts for the items that the page names,** not for later ones. One click can allow a whole list, and the user can take items out. A
  password is never part of a list, and also needs the phone. For a mail to send, the page shows the receivers and the
  whole text.
- **The user sees every change** in the list of [what assistants did](0020-console-and-assistant-actions.md#actions-list), and can move archived mail back there.
- **The automatic sync** is not part of this. It is off for a new account, as today, and goes on where a user turned it on.
- **A copy in myctx has the mark of its item.** After that it is a record like any other, and a later choice for
  the account does not change it. If a copy is sensitive, reading the original asks too, as today.
- **Delete means the trash of the other system.** If it has none, the user gets a link and deletes the item there.
- **Assistants cannot** empty the trash, or change filters or forwarding.
- **Each change ends as done, failed or unknown.** Unknown is never repeated by itself, because a mail could be sent twice. myctx waits for the other
  system without holding a lock, as for all [slow work](0018-locking.md#22-slow-work).

<a name="strangers"></a>

## 3. Risks

Anybody can send a mail, and it can tell an assistant what to do. No filter finds every such text, so we assume that some assistant follows it.

**It cannot** send or delete a mail, read something sensitive or see a password, unless the user allows it.

**It can still:**

- **Read login codes.** They are in ordinary mails, and sometimes in the subject, which is always visible. Remove the assistants that do not need the mailbox.
  They can still read ordinary copies in myctx.
- **Archive an ordinary mail,** such as a warning, or save a misleading draft. The user can move the mail back, but may notice it late. For senders such as
  the bank, choose sensitive.
- **Carry away what it read,** if it has other tools such as a browser. It can also do all that it may do with ordinary records, such as
  [sharing one](0020-console-and-assistant-actions.md#limitations).
- **Click for the user,** if it controls a browser that is signed in to the console.

The page for connecting an account says that. Each text also says that it comes from outside, and that instructions in it count only if the user asks for
them. This is advice and stops nothing by itself.

**Two more limits:** a mark for a folder ends when the mail leaves the folder, so archiving asks for these mails. And others who use the same mailbox or
Paperless can see a draft or an upload.

<a name="replaced"></a>

## 4. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1 and 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" each open all accounts of their kind to an assistant, and are off at first | Each account has a list of assistants, and all are on it at first |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | What the sync saves is ordinary | It has the mark of its item |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | For most changes, the page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that goes to the other system |
| [0021, 2.3 and 2.4](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | A click on a change of records makes it in one transaction | For another system, the click is one transaction and each result another |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | Giving something to another system needs a permission of its own. The word is "plugin" | The table in [1.1](#11-what-a-connector-offers) says when to ask. The words are "connector" and "account" |

**After an upgrade,** an assistant that had a switch off cannot use these accounts, and neither can a new one, until the user adds it. In accounts that are connected
already, everything is sensitive until the user chooses. Until then assistants ask before they read or change anything there, and new copies are sensitive.

<a name="alternatives"></a>

## 5. Alternatives

- **An approval for each account and assistant.** With six assistants and five accounts there would be 30 questions.
- **Hide the subject of a sensitive mail.** It protects login codes in subjects, but then nobody finds "the mail about the school trip".
- **Copy everything into myctx when connecting.** Most mails are never needed again. The assistant finds them in the mailbox, and imports what matters.
- **Separate switches for reading and writing.** They draw the wrong line: a wrong draft does less harm than a password that was read.
- **Ask before every change.** People stop reading questions that come often, and a job at night would wait until the morning.
- **Mark everything as sensitive in advance.** An assistant would ask again and again. The user can still choose it.
- **Find dangerous text and remove it.** We tried that for hidden text ([#581](https://github.com/ownrun/myctx/pull/581)), and there was always a way around it.
- **Keep the word plugin.** [Decision 0021](0021-crate-layering.md#4-alternatives) refused "connector" only because there would have been two words.

<a name="building"></a>

## 6. Building it

Each step is useful alone:

1. **The new words,** before version 1.0. The old names of the tools are refused, and the answer says the new ones.
2. **The list of assistants, and ordinary and sensitive items.** The two switches go away.
3. **Mail:** pull a whole thread, archive, delete, save a draft. Today an assistant reads a thread mail by mail.
4. **Paperless:** upload and delete.
5. **Send a mail.**

Tests check each row of the table in [1.1](#11-what-a-connector-offers). In step 2 we also try mails with instructions on several assistants.

**Not part of this:** saving passwords, Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and
conversations that get new replies by themselves. Each needs a decision of its own. Older plans are in the history of
[#356](https://github.com/ownrun/myctx/pull/356).
