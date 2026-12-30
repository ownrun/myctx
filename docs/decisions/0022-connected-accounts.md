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
| Find | Yes | Yes | Yes | No |
| Read | Yes | Yes | - | No |
| Pull a whole thread | New | - | - | No |
| Import into the context | Yes | Yes | - | No |
| Archive | New | - | - | No |
| Save a draft | New | - | - | No |
| Upload from the context | - | New | - | No |
| Delete | New | New | - | Every time |
| Send | New | - | - | Every time |
| See a password or another secret | - | - | Yes | Every time, and on the phone |

"Yes" works today, for "New" see [the steps](#building). Another connector can offer other actions, and says for each one if it asks.

**Only the action decides.** There are no sensitive folders, senders or tags to set up. Deleting, sending and showing
a secret ask, and nothing else does. Only for something that the user marked as sensitive in myctx, the [rules for records](#rules) come on top.

### 1.2 What does asking mean?

The assistant returns a link, and the user clicks. The page shows a mail to send with its receivers and the whole text, or the list of what will be deleted. One
click can allow a whole list, and the user can take items out. A password is never part of a list.

```mermaid
flowchart TB
    accTitle: How a user works with a mailbox through an assistant
    accDescr: The user tells the assistant what they want. The assistant chooses an action of the connector. Most actions happen at once. To delete or to send, the user clicks first. Then the connector does it in the mailbox.
    U(["The user says<br/>what they want"]) --> A["The assistant<br/>chooses an action"]
    A --> N["<b>At once</b><br/>Find, read, import,<br/>archive, save a draft"]
    A --> E["<b>The user clicks</b><br/>Delete, send"]
    N --> M(["Mailbox"])
    E --> M
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef asks fill:#fef3c7,stroke:#b45309,color:#111827
    class N now
    class E asks
```

### 1.3 Which assistants can use the account?

All of them, also new ones, unless the user removes one on the page of the account. For example, a travel assistant can use the private mailbox, but not
the one from work. This is a setting. No assistant asks for it.

<a name="rules"></a>

## 2. Details

- **A connector** knows one kind of system, such as mailboxes. **An account** is one mailbox or server that a user connected. These words replace
  "plugin", which sounds like something to install.
- **The [level](../permissions.md#levels) of the assistant counts here too.** Below Edit it can read, as today, but it imports and changes nothing. An assistant that is
  limited to a selection, or cannot be identified, uses no accounts, as today.
- **A copy in myctx is a record like any other.** The user can mark it as sensitive. Then reading the original asks too, as today.
- **Uploading a sensitive document asks,** because an assistant needs an [approval](../permissions.md#approvals) to read it, as today.
- **The user sees every change** in the list of [what assistants did](0020-console-and-assistant-actions.md#actions-list), and can move archived mail back there.
- **Of a password manager** an assistant sees [everything but the secrets](../permissions.md#use-passwords), as today. The user loads and updates this list with their phone.
- **Delete means the trash of the other system.** If it has none, the user gets a link and deletes the item there.
- **Assistants cannot** empty the trash, or change filters or forwarding.
- **The automatic sync** is not part of this. It is off for a new account, as today, and goes on where a user turned it on.
- **Each change ends as done, failed or unknown.** If a server stops in between, the next one marks the change as unknown. That is
  never repeated by itself, because a mail could be sent twice. myctx waits for the other
  system without holding a lock, as for all [slow work](0018-locking.md#22-slow-work).

<a name="strangers"></a>

## 3. Risks

**An assistant that can use a mailbox can read all of it,** also login codes and private mails. That includes each assistant that the user
connects later. Who does not want that removes the assistant from this account. It can
still read ordinary copies in myctx, also new ones from an automatic sync.

Anybody can send a mail, and it can tell an assistant what to do. No filter finds every such text, so we assume that some assistant follows it.

**It cannot** send or delete a mail or see a password, unless the user allows it.

**It can still:**

- **Archive a mail,** such as a warning, or save a misleading draft. The user can move the mail back, but may notice it late.
- **Carry away what it read,** if it has other tools such as a browser. It can also do all that it may do with ordinary records, such as
  [sharing one](0020-console-and-assistant-actions.md#limitations).
- **Click for the user,** if it controls a browser that is signed in to the console.

The page for connecting an account says that. Each text also says that it comes from outside, and that instructions in it count only if the user asks for
them. This is advice and stops nothing by itself.

Others who use the same mailbox or Paperless can see a draft or an upload.

<a name="replaced"></a>

## 4. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1 and 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" each open all accounts of their kind to an assistant, and are off at first | Each account has a list of assistants, and all are on it at first |
| [0020, 1](0020-console-and-assistant-actions.md#decision) | Nothing else asks than what the five rules name | Sending a mail asks too |
| [0020, 2.2](0020-console-and-assistant-actions.md#limited) | An assistant can always ask for more rights | Not for an account. The user adds it on the page |
| [0020, 2.5](0020-console-and-assistant-actions.md#actions-list) | Each entry in the list leads to where it can be undone | A mail that was sent cannot be taken back |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | For most changes, the page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that goes to the other system |
| [0021, 2.3, 2.4 and 3](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | `myctx-records` makes every change that an assistant asks for, in the transaction of the click | What changes another system is made by the crate that runs the connectors. The click is one transaction and each result another |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | Giving something to another system needs a permission of its own. The word is "plugin" | Who can use the account can also send, with a click for each mail. The words are "connector" and "account" |

**After an upgrade,** assistants that had a switch on go on as before with the accounts of this kind that are connected already. Open requests to turn on a switch end. An assistant that had it off cannot use these
accounts until the user adds it. One that connects later can use them, as everywhere. The new actions start there when the user has seen the page that explains them.

<a name="alternatives"></a>

## 5. Alternatives

- **An approval for each account and assistant.** With six assistants and five accounts there would be 30 questions.
- **Sensitive folders and senders.** Mailboxes do not have that, so the user would have to sort their mail a second time, and an assistant would ask again and
  again. A mail that matters can be imported and marked as sensitive.
- **Copy everything into myctx when connecting.** Most mails are never needed again. The assistant finds them in the mailbox, and imports what matters.
- **Separate switches for reading and writing.** They draw the wrong line: a wrong draft does less harm than a password that was read.
- **Ask before every change.** People stop reading questions that come often, and a job at night would wait until the morning.
- **Find dangerous text and remove it.** We tried that for hidden text ([#581](https://github.com/ownrun/myctx/pull/581)), and there was always a way around it.
- **Keep the word plugin.** [Decision 0021](0021-crate-layering.md#4-alternatives) refused "connector" only because there would have been two words.

<a name="building"></a>

## 6. Building it

Each step is useful alone:

1. **The new words,** before version 1.0. The old names of the tools are refused, and the answer says the new ones.
2. **The list of assistants for each account.** The two switches go away.
3. **Mail:** pull a whole thread, archive, delete, save a draft. Today an assistant reads a thread mail by mail.
4. **Paperless:** upload and delete.
5. **Send a mail.**

Tests check each row of the table in [1.1](#11-what-a-connector-offers). In step 2 we also try mails with instructions on several assistants.

**Not part of this:** saving passwords, Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and
conversations that get new replies by themselves. Each needs a decision of its own. Older plans are in the history of
[#356](https://github.com/ownrun/myctx/pull/356).
