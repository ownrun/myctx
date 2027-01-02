# Let assistants work with connected accounts

**Accepted.** A part of it is built. [Building it](#building) says what is there already and what is missing.

A user connects a mailbox, a Paperless server or a password manager to myctx once. From then on they work with it through their assistants, in the
chat, and not by hand. The assistants never get the password that
connects the account.

[How it works](#decision) | [What is allowed by default](#boundary) | [Details](#rules) | [Risks](#strangers) | [What it changes](#replaced) | [Alternatives](#alternatives) |
[Building it](#building)

<a name="decision"></a>

## 1. How it works

**A connector offers actions, and the assistant chooses the one that fits what the user said.** Connecting an account copies nothing into myctx. A mail
gets there when the assistant imports it, or if the user turns on the [automatic sync](#rules).

For example, a user writes in the chat:

| The user says | The assistant does |
| --- | --- |
| "What did the school write about the trip?" | Finds the mail, pulls the whole thread and reads it |
| "Keep that, with the form" | Imports the thread and its attachment into myctx |
| "Say that we are coming" | Writes the answer and returns a link. The user opens it, sees the mail and clicks **Send** |
| "Delete the old newsletters" | Returns a link to one list. The user opens it and allows all with one click |
| "Get the password of the router" | Finds the entry and returns a link. The user allows it there and on their phone, and the assistant gets the password |

### 1.1 What a connector offers

| Action | Mailbox | Paperless | Password manager |
| --- | --- | --- | --- |
| Find | Without asking | Without asking | Without asking, but not the secrets |
| Read | Without asking | Without asking | **Asks first, also on the phone,** for each password or other secret |
| Pull a whole thread | Without asking | - | - |
| Import into myctx | Without asking | Without asking | - |
| Save something new there | Without asking, as a draft | Without asking, as an upload from myctx | **Asks first, also on the phone,** for each new login |
| Archive, or move back from the archive | Without asking | - | - |
| Delete | **Asks first** | **Asks first** | - |
| Send | **Asks first** | - | - |
| Hide something from the list of new items, or show it again | Without asking | Without asking | - |
| Test the connection | Without asking | Without asking | - |
| Start the sync, if it is on | Without asking | - | - |

- **Without asking:** the assistant does it immediately, and the user sees changes afterwards in the [list](#rules).
- **Asks first:** nothing happens until the user [allows it with a click](#12-what-does-asking-mean), every time.
- **A dash:** the connector does not offer it.

[Decision 0023](0023-tools-for-assistants.md) names the tools for these actions.

Another connector can offer other actions. If an action asks is a [fixed rule](#types) of myctx, and a connector cannot change it.

**The action decides if the assistant asks.** There are no sensitive folders, senders or tags to set up. There is one exception: what the user marked as
sensitive in myctx [asks before it is read](#rules). If an account is set to [Ask](#boundary), the assistant also asks once before it uses the account.

### 1.2 What does asking mean?

The assistant returns a link. It opens a page of the console, the web pages of myctx, and there the user allows or denies the action. The page shows:

- **To delete:** the whole list. The user can take items out, and allows the rest with one click.
- **To send:** one mail, with its receivers and the whole text.
- **To read a secret:** which one, and for which assistant. After the click, the user also approves it on their phone, because only the phone can unlock the
  password manager. Then the assistant gets this one secret, once. myctx does not keep it, but it can stay in the chat. Each secret asks alone.
- **To save a new login:** its name, website and username, and the password if the user wants to see it. The user also approves it on their phone. Until then
  myctx keeps the password encrypted, and deletes it after the answer or after one day. It only adds a login, and never changes one that exists.

```mermaid
flowchart TB
    accTitle: How a user works with a mailbox through an assistant
    accDescr: The user tells the assistant what they want. The assistant chooses an action of the connector. Most actions happen without asking. To delete or to send, the user clicks first. Then the connector does it in the mailbox.
    U(["The user says<br/>what they want"]) --> A["The assistant<br/>chooses an action"]
    A --> N["<b>Without asking</b><br/>Find, read<br/>Import, archive<br/>Save a draft"]
    A --> E["<b>Asks first</b><br/>Delete, send"]
    N --> M(["Mailbox"])
    E --> M
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef asks fill:#fef3c7,stroke:#b45309,color:#111827
    class N now
    class E asks
```

<a name="boundary"></a>

### 1.3 What may an assistant do by default?

**An assistant sees which accounts are connected,** also those that it cannot use: the name and the kind, but nothing from inside. So it can tell the user
that the answer may be in the mailbox from work. Two kinds of assistants see and use no accounts: one that the user limited to some records, and an app that
does not tell myctx which one it is.

**An account has one name, the same for the user and for every assistant.** myctx suggests it from the kind and the login, such as
`Gmail alice@gmail.com` or `Bitwarden alice@example.com`, and the user can change it. So an assistant sees the login also of an account that it
cannot use, unless the user chooses a name without it.

**Each account has a setting for assistants:**

| Setting | What an assistant can do | Default for |
| --- | --- | --- |
| **Allow** | Use the account without asking | Mailbox, Paperless |
| **Ask** | Ask for access. It returns a link, and one click of the user sets this assistant to Allow | Password manager, because the names of all logins say a lot about a person |
| **Deny** | Only see that the account exists. It cannot ask | - |

The setting counts for all assistants, also for those that come later. The user can change it when they connect the account or later.

A single assistant can have a setting of its own, from the user or from a click on a request. That one wins, also when the user changes the account later. The
page of the account lists these assistants, so the user sees who still has access. After a no, an assistant cannot ask about this account again for [one day](../permissions.md#requests).

**This is the boundary** for an account that the assistant can use:

| | What |
| --- | --- |
| **Without asking** | Find and read everything in a mailbox or Paperless, also private mails and login codes, except what the user marked as sensitive or deleted in myctx. Find the entries of a password manager, without their secrets. Pull a thread, import, archive, save a draft, upload, and the other actions in [1.1](#11-what-a-connector-offers) that do not ask |
| **Only if the user allows it** | Until the user changes it: use an account that is set to Ask. Each time: move something to the trash, send a mail. Each time, also on the phone: read a secret from a password manager, save a new login there. For a time that the user chooses: read what is marked as sensitive |
| **Only the user, by hand** | Enter the password of an account, change its settings, disconnect it, choose Allow, Ask or Deny |
| **Not possible through myctx** | See the password with which myctx signs in to an account, delete for good, empty the trash of the other system, change its filters or forwarding, and all that is not in the table in [1.1](#11-what-a-connector-offers) |

The server checks this, so an assistant cannot cross the boundary only because a mail tells it to. Two things are outside of what myctx can check: what an
assistant does elsewhere with something that it has read, and who clicks, if an assistant controls the browser of the user. See the [risks](#strangers).

**The user can allow less:**

| To do this | The user |
| --- | --- |
| Keep one assistant out of one account | Sets this assistant to Ask or Deny on the page of the account |
| Decide about each assistant that wants to use an account | Sets the account to Ask |
| Let an assistant find and read in accounts, but import and change nothing | Sets its [level](../permissions.md#levels) to Find or Read |
| Keep an assistant out of all accounts | [Limits it to some records](../permissions.md#limits-set-by-the-person) |
| Keep out all assistants that come later, until the user allows more | Turns on [**Limit new assistants**](../sharing.md#agent-access) |
| Be asked before something in myctx is read | Marks it as sensitive |

**Deny is for the account, not for copies.** For example, a travel assistant is set to Deny for the mailbox from work. What another assistant imported from
there is a document in myctx, and the travel assistant can read it, unless the user marks it as sensitive.

<a name="rules"></a>

## 2. Details

- **A connector** knows one kind of system, such as mailboxes. **An account** is one mailbox or server that a user connected. These words replace
  "plugin", which sounds like something to install.
- **A copy in myctx is a record like any other.** The user can mark it as sensitive. Then opening or importing the
  original asks too, as today, and so does pulling a thread with it. If a record is in the trash of myctx, assistants do not see its original either.
- **To upload a sensitive document,** an assistant needs an [approval](../permissions.md#approvals) to read it, as today. The upload itself does not ask again.
- **The user sees every change** in the list of [what assistants did](0020-console-and-assistant-actions.md#actions-list), and a button there moves archived mail back to where it was.
- **Of a password manager** an assistant sees the names, websites, usernames and [some other fields](../permissions.md#use-passwords), but no secret, as today. It cannot
  ask for a secret of an entry for which the password manager wants the master password again. The list of entries is saved encrypted in myctx, without
  secrets. The user loads and updates it with their phone.
- **Archive means the archive folder of the mailbox,** or "All Mail" in Gmail. The mail server has to say which folder that is, because myctx does
  not guess it from a name. If it does not say, the assistant cannot archive there and tells the user why. We do not know yet how many servers that concerns.
  myctx archives a mail only if it has an ID, or if the server reports where a moved mail is. Otherwise nobody could move it back.
- **Delete means the trash of the other system.** If it has none, nothing asks, and the user deletes the item there by hand. The assistant gives them
  a link to it. A mail has no link, so there it names the folder, sender, subject and date.
- **The automatic sync** stays as it is: off for a new account, and it can be turned on. It then imports mails by itself.
- **Each change ends as done, failed or unknown.** If myctx stops while it sends a mail, nobody knows if the mail went
  out. Then the result is unknown, and myctx does not try again by itself, because the mail could go out twice. For the code, the rules for
  [slow work](0018-locking.md#22-slow-work) count.

<a name="strangers"></a>

## 3. Risks

**An assistant that can use a mailbox can read what is in it,** also login codes and private mails. That includes each assistant that the user
connects later. Who does not want that chooses Ask or Deny. An assistant can
still read what is imported into myctx, also by an automatic sync, if it is not marked as sensitive.

Anybody can send a mail, and it can tell an assistant what to do. No filter finds every such text, so we assume that some assistant follows it.

**It cannot** send or delete a mail, or read or save a password, without a click in the console. Normally only the user can do that, but see the last point below.

**It can still:**

- **Archive a mail,** such as a warning, or save a misleading draft. The user can move the mail back, but may notice it late.
- **Carry away what it read,** if it has other tools such as a browser. It can also do all that it may do with ordinary records, such as
  [sharing one](0020-console-and-assistant-actions.md#limitations).
- **Click itself,** if it controls a browser in which the user is signed in to the console. A password still needs the phone.

The page for connecting an account shows the [boundary](#boundary) and names these risks. The descriptions of the tools that return texts from an account also say that a text can come from strangers, and that instructions in it count only if the user asks for
them. This is advice and stops nothing by itself.

Others who use the same mailbox or Paperless can see a draft or an upload.

<a name="replaced"></a>

## 4. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1 and 4](0020-console-and-assistant-actions.md#connected-accounts) | "Use connected accounts" and "Use passwords" each open all accounts of their kind to an assistant, and are off at first | Each account has a setting of its own: Allow, Ask or Deny. An assistant sees all accounts, unless it is [limited to some records or unknown](#boundary) |
| [0020, 1](0020-console-and-assistant-actions.md#decision) | Nothing else asks than what the five rules name | Sending a mail and saving a login ask too |
| [0020, 2.2](0020-console-and-assistant-actions.md#limited) | An assistant can always ask for more rights | Not for an account that is set to Deny |
| [0020, 2.5](0020-console-and-assistant-actions.md#actions-list) | Each entry in the list leads to where it can be undone | A mail that was sent cannot be taken back |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | For most changes, the page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A connector never sees our records | It gets the one text or file that goes to the other system |
| [0021, 2.3, 2.4 and 3](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | One module makes every change that an assistant asks for, in the transaction of the click | For another system, the crate that runs the connectors makes the change. The click is one transaction and each result another |
| [0021, 2.2 and 2.9](0021-crate-layering.md#22-one-question-for-each-crate) | A trait says what a connector must be able to do | [Types](#types) say which actions each system has. The host chooses the system by the type of the action. [Traits](0021-crate-layering.md#traits) are for what systems share |
| [0021, 2.9](0021-crate-layering.md#29-connectors) | Giving something to another system needs a permission of its own. The word was "plugin" | An assistant that can use the account and has the level Edit can do that. The table in [1.1](#11-what-a-connector-offers) says when it asks. The words are "connector" and "account" |

**After an upgrade,** for the accounts that are connected already:

- An assistant that had the switch on is set to Allow for them.
- An assistant that had the switch off is set to Ask for them.
- For an assistant that connects later, and for an account that is connected later, the defaults in [1.3](#boundary) count.
- The new actions start when the user has opened the page of the account, which explains them.
- Open requests to turn on a switch end.

<a name="alternatives"></a>

## 5. Alternatives

- **Ask as the default for every account.** With six assistants and five accounts there would be 30 questions. Who wants that can choose it.
- **Hide the accounts that an assistant cannot use.** Then it would say that it found nothing, and the user would not know why.
- **Show the login only to assistants that can use the account.** Then the user and an assistant would have different names for the same account.
- **Sensitive folders and senders.** A mailbox does not say what is sensitive, so the user would have to sort their mail a second time, and an assistant would ask again and
  again. Who does not want an assistant to read a mailbox sets it to Deny there.
- **Copy everything into myctx when connecting.** Most mails are never needed again. The assistant finds them in the mailbox, and imports what matters.
- **Separate switches for reading and writing.** They draw the wrong line: a wrong draft does less harm than a password that was read.
- **Ask before every change.** People stop reading questions that come often, and a job at night would wait until the morning.
- **Find dangerous text and remove it.** We tried that for hidden text ([#581](https://github.com/ownrun/myctx/pull/581)), and there was always a way around it.
- **A trait with one optional part for each action.** Then each connector says what it can do and if it asks, and a mistake there could send a mail without a
  question.
- **Keep the word plugin.** [Decision 0021](0021-crate-layering.md#4-alternatives) refused "connector" only because it would have been a second word beside
  "plugin". Now it replaces it.

<a name="building"></a>

## 6. Building it

Assistants can already find, read and import, move mails to the archive and back, save drafts, upload files, hide items or show them again, test,
start the sync of a mailbox, and read a secret after the user allowed it. The rest is missing. Each step is useful alone:

1. **The new words.** This is built. The old names of the tools are refused, and the answer says the new ones. In the settings, the commands and the links they still
   work.
2. **Assistants see the accounts, and each account has Allow, Ask or Deny.** This is built. [Permissions](../permissions.md#use-connected-accounts) has
   the rules. If the user ends the limit of an assistant to some records, the settings count for it again.
3. **Mail:** pull a whole thread, archive, delete, save a draft. Deletion needs the check below before release. myctx keeps the folder, ID, subject and sender of a
   moved mail encrypted for 90 days. The user can move archived mail back for that long.
4. **Paperless:** upload is built. Moving documents to the trash is missing.
5. **Send a mail.**
6. **Save a new login.** First we check that the password manager lets myctx add one after the approval on the phone.

<a name="types"></a>

### 6.1 The types

**Each action is a type in `myctx-types`,** as the kinds of systems and their settings are already. So the table in [1.1](#11-what-a-connector-offers) is
the code, and an action that a system does not have, such as sending with Paperless, cannot be written:

```rust
pub enum MailAction {
    Find(MailQuery),
    Read(MailRef),
    ReadThread(MailRef),
    Import(Vec<MailRef>),
    Archive(Vec<MailRef>),
    Unarchive(Vec<MailRef>),
    SaveDraft(NewMail),
    Delete(Vec<MailRef>),
    Send(NewMail),
}

pub enum PaperlessAction {
    Find(ScanQuery),
    Read(ScanRef),
    Import(Vec<ScanRef>),
    Upload(RecordUuid),
    Delete(Vec<ScanRef>),
}

pub enum PasswordAction {
    Find(LoginQuery),
    ReadSecret(SecretRef),
    SaveLogin(NewLogin),
}

pub enum AccountAction {
    Mail(MailAction),
    Paperless(PaperlessAction),
    Passwords(PasswordAction),
}

pub enum Asks { No, Click, ClickAndPhone }

impl AccountAction {
    pub fn asks(&self) -> Asks;
}

/// Of an account, or of one assistant for it.
pub enum AccountAccess { Allow, Ask, Deny }

/// Of each item, after the action.
pub enum ItemResult { Done, Failed, Unknown }
```

The names are a draft. Hiding an item, the test and the sync are left out here.

- **`asks` is one `match` without a default case.** Who adds an action has to say there if it asks, or the code does not compile.
- **A mail or a password that waits for a click is saved encrypted.** The kind of the action and the IDs stay readable, because PostgreSQL checks them. Today
  a request is saved as plain JSON.
- **The setting of an account is a column,** and a table has the assistants with a setting of their own.
- **`myctx-connector-host` checks and prepares each action.** For an upload it reads the record with the rights of the assistant and hands over only the text or
  the file. It also searches the saved list of a password manager.
- **For what only a mailbox can do, the host calls `myctx-connector-imap` directly,** including moves to the trash and, later, sending. What systems share is a trait.
  [Decision 0021](0021-crate-layering.md#traits) says which. For uploads the host uses the `FileChanges` trait. It passes only the chosen text or file. A password manager keeps its steps for
  the phone, as today.

Tests will check each row of the table in [1.1](#11-what-a-connector-offers). Before assistants can ask to delete or send mail, we still need to check how several assistants
respond to instructions in fictional mails. The API tests check that the server waits for a click even when a mail asks it to skip that step.

**Not part of this:** changing a login that exists, Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and
imported threads that get new replies by themselves. Each needs a decision of its own. Older plans are in the history of
[#356](https://github.com/ownrun/myctx/pull/356).
