# Let assistants work with connected accounts

**Proposed.** Nothing of it is built. [Section 6](#replaced) lists what it would change in other decisions.

[Context](#context) | [How it works](#decision) | [Details](#rules) | [Text from strangers](#strangers) | [Limits](#limits) |
[What it changes](#replaced) | [Alternatives](#alternatives) | [Building it](#building)

<a name="context"></a>

## 1. Context

A user has a mailbox, a Paperless server and a password manager. Their assistants should work with them, without connecting each
assistant to each system and giving it the passwords. So the user connects them to myctx once.

Today this has two problems:

- **Accounts have rules of their own.** Two switches, "Use plugins" and "Use passwords", each open all accounts of their kind to an assistant, or none. For documents
  there is a better rule that people know already: ordinary ones are open, sensitive ones ask.
- **Assistants can only look.** They cannot tidy up the mailbox, prepare a reply or put a scan into Paperless.

<a name="decision"></a>

## 2. How it works

1. **The user connects an account** and says what in it is sensitive: everything, certain folders and senders, or nothing. The page also says what
   assistants can do there. This is the only setup.
2. **With ordinary items, assistants just work.** They find, read and import them, archive mail, save drafts and upload ordinary documents. Nothing asks.
3. **Something sensitive asks.** An assistant sees that there is a sensitive item, and returns a link. The user allows reading it for some time, like a sensitive
   document, or allows one change.
4. **Deleting always asks,** as for documents. One click allows a whole list.

There is no switch and no approval for the account itself. Connecting it is the permission, for all these actions at once, and for all assistants
except those that are [limited to a selection or cannot be identified](#rules).

```mermaid
flowchart TB
    accTitle: What an assistant can do with a mailbox
    accDescr: With ordinary mail, an assistant reads, archives and saves drafts at once. To read or change sensitive mail, or to delete any mail, it returns a link and the user allows it. Sending mail, emptying the trash and forwarding are not offered.
    M(["Assistant<br/>uses a mailbox"]) --> R["<b>At once</b><br/>Read<br/>Archive<br/>Save drafts"]
    M -- "returns a link" --> A["<b>The user<br/>allows it</b><br/>Read or archive<br/>sensitive mail<br/>Delete"]
    M --> N["<b>Not offered</b><br/>Send a mail<br/>Empty the trash<br/>Forward mail"]
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef asks fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class R now
    class A asks
    class N never
```

**For example,** a user marked the folder "Bank" and the mails of their doctor as sensitive. They ask an assistant to tidy up the mailbox. It reads 90 mails,
archives 65 newsletters and saves two drafts, without a question. It says that there are two mails from the doctor that it did not read. Later the user looks
at the list of what assistants did, and moves one newsletter back with one click.

**Two words:** a **connector** knows one kind of system, such as mailboxes. An **account** is one mailbox or server that a user
connected with it. They replace the word plugin, which sounds like something to install.

<a name="rules"></a>

## 3. Details

### 3.1 What is sensitive

- **The user decides, and the connector marks each item.** The page asks "What is sensitive here?" and selects nothing in advance. In Paperless the
  user chooses tags instead of folders and senders. They can change the answer at any time.
- **The connector does not guess from the text,** because a stranger writes the text.
- **A conversation in the mailbox is sensitive** if one of its mails is.
- **In a password manager everything is sensitive.** A password always needs a click and the phone, as today.
- **The rules are those for documents:** the same [approvals](../permissions.md#approvals), and the same [scopes and levels](../permissions.md#levels) of the
  assistant. One that is limited to a selection, or cannot be identified, sees no accounts, as today.

<a name="titles"></a>

### 3.2 What an assistant sees of a sensitive item

As for a document, it sees the title. But the subject of a mail often holds a login code, or an instruction from a stranger. So the
connector gives a mail another title:

| | Seen without asking | After the user allowed it |
| --- | --- | --- |
| Mail | Address of the sender, date | Subject, name of the sender, text, attachments |
| Scan in Paperless | Title, date | Text and PDF |
| Entry of a password manager | Name | Username, website, folder |

A search finds a sensitive item only by what is seen without asking.

### 3.3 What each connector can do

| | Mailbox | Paperless | Password manager |
| --- | --- | --- | --- |
| Find and read | Yes | Yes | Yes |
| Import | Yes | Yes | - |
| Archive, save a draft | New | - | - |
| Upload | - | New | - |
| Delete | New | New | - |

Delete means the trash of the other system. If it has none, the user gets a link and deletes the item there.

### 3.4 Copies in myctx

- **A copy has the mark of its item,** no matter if somebody imports it or the automatic sync does. A sensitive copy has the title from
  [3.2](#titles), and its files are sensitive and called "Attachment 1" and so on.
- **After that it is a record like any other.** The user can make it ordinary or sensitive, or give it another title.
- **If a copy is sensitive, reading the original asks too,** as today, as long as the account stays connected. What is in the trash stays hidden.
- **A sensitive mail is never added to an ordinary copy** of its conversation. The list shows that mail as new.

### 3.5 Changes in the other system

| | Ordinary | Sensitive |
| --- | --- | --- |
| Archive a mail | At once | One click |
| Upload a document | At once | One click |
| Save a draft | At once | One click, if it answers a sensitive mail |
| Delete | One click | One click |

- **The user sees every change afterwards** in the list of [what assistants did](0020-console-and-assistant-actions.md#actions-list). A button there moves archived mail
  back. This is what makes it possible to ask rarely.
- **If everything in an account is sensitive,** each change there asks, also a new draft or an upload.
- **Archiving a sensitive mail asks,** unlike for a document, because it takes the mail out of the inbox, maybe before the user saw it.
- **One click can allow a whole list.** The page shows every item, and the user can take some out.
- **The level of the assistant counts,** as for documents. With the level Read it changes nothing.
- **Each item has its own result:** done, failed or unknown. If an item changed in the meantime, myctx leaves it alone.
- **Unknown is never repeated by itself.** The connection can break after a draft was saved, and then there would be two. The user decides.
- **myctx holds no lock while it waits** for the other system. It works as for all [slow work](0018-locking.md#22-slow-work), and saves that it starts with an item
  before it asks the other system.

<a name="strangers"></a>

## 4. Text from strangers

Anybody can send a mail, and it can tell an assistant what to do. No filter finds every such text, so we assume that some assistant follows it.
These rules hold also then:

| What the text tries | What stops it |
| --- | --- |
| Delete a mail, or archive a sensitive one | Both need a click, and the page lists every mail |
| Archive an ordinary mail | The list of what assistants did shows it, and one click moves it back |
| Send a mail | myctx offers no way to do it. A draft waits until the user sends it |
| Read something sensitive or a password | Reading a mail gives no new right. Something sensitive needs an approval, and each password a click and the phone |
| Look like a part of the page | The page marks what the assistant says and what comes from the other system |

**The assistant is also told what it reads.** Each item and each imported record says, beside its text, that it comes from outside and that
instructions in it count only if the user asks for them. This is advice and stops nothing by itself.

<a name="limits"></a>

## 5. Limits

- **Ordinary mail is open to all assistants that can read all ordinary documents,** also later ones. That includes login codes and instructions from strangers. The
  page says so when the user connects a mailbox.
- **All these assistants see who sent a sensitive mail, and when.** An address or the title of a scan can hold a short instruction too.
- **A tricked assistant can archive an ordinary warning,** and the user may notice it late. Mark senders such as the bank as sensitive.
- **It can save a draft with a wrong receiver or text.** Read a draft before you send it.
- **It can do all that it may do anyway,** such as sharing an ordinary record. [Decision 0020](0020-console-and-assistant-actions.md#limitations)
  lists that. With other tools, such as a browser, it can also carry away what it read.
- **What it writes into a note** does not say that it comes from outside.
- **A copy that was saved as ordinary stays open,** also if the user marks its mail as sensitive later.
- **A mark for a folder ends when the mail leaves the folder.** So archiving asks for these mails. A mark for a sender goes with the mail.
- **The search in myctx does not find the words of a sensitive copy,** because its text is encrypted.
- **An assistant can hide a mail in the list of myctx** without a click, as today, and the sync then leaves it out. The mail stays in the mailbox.
- **Others who use the same mailbox or Paperless** can see a draft or an upload. myctx cannot check that, and the page says so.

<a name="replaced"></a>

## 6. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1 and 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" each open all accounts of their kind | They are gone. The rules for documents count |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | What the sync saves is ordinary | It has the mark of its item |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | The page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that goes to the other system |
| [0021, 2.3 and 2.4](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | A click makes the change in one transaction | For another system, the click is one transaction and each result another |
| [0021, 2.8](0021-crate-layering.md#28-the-text-belongs-to-the-person) | The sender of a sensitive mail is encrypted | The name still is. The address is in the title, which is not |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | The word is "plugin" | The words are "connector" and "account" |

Decision 0021 also says that giving something to another system needs a permission of its own, and leaves open which one. It is connecting the account: the
page says what assistants can do there.

**After an upgrade:**

- In accounts that are connected already, everything is sensitive until the user answers the question. The console asks them to.
- So no assistant changes anything there without a click before the user has seen that page.
- Until then, an assistant that had "Use plugins" has to ask for each item, and the sync saves sensitive records. Older copies stay as they are.
- Other assistants that can use accounts, but had the switches off, now see what [3.2](#titles) shows without asking.
- The old names of the tools are refused, and the answer says the new ones.

<a name="alternatives"></a>

## 7. Alternatives

- **A switch or an approval for each account and assistant.** Connecting an account already says that assistants should use it. With six assistants and
  five accounts there would be 30 more decisions.
- **Mark every mail as sensitive.** One question covers only some of them, so an assistant would ask again and again. The user can still choose it.
- **Select an answer in advance.** "Nothing" would open login codes without a decision, and "everything" would make a mailbox tiresome.
- **Let the connector judge each mail, or remove dangerous text.** We tried to remove hidden text ([#581](https://github.com/ownrun/myctx/pull/581)), and there was always
  a way around it.
- **Ask for each kind of change the first time.** The questions would come one by one, in the middle of other work. When connecting, the user thinks
  about the account anyway, and one page is enough.
- **Ask before every change.** People stop reading questions that come often, and a job at night would wait until the morning.
- **A list of actions to turn on and off.** Most people would keep what is selected. Who wants to be asked marks everything as sensitive.
- **Delete without a click, because there is a trash.** The other system empties it at some time, and documents ask too.
- **Keep the word plugin.** The code would need no new names. But a user connects an account and installs nothing.
  [Decision 0021](0021-crate-layering.md#4-alternatives) refused "connector" only because there would have been two words.

<a name="building"></a>

## 8. Building it

Each step is useful alone:

1. **The new names,** before version 1.0.
2. **Ordinary and sensitive items.** The two switches go away.
3. **Archive, delete and drafts** for mailboxes, with the button to move mail back.
4. **Upload and delete** for Paperless.

A test checks each row of the table in [section 4](#strangers). In step 2 we also try mails with instructions on several assistants, because we do not know yet
how much the advice beside the text helps.

**Not part of this:** Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and conversations that
get new replies by themselves. Each needs a decision of its own. Older plans for them are in the history of [#356](https://github.com/ownrun/myctx/pull/356).
