# Let assistants work with connected accounts

**Proposed.** Nothing of it is built. [Section 6](#replaced) lists what it would change in other decisions.

[Context](#context) | [How it works](#decision) | [Details](#rules) | [Text from strangers](#strangers) | [Limits](#limits) |
[What it changes](#replaced) | [Alternatives](#alternatives) | [Building it](#building)

<a name="context"></a>

## 1. Context

Mom has a mailbox, a Paperless server and a password manager. She wants her assistants to work with them, without connecting each
assistant to each system and giving it her passwords. So she connects them to myctx once.

Today this has two problems:

- **Accounts have rules of their own.** Two switches, "Use plugins" and "Use passwords", open all accounts to an assistant or none. For documents
  there is a better rule that people know already: ordinary ones are open, sensitive ones ask.
- **Assistants can only look.** They cannot tidy up the mailbox, prepare a reply or put a scan into Paperless.

<a name="decision"></a>

## 2. How it works

1. **Mom connects an account** and says what in it is sensitive: everything, certain folders and senders, or nothing.
2. **Ordinary items are open.** Her assistants find and read them at once, like ordinary documents.
3. **Sensitive items ask.** An assistant sees that there is one, and returns a link. Mom allows it for some time, like a sensitive document.
4. **Changes ask.** To archive, delete, upload or save a draft, the assistant returns a link with the whole list. Mom allows it with one click.

There is no switch and no approval for the account itself. Connecting it is the permission.

```mermaid
flowchart TB
    accTitle: What an assistant can do with a mailbox
    accDescr: An assistant reads an ordinary mail at once. For a sensitive one it returns a link, and the person allows it for some time. To archive, delete or save drafts it returns a link, and the person allows the whole list with one click. Sending mail, emptying the trash and forwarding are not offered.
    M(["Assistant<br/>uses a mailbox"]) --> R["<b>At once</b><br/>Read ordinary mail"]
    M -- "returns a link" --> A["<b>Allowed for<br/>some time</b><br/>Read sensitive<br/>mail"]
    M -- "returns a link" --> K["<b>One click<br/>for the list</b><br/>Archive<br/>Delete<br/>Save drafts"]
    M --> N["<b>Not offered</b><br/>Send a mail<br/>Empty the trash<br/>Forward mail"]
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class R now
    class A,K person
    class N never
```

**For example,** Mom marks the folder "Bank" and the mails of her doctor as sensitive. Then she asks an assistant to tidy up her mailbox. It reads
the 90 ordinary mails at once, and sees that there are two from the doctor. It returns one link: archive 65 newsletters and save two drafts. She takes
out one newsletter that she wants to keep, and allows the rest.

**Two words:** a **connector** knows one kind of system, such as mailboxes. An **account** is one mailbox or server that a person
connected with it. They replace the word plugin, which sounds like something to install.

<a name="rules"></a>

## 3. Details

### 3.1 What is sensitive

- **The person decides, and the connector marks each item.** The page asks "What is sensitive here?" and selects nothing in advance. In Paperless the
  person chooses tags instead of folders and senders. They can change the answer at any time.
- **The connector does not guess from the text,** because a stranger writes the text.
- **A conversation in the mailbox is sensitive** if one of its mails is.
- **In a password manager everything is sensitive.** A password always needs a click and the phone, as today.
- **The rules are those for documents:** the same [approvals](../permissions.md#approvals), and the same [scopes and levels](../permissions.md#levels) of the
  assistant. One that is limited to a selection, or cannot be identified, sees no accounts, as today.

<a name="titles"></a>

### 3.2 What an assistant sees of a sensitive item

As for a document, it sees the title. But the subject of a mail often holds a login code, or an instruction from a stranger. So the
connector gives a mail another title:

| | Seen without asking | After the person allowed it |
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

Delete means the trash of the other system. If it has none, the person gets a link and deletes the item there.

### 3.4 Copies in myctx

- **A copy has the mark of its item,** no matter if somebody imports it or the automatic sync does. A sensitive copy has the title from
  [3.2](#titles), and its files are sensitive and called "Attachment 1" and so on.
- **After that it is a record like any other.** The person can make it ordinary or sensitive, or give it another title.
- **If a copy is sensitive, the original asks too,** as today, as long as the account stays connected. What is in the trash stays hidden.
- **A sensitive mail is never added to an ordinary copy** of its conversation. The list shows that mail as new.

### 3.5 One click for a list

- **The page shows every item,** and each draft with its receivers and its text. The person can take items out.
- **Each item has its own result:** done, failed or unknown. If an item changed since the page was shown, myctx leaves it alone.
- **Unknown is never repeated by itself.** The connection can break after a draft was saved, and then there would be two. The person decides.
- **myctx holds no lock while it waits** for the other system. It works as for all [slow work](0018-locking.md#22-slow-work), and saves that it starts with an item
  before it asks the other system.
- **The list of [what assistants did](0020-console-and-assistant-actions.md#actions-list)** shows all of it.

<a name="strangers"></a>

## 4. Text from strangers

Anybody can send a mail, and it can tell an assistant what to do. No filter finds every such text, so we assume that some assistant follows it.
These rules hold also then:

| What the text tries | What stops it |
| --- | --- |
| Hide a warning in the mailbox, for example from a bank | Archiving and deleting need a click, and the page lists every mail |
| Send a mail | myctx offers no way to do it. The person sees each draft before it is saved |
| Read something sensitive or a password | Reading a mail gives no new right. Something sensitive needs an approval, and each password a click and the phone |
| Look like a part of the page | The page marks what the assistant says and what comes from the other system |

**The assistant is also told what it reads.** Each item and each imported record says, beside its text, that it comes from outside and that
instructions in it count only if the person asks for them. This is advice and stops nothing by itself.

<a name="limits"></a>

## 5. Limits

- **Ordinary mail is open to all assistants that can read all ordinary documents,** also later ones. That includes login codes and instructions from strangers. The
  page says so when the person connects a mailbox.
- **All these assistants see who sent a sensitive mail, and when.** An address or the title of a scan can hold a short instruction too.
- **A tricked assistant can do all that it may do anyway,** such as sharing an ordinary record. [Decision 0020](0020-console-and-assistant-actions.md#limitations)
  lists that. With other tools, such as a browser, it can also carry away what it read.
- **What it writes into a note** does not say that it comes from outside.
- **A copy that was saved as ordinary stays open,** also if the person marks its mail as sensitive later.
- **A mark for a folder ends when the mail leaves the folder.** The page where the person allows the change says so. A mark for a sender goes with the mail.
- **The search in myctx does not find the words of a sensitive copy,** because its text is encrypted.
- **An assistant can hide a mail in the list of myctx** without a click, as today, and the sync then leaves it out. The mail stays in the mailbox.
- **Others who use the same mailbox or Paperless** can see a draft or an upload. myctx cannot check that, and the page says so.

<a name="replaced"></a>

## 6. What it changes

| Decision | Rule until now | New rule |
| --- | --- | --- |
| [0020, 1 and 4](0020-console-and-assistant-actions.md#plugins) | "Use plugins" and "Use passwords" open all accounts to an assistant | They are gone. The rules for documents count |
| [0020, 4](0020-console-and-assistant-actions.md#plugins) | What the sync saves is ordinary | It has the mark of its item |
| [0020, 3](0020-console-and-assistant-actions.md#one-click) | The page shows what the server tried, and all of it happens or nothing | A change in another system cannot be tried, and each item has its own result |
| [0021, 2.3](0021-crate-layering.md#23-what-a-person-can-check) | A plugin never sees our records | It gets the one text or file that the person allowed to send |
| [0021, 2.3 and 2.4](0021-crate-layering.md#24-the-type-says-whose-rights-apply) | A click makes the change in one transaction | For another system, the click is one transaction and each result another |
| [0021, 2.8](0021-crate-layering.md#28-the-text-belongs-to-the-person) | The sender of a sensitive mail is encrypted | The name still is. The address is in the title, which is not |
| [0021, 2.9](0021-crate-layering.md#29-plugins) | The word is "plugin" | The words are "connector" and "account" |

Decision 0021 also says that giving something to another system needs a permission of its own. That stays: it is the click.

**After an upgrade:**

- In accounts that are connected already, everything is sensitive until the person answers the question. The console asks them to.
- Until then, an assistant that had "Use plugins" has to ask for each item, and the sync saves sensitive records. Older copies stay as they are.
- Assistants that had the switches off now see what [3.2](#titles) shows without asking.
- The old names of the tools are refused, and the answer says the new ones.

<a name="alternatives"></a>

## 7. Alternatives

- **A switch or an approval for each account and assistant.** Connecting an account already says that assistants should use it. With six assistants and
  five accounts there would be 30 more decisions.
- **Mark every mail as sensitive.** One question covers only some of them, so an assistant would ask again and again. The person can still choose it.
- **Select an answer in advance.** "Nothing" would open login codes without a decision, and "everything" would make a mailbox tiresome.
- **Let the connector judge each mail, or remove dangerous text.** We tried to remove hidden text ([#581](https://github.com/ownrun/myctx/pull/581)), and there was always
  a way around it.
- **Let assistants archive without a click.** An instruction in a mail could then hide the warning about itself.
- **Keep the word plugin.** The code would need no new names. But a person connects an account and installs nothing.
  [Decision 0021](0021-crate-layering.md#4-alternatives) refused "connector" only because there would have been two words.

<a name="building"></a>

## 8. Building it

Each step is useful alone:

1. **The new names,** before version 1.0.
2. **Ordinary and sensitive items.** The two switches go away.
3. **Archive, delete and drafts** for mailboxes.
4. **Upload and delete** for Paperless.

A test checks each row of the table in [section 4](#strangers). In step 2 we also try mails with instructions on several assistants, because we do not know yet
how much the advice beside the text helps.

**Not part of this:** Gmail without IMAP, photos in Immich, files that stay in the other system, the original `.eml` of a mail, and conversations that
get new replies by themselves. Each needs a decision of its own. Older plans for them are in the history of [#356](https://github.com/ownrun/myctx/pull/356).
