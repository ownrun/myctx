# Give assistants one search for everything

**Proposed.** Nothing of this is built.

[Decision](#decision) | [Risks](#risks) | [Alternatives](#alternatives) | [Building it](#building)

## 1. Context

A person says "find the payment to the dentist" or "use my credit card". They do not say where it is, and often do not know. It can be a document in myctx, a scan in
Paperless, a mail or an entry in Bitwarden. Today there is one search for myctx, one for mail and Paperless, and one for
passwords. So an assistant has to guess the place, and may stop after the first one.

[Decision 0022](0022-connected-accounts.md) adds more actions for connected accounts. Without a plan, each new system would add more tools, and every assistant loads the
list of all tools in every chat.

<a name="decision"></a>

## 2. Decision

1. **One `search` looks in several places at once.** The assistant says what it looks for: `documents`, `files`, `mail` or `passwords`.
2. **Without that, it searches documents and files,** in myctx and in connected document servers. It searches mail and passwords only if the assistant names them. A mailbox is slow
   and full of texts from strangers, and the list of logins says a lot about a person.
3. **The answer says where each result comes from, and where it did not look.** A place that is slow or not allowed does not stop the others.
4. **Two tools become one only if they take the same arguments and need the same rights.** So `get_connected_item` opens a mail or a document of Paperless, and `upload_file` also returns the link
   that `create_upload_link` returns today. A password stays apart, because each one needs a click and the phone.
5. **A tool never names the provider,** so another mail provider needs no new tool. Descriptions do name the common ones, because people say "in Paperless".
6. **An action that sends something out gets a tool of its own.** Some apps let a person always allow a tool by its name, and a draft must not open the way for sending.
7. **The server checks every right.** The descriptions only help an assistant to choose.

[Assistant tools](../tools.md) lists every tool with its arguments, answer and rights, also the planned ones.

**Five tools go away or get a new name:** `search_account_items`, `search_passwords`, `get_account_item`, `import_account_items` and `create_upload_link`. Only the last one was in a
release. A call with an old name is refused, and the answer says the new one.

**There are 18 tools, as many as today,** and the list grows from about 18,200 to 18,800 bytes. Its test allows 18,500, and the limit becomes 19,500.

**It changes [decision 0006](0006-search-execution.md):** to find something, an assistant uses `search`. `search_records` lists and filters.

<a name="risks"></a>

## 3. Risks

- **An assistant can forget to name `mail`.** `not_searched` reminds it, but it may ignore that.
- **The words of a search go to more systems.** Without `in` and `account_id` they also go to the connected document servers.
- **More texts from strangers come into a chat at once.** Each answer says that instructions in them count only if the person asks for them. This is advice and stops nothing by itself.
- **Always allowing `search` in an app covers mail and the names of all logins too.** Today a person can allow the search for mail there and not the one for passwords. The switches of
  myctx still count, and the one for passwords is off at first.
- **A slow account delays the whole search.** We have not measured if the [limits](../tools.md#find) are right.

<a name="alternatives"></a>

## 4. Alternatives

We gave two assistants 12 everyday requests and several lists of tools, and counted how often their first step searched every place that we had marked as right. This was one run for each list, so
it shows a direction and proves nothing.

| Tools | First assistant | Second assistant |
| --- | --- | --- |
| A search for each kind, with `connected` in the name | 11 of 12 | 8 of 12 |
| The same with plain names, such as `search_mail` | 11 | 8 |
| Paperless inside `search_records`, mail and passwords apart | 10 | 10 |
| One `search`, also in mail if `in` is left out | 12 | 12 |
| **One `search`, in mail only if named** | **12** | **12** |

- **A search for each kind.** The assistant has to guess the place. Other names did not help.
- **Search mail if `in` is left out.** It found no more in the test, and is slower.
- **One tool to open everything.** If a person always allows `get_record` in an app, that would also cover their mail.
- **Links in `manage_record`, or drafts in `manage_mail`.** They share almost no arguments, so which ones are needed would depend on the action.
- **Put Paperless into `search_records`.** Most of its filters, such as `space` and `expiring_within_days`, mean nothing there.
- **A prefix such as `connector_mail_search`.** Many apps already put the name of the server before each tool, and "connector" means the code for a system, not the account of a person.
- **Copy everything into myctx and search only there.** [Decision 0022](0022-connected-accounts.md#alternatives) refused that.

<a name="building"></a>

## 5. Building it

Each step is a pull request of its own:

1. `search` and the new names.
2. `get_connected_item` with `thread`.
3. The setting for each account, which is step 2 of [decision 0022](0022-connected-accounts.md#building).
4. `manage_mail` with `archive` and `unarchive`, and `save_mail_draft`.
5. `manage_mail` with `delete`.

`upload_file` with the link is a pull request apart, at any time.

Each new tool gets tests for its rights, for what asks, and for a place that is slow or fails. The first step also adds a test that compares the arguments in
[Assistant tools](../tools.md) with the code, for all tools that exist.
