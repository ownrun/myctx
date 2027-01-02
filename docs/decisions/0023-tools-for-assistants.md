# Give assistants one search, and say what is slow

**Accepted.** The [six steps](#building) are built. Before release, `manage_mail` with `delete` still needs the [assistant check](0022-connected-accounts.md#building).

[Decision](#decision) | [Risks](#risks) | [Alternatives](#alternatives) | [Building it](#building)

## 1. Context

A person says "find the payment to the dentist" and does not say where it is. It can be a document in myctx, a scan in Paperless or a mail. Before this decision there was one search for myctx, one for
mail and Paperless, and one for passwords. So an assistant had to guess the place, and could stop after the first one.

[Decision 0022](0022-connected-accounts.md) adds more actions for connected accounts. Every assistant loads the list of all tools in every chat, so the list has to stay short.

<a name="decision"></a>

## 2. Decision

1. **One `search` finds documents, files and mail.** It replaces `search_records` and `search_account_items`.
2. **It has a fast place and slow ones.** `myctx` is fast and the default. `connected_files`, such as Paperless, and `mail` are asked live. They are slow, so the assistant has to name them.
3. **The places depend on the person, the tools do not.** `orient` and each answer of `search` say what this person has connected, what is slow and what was not searched. An assistant that
   may [see no accounts](0022-connected-accounts.md#boundary) learns nothing about them there. The list of
   tools is the same for everybody, because [apps keep an old copy of it](#alternatives).
4. **Passwords stay apart.** `search_passwords` and `get_password` are tools of their own. An app that always allows `search` must not list all logins without asking.
5. **Two tools become one only if they ask the person in the same way and take the same kind of arguments.** So `get_connected_item` opens a mail or a document of Paperless, and `upload_file` also
   returns the link that `create_upload_link` returns today. Sending a mail will be a tool of its own. The exception is `manage_mail`: `delete` needs a click and `archive` does not. myctx asks for that click itself, as in
   `manage_record` today, so always allowing the tool in an app deletes nothing.
6. **A tool never names the provider,** so another mail provider needs no new tool. Descriptions do name the common ones, because people say "in Paperless".
7. **The server checks every right.** The descriptions only help an assistant to choose.

[Assistant tools](../tools.md) lists every tool with its arguments, answer and rights, also the planned ones.

**Five tools go away or get a new name:** `search_records`, `create_upload_link`, `search_account_items`, `get_account_item` and `import_account_items`. Only `create_upload_link` was in a release. A call with an
old name is refused, and the answer says the new one. With the new actions for mail there are 18 tools, as many as before.

**It changes [decision 0006](0006-search-execution.md),** where assistants used `search_records` to find something.

**The tool calls two services,** `myctx-search` and `myctx-connector-host`, and puts their groups beside each other. Nothing has to happen together
here, so no crate has to know both. [Contributing](../../CONTRIBUTING.md) allows that since then.

<a name="risks"></a>

## 3. Risks

- **An assistant can forget a slow place,** and say that there is nothing. `not_searched` reminds it, but it may ignore that.
- **Always allowing `search` in an app covers mail too.** Before, a person could always allow the search in myctx, and be asked for the one in mail. Instead, they can set the mailbox to
  [Ask or Deny](0022-connected-accounts.md#boundary). A setting of a single assistant still wins over that. So these settings are built first.
- **The words of a search go to each place that the assistant names,** such as the Paperless server of an employer.
- **More texts from strangers come into a chat at once.** The descriptions of the tools say that instructions in them count only if the person asks for them. This is advice and stops nothing by itself.
- **A draft can be there twice,** if the answer of `save_mail_draft` is lost and the assistant repeats the call.
- **We have not measured the slow places,** neither their time nor the size of an answer with many accounts.

<a name="alternatives"></a>

## 4. Alternatives

- **Show each person only the tools for what they connected.** [MCP allows](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) a list that depends on who signed in. But an app can keep an old copy until
  the person refreshes it by hand, as [a report about claude.ai](https://github.com/anthropics/claude-ai-mcp/issues/1450) shows. Then somebody who connects a mailbox does not get the tool.
- **A search for each kind.** The assistant has to guess the place, and there is one more tool for each kind.
- **Search the slow places always.** Each search would wait for them, and send its words to them.
- **Passwords in `search`.** One permission in an app would cover notes and the names of all logins.
- **`search_records` beside `search`.** An assistant would have to choose between two ways to find a document.
- **One tool to open everything.** If a person always allows `get_record` in an app, that would also cover their mail.
- **Links in `manage_record`, or drafts in `manage_mail`.** They share almost no arguments, so which ones are needed would depend on the action.
- **A prefix such as `connector_mail_search`.** Many apps already put the name of the server before each tool, and "connector" means the code for a system, not the account of a person.
- **Copy everything into myctx and search only there.** [Decision 0022](0022-connected-accounts.md#alternatives) refused that.

**A small test:** two assistants got these tools and 18 everyday requests, one run each. It shows only which tool they call first, and not if they find the right thing.

- With nothing connected, neither of them asked for a slow place.
- With a mailbox and Paperless connected, both named the right place if the request did, such as "in paperless". For open requests, such as the payment to the dentist, one named all places and the
  other only searched myctx.

So `not_searched` matters. When `search` was built, two assistants got its real description and ten requests, some with a first answer that has nothing useful in it. Both then searched mail and Paperless
in all three of these cases. When myctx already had the answer, neither of them did. This too was one run each, with made-up data.

<a name="building"></a>

## 5. Building it

Each step is a pull request of its own:

1. The setting for each account, which is step 2 of [decision 0022](0022-connected-accounts.md#building). This is built, and `manage_assistant` can ask for one account.
2. `search`, `search_in` in `orient`, and the new names. This is built.
3. `get_connected_item` with `thread`. This is built.
4. `manage_mail` with `archive` and `unarchive`. This is built.
5. `save_mail_draft`. This is built. Until `create_upload_link` goes away there are 19 tools.
6. `manage_mail` with `delete`.

Finding a card by its kind, and `upload_file` with the link, are pull requests apart, at any time.

Each of them also decides the limits, the errors and what a repeated call does, and adds that to [Assistant tools](../tools.md).

Each new tool gets tests for its rights, for what asks, and for a place that is slow or fails. A test compares the arguments in
[Assistant tools](../tools.md) with the code.
