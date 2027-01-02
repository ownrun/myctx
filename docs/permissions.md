# Permissions reference

This page lists who can do what in myctx today and where each rule is enforced. For everyday use, start with [sharing and access](sharing.md). [Decision 0001](decisions/0001-access-model.md) explains why the rules live in PostgreSQL.

The words used here:

- The **console** is the web page a person signs in to.
- An **assistant** is any other program that connects for a person. Other pages also call it an agent or a client.
- A **scope** is a permission on an assistant's token.
- A **circle** is a group of people. A document or file lives in one **space**: a person's own space or one circle, its home circle. It can be shared with more circles.
- A **record** is a document or a file. A **sensitive** record is one that an assistant can find, but not open without asking.
- A **connected account** is a mailbox, Paperless server or password manager that a person connected.

<a name="the-whole-path"></a>

## 1. The whole path

```mermaid
flowchart TB
    accTitle: From a request to a returned row
    accDescr: The server checks the sign-in, finds the person and starts a transaction. PostgreSQL then checks the table grant, the scope, the assistant limits and the person's role. If any check fails, the row stays hidden or the request is refused.
    Q["Browser or assistant"] --> SRV
    subgraph SRV["Server: who is asking?"]
        direction LR
        S1["1. Valid session<br/>or token"] --> S2["2. Linked to an<br/>enabled account"] --> S3["3. Transaction set to this<br/>person, scopes, assistant"]
    end
    subgraph PG["PostgreSQL: what can they reach?"]
        direction LR
        P1["4. Role may use<br/>the table"] --> P2["5. Scope allows<br/>the action"] --> P3["6. Record is inside the<br/>assistant's limits"] --> P4["7. Person has the<br/>needed role"]
    end
    SRV --> PG
    PG --> R["Row returned<br/>or changed"]
```

This is the path for documents, files and circles. If any check fails, the request is refused or the row stays hidden. In step 2, a new account can be created if [registration](#how-a-person-is-recognized) allows it.

The server decides **who** is asking. For documents, files, circles and connected mailboxes and Paperless servers, PostgreSQL decides **what** that person and assistant can reach. It trusts the person, scopes and assistant that the server sets for the transaction. Sessions and sign-ins work differently: [the server filters them](#tables-without-row-rules).

Opening a hidden record and a missing one give the same `NOT_FOUND` answer. Someone who can find a record but not open it learns that they may ask, or that the scope is missing.

### 1.1 Other ways in

| Way in | What identifies the caller | Rules |
| --- | --- | --- |
| Download by a program, or an upload link | The token in it | [File links](#file-links) |
| Connected mailboxes and Paperless servers | Being the person who connected it, checked by row rules | [Connected accounts](#mail-and-paperless-sources) |
| Sessions and sign-ins | A session or token. The server then filters the rows, without row rules | [Tables without row rules](#tables-without-row-rules) |
| Work in the background | Nobody: the server picks the person | [Work without a request](#work-without-a-request) |
| Operator commands | A database login or an encryption key | [Operator commands](#operator-commands) |
| Sign-in pages, invite pages, console files, health checks, provider metadata | Nothing. They return no personal data, except that an invite page shows the invited person's name | [Signing in](#signing-in) |
| Sign-out message from the provider | The provider's signature | [When access ends](#when-access-ends) |

### 1.2 Where a rule can live

The **Enforced by** columns use these words:

| Word | Meaning | If the server code has a bug |
| --- | --- | --- |
| Row rule | A PostgreSQL row-level security policy on the table | Still applies |
| Grant | The database role has no right to the table, schema or function | Still applies |
| Trigger | PostgreSQL code that runs on every write to the table | Still applies |
| Function | A PostgreSQL function that runs with the owner's rights and does its own checks | Still applies inside that function |
| Server | Only the Rust server checks it | **The rule is lost** |

"Still applies" assumes that the server sets the right person, scopes and assistant. For some functions, mostly for sign-ins and links, the server names the person in the call. These functions still check the request, but cannot notice if the server names the wrong person.

[The last section](#checked-only-by-the-server) collects the rules marked **Server**.

<a name="how-a-person-is-recognized"></a>

## 2. How a person is recognized

A person is one row in `context.users`. Each way they sign in is a row in `mcp.user_identities`, holding the provider's address (issuer) and the provider's ID for that person (subject). myctx matches both exactly. It never finds an account by email address or username.

The default registration mode is `invite_only`. The picture leaves out two things:

- In `group` mode, everyone must be in an allowed group. That includes known people and people with an invite.
- An invite also works in the `group` and `anyone` modes.

```mermaid
flowchart TD
    accTitle: How a sign-in becomes a user
    accDescr: The server verifies the token and looks up the issuer and subject. A known identity must belong to an enabled account and the token or session must be newer than the last sign-out. An unknown identity needs open registration or an invite.
    T["Verified token or browser sign-in"] --> K{"Issuer and subject<br/>already linked?"}
    K -->|Yes| D{"Account enabled?"}
    D -->|No| X["Refused"]
    D -->|Yes| V{"Token or session newer than<br/>the last sign-out cutoff?"}
    V -->|No| X
    V -->|Yes| U["Known person"]
    K -->|No| M{"Registration mode"}
    M -->|invite_only| I{"Opened with a valid invite?"}
    I -->|No| X
    I -->|Yes| P["Identity linked to the invited account"]
    M -->|group| Q{"In an allowed group?"}
    Q -->|No| X
    Q -->|Yes| N["New account created"]
    M -->|anyone| N
    P --> U
    N --> U
```

<a name="signing-in"></a>

### 2.1 Signing in

| Rule | Enforced by |
| --- | --- |
| An access token must have a valid signature, issuer, audience and expiry. With `introspect` on, the provider must also report it active. | Server |
| A token must hold every configured `required_scopes`. | Server |
| In `group` mode, each access token must carry an allowed group. Browser sessions are checked again at a configured interval. | Server |
| A browser session must be unexpired, not revoked and still linked to an enabled account. | Server |
| Console changes need the session's CSRF value and must come from the server's own address (same origin). Only a sign-out while the groups have to be checked again does without the CSRF value, because the browser has none then. | Server |
| Linking or unlinking a sign-in and signing out everywhere need a recent sign-in. | Server |
| Without a token, a client can only connect and list tools, and only with `public_tool_list` on. | Server |

See the checks of [tokens](../crates/myctx-oidc/src/token.rs) and of [who uses them](../crates/myctx-identity/src/broker/access_token.rs), the [session checks](../crates/myctx-identity/src/broker/session.rs) and the [settings](../self-hosting/config.toml).

### 2.2 Accounts and sign-ins

| Action | Who | Enforced by |
| --- | --- | --- |
| Create an account automatically | The server, when the registration mode allows it | Function creates it. Server checks the mode and group |
| Create or rename an account | An operator | Grant |
| Create an invite, optionally with circles to join | An operator | Grant |
| Accept an invite | Anyone holding the link, within its issuer and email limits. They join the invite's circles with `write` | Function. Server checks the group |
| Link another sign-in | The person, from the console, or an operator | Function checks that it is free. Server checks who is asking |
| Unlink a sign-in | The person, except their last one. An operator, any | Function. Server checks who is asking |
| Disable, enable or merge accounts | An operator | Grant |
| Sign out everywhere | The person, from the console, or an operator | Function. Server checks for a recent sign-in |

An operator is someone with the [database owner login](#operator-commands). A verified email address held by one account blocks automatic registration of a second account and linking to another one. Accepting an invite skips this check.

<a name="when-access-ends"></a>

### 2.3 When access ends

| Event | Browser sessions | Assistant tokens | Download tokens and upload links |
| --- | --- | --- | --- |
| Sign out of one browser | That one ends | Keep working | Keep working |
| Sign out everywhere | All end | All earlier ones end | End |
| Account disabled | All end | All end | End |
| Provider signs the person out ([back-channel logout](../self-hosting/config.toml)) | Matching ones end | End when the provider names the person | Keep working until they expire |
| Token revoked at the provider | Not affected | Refused at once with `introspect` on. Otherwise works until it expires | Keep working until they expire |
| Removed from the allowed group (`group` mode) | End at the next group check | Work until they expire. New ones without the group are refused | Keep working until they expire |
| Sign-in unlinked | Those using it end | Refused in `invite_only` mode. In the other modes, the next use can create a new, empty account | Keep working until they expire |

- An assistant that can renew its token at the provider can connect again after **sign out everywhere**. Revoke it at the provider too.
- Every transaction on documents and files checks again that the account is enabled. A request that is already running when the person signs out can finish, and a link that it creates can work until it expires.
- Unused invites stay valid after **sign out everywhere**. Disabling the account ends them for good.
- Linking a sign-in or accepting an invite can finish if it started before **sign out everywhere**.

### 2.4 Merging accounts

An operator can merge one account into another. Sign-ins, documents, files, connected accounts, shares and circle memberships move over, and so does what is in the trash. Where both accounts had access, the stronger role and the earlier start date win. Where only the old account had access, the new account keeps its role and start date. A connected account of the old account that was set to [Allow](#use-connected-accounts) is set to Ask afterwards, so that the assistants of the new account cannot use it without asking. The old account is disabled and its sessions and invites end.

Assistant tokens issued before the merge work on the new account. An assistant of the old account keeps its level, its selection, the settings that the person chose for it on single connected accounts, and a pause after many denials. Where the new account is stricter, that counts: if it limits new assistants, this one has a selection too. For the connected accounts that the new account had already and that are set to Allow, it has to ask. If the new account knew the assistant before, the lower level counts, and it has a selection if one of the accounts limited it. If both did, it can reach what either of them selected. Approvals and open questions do not move. An assistant that connects for the first time after the merge gets the limits of the new account for new assistants. Tokens from before the last **sign out everywhere** on either account stay refused. So do those that disabling the old account had ended.

<a name="database-roles"></a>

## 3. Database roles

People are not database roles. Each person is a row in `context.users`, and the server passes that person's ID to PostgreSQL with every request. Adding a person never creates a role.

There are three roles. The PostgreSQL administrator creates them once, with [`setup.sql`](../crates/myctx-schema/sql/setup.sql). None of them can create another role. Both logins are required. Operators choose how to authenticate them and where to run the commands. Each command checks both the login (`session_user`) and the active role (`current_user`).

```mermaid
flowchart TD
    accTitle: How the database is set up
    accDescr: The administrator postgres creates the three roles and hands the database to myctx_owner. The role myctx_owner then creates the tables, row rules and grants. The running server uses myctx_runtime.
    A["postgres<br/>administrator"] -->|"1. creates three roles once,<br/>hands over the database"| O["myctx_owner<br/>database owner"]
    O -->|"2. migrations"| T["Tables, functions<br/>and row rules"]
    O -->|"3. grants"| R["myctx_runtime, myctx_request<br/>may use only what they need"]
    R -->|"4. every request"| P["Row rules compare the person's ID<br/>with owners, shares and circles"]
```

### 3.1 Which role a request uses

The server and worker log in as `myctx_runtime`. It can look up a browser session or claim a job before it knows whose records it needs.

For work on behalf of a person, [one statement](../crates/myctx-database/src/db.rs) checks that the account is enabled, switches to `myctx_request` and sets the person's UUID (`myctx.user_id`) and scopes (`myctx.scopes`). PostgreSQL uses these to check each row. The role and settings last only for the transaction. The pool also resets the connection before it is used again.

The two roles keep mistakes local. A query as `myctx_runtime` cannot read `context.records` directly. A query as `myctx_request` cannot read `mcp.web_sessions`, even for someone with full console access.

```mermaid
flowchart LR
    accTitle: Database roles
    accDescr: The server and worker log in as myctx_runtime. For work on behalf of a person they switch to myctx_request for one transaction. The owner role myctx_owner is used for migrations and maintenance.
    M["myctx_runtime<br/>server and worker"] -->|"work for a person"| U["myctx_request"]
    U --> N["Schema context:<br/>documents, files, circles,<br/>sharing, approvals"]
    U --> I["Schema ingest:<br/>connected accounts"]
    M --> S["Schema mcp:<br/>sign-ins, sessions"]
    O["myctx_owner<br/>owner login"] -->|"migrations and operator commands"| D["Everything, without row rules"]
```

| Role | Can log in | Documents and files (`context`) | Connected accounts (`ingest`) | Sign-ins (`mcp`) |
| --- | --- | --- | --- | --- |
| `myctx_owner` | Yes, for operators | All rows | All rows | All rows |
| `myctx_runtime` | Yes, server and worker | No direct data access. Maintenance functions can purge overdue items and list stored addresses | Only functions that say which connected accounts to sync and whose they are, reserve one for a sync, and set when its next sync is due | Session and upload rows for everyone. Maintenance state through functions only |
| `myctx_request` | No | Rows the row rules allow | Rows the row rules allow | No |

- `myctx_owner` owns the tables. It bypasses row rules except on `context.preview_passages`, where an explicit policy allows all rows. The same applies inside its functions with owner rights. Those functions must check access themselves.
- Documents and files need different scopes. [A test](../crates/myctx-schema/sql/rules/01_access.tests/notes_only.sql) checks every table and function for what a token without file scopes gets.
- `myctx_request` can change only the space, the import key and the archive date of a record directly. Everything else goes through functions that check the caller, the revision and the archive state, and write the version and the log.
- No server role can delete a document, a file or a version for good. [The trash](#trash) says how that works. Circles can only be archived.
- A transaction without a person or without scopes finds no documents, files, circles or connected accounts and cannot write. A few helper functions still answer, for example whether a username exists.
- A transaction with scopes must also have an assistant ID, the console scope or the label for [background work](#73-work-without-a-request). Otherwise PostgreSQL stops it with an error when it reads or changes a record or connected account. Registering an assistant at sign-in is the exception, because that creates its ID.
- At startup the server and worker require both the login and the active role to be `myctx_runtime`. They also [try](../crates/myctx-database/src/self_check.rs) to read and write as `myctx_request` without a person.
- Startup and `myctx db check` [check the database roles and rights](../crates/myctx-schema/sql/check.sql). The server login must be able to switch to `myctx_request` but must have neither its rights by default nor permission to grant it.

Anyone who has the `myctx_runtime` password can act as any enabled person and read all their documents, file records and connected accounts, including sensitive ones. Sensitive texts and the logins of connected accounts are [encrypted](operations/secrets.md#what-is-encrypted), so they also need the main key to read those. The database owner can read everything else too. Protect both passwords like the data itself.

<a name="tables-without-row-rules"></a>

### 3.2 Tables without row rules

A server role that can reach these tables sees everyone's rows. The server filters them by person.

| Tables | Reachable by |
| --- | --- |
| Browser sessions, sign-ins in progress, used logout tokens and upload sessions (`mcp`) | `myctx_runtime` |
| Linked identities, invites, corrections to the approval log and the key that ties an approval to a token (`mcp`) | `myctx_runtime`: read only. Changes go through functions |
| Sign-in log (`mcp.auth_audit_log`) | `myctx_runtime`: read and add only |
| List of accounts, including disabled ones (`mcp.users_ro`) | `myctx_runtime`: read only |
| Applied migrations (`public._sqlx_migrations`) | `myctx_runtime`: read version, checksum and result only |
| Accounts (`context.users`) | No server role. Functions and views only |

File links, setup links, quotas, enrolment, both indexing queues and the claims of syncs have no grants at all. The server reaches them only through functions.

See the [role definitions](../crates/myctx-schema/sql/setup.sql) and the [rules](../crates/myctx-schema/sql/rules/) for the exact grants and policies.

<a name="documents-circles-and-sharing"></a>
<a name="4-documents-circles-and-sharing"></a>

## 4. Documents, files, circles and sharing

Documents and files follow the same rules. Below, a **record** is either of them.

<a name="41-the-role-on-a-document"></a>

### 4.1 The role on a record

Roles are `read`, `write` and `owner`. Each includes the one before.

```mermaid
flowchart TD
    accTitle: Working out a person's role on a document or file
    accDescr: A direct share gives its own role. Each active circle gives the lower of the person's circle role and the record's link level. The strongest result wins. A record in the trash, or outside the limits of an assistant, gives no access.
    D["Direct share:<br/>its role"] --> MAX
    C1["Circle 1, if active:<br/>lower of circle role and link level"] --> MAX
    C2["Circle 2, if active:<br/>lower of circle role and link level"] --> MAX
    MAX["Strongest one wins"] --> A{"In the trash, or<br/>assistant limited to<br/>other records?"}
    A -->|Yes| Z["No access"]
    A -->|No| R["Role: none, read, write or owner"]
```

- A circle link is `read` or `write`, so circle access alone never makes anyone an owner. [Joint ownership](sharing.md#joint-ownership) adds the circle's owners as direct owners instead. They stay owners after they leave the circle.
- Being the creator gives nothing by itself. The creator is added as a direct owner when the record is created.
- The space a record lives in gives no access by itself. It decides where `external_key` applies and whether the record can be indexed for semantic search. Creating a record in a circle or moving it there also links it to that circle.
- **Attaching a file to a document gives nobody access to the file.** Each of the two has its own shares.

One function answers this for a single record, `context.my_record_access`. Lists and search use a second copy of the same rules, `context.my_records`, which works on all records at once. A change to one must be made in both. [A test](../crates/myctx-schema/sql/rules/01_access.tests/layers.sql) compares them.

<a name="find-and-read"></a>

### 4.2 Find, read and edit

Every rule about a record belongs to one of these layers. A person in the console has all three, as far as their role goes. An assistant can have fewer.

| Layer | What it opens | Rule in the database |
| --- | --- | --- |
| **Find** | Title or filename, tags, dates, prefix, space, whether it is sensitive, who has access, links and their notes, which document a file is attached to | `my_record_access` is at least 1 |
| **Read** | The text of a document, the contents, type, size and description of a file, versions, history, search in the text | `may_read` |
| **Edit** | Changing it | `may_change`. With an approval, `may_edit` |

**An assistant can only find a sensitive record.** To read or change it, it needs [an approval](#approvals). What its token and your settings add up to for ordinary records is under [levels](#levels).

<a name="documents"></a>
<a name="42-documents"></a>

### 4.3 What people and assistants can do

The **Assistant needs** column is about ordinary records. **Edit** there means the [level](#levels) Edit, which also needs `context:write` for documents and `vault:write` for files.

| Action | Role needed | Assistant needs | Enforced by |
| --- | --- | --- | --- |
| Find, see who has access | `read` | Find. Shares and circle links also need `context:read` | Row rule |
| Read, search in the text | `read` | Read | Row rule |
| Create in your own space | Any enabled person | Edit | Function |
| Create in a circle | Circle `write`, active circle | Edit | Function |
| Change the text, title, tags, dates or prefix. The text of a file is its description | `write` | Edit, or an approval to edit | Function |
| Replace a file | `write` | Edit, or an approval to edit | Function |
| List and open earlier versions | `read`, [from the start of your access](#48-history) | Read, or an approval | Row rule. Function with an approval |
| Restore an earlier version | `write` | Edit, or an approval to edit | Function |
| Archive or restore | `owner` | Edit, also for a sensitive one | Row rule and trigger |
| Move to another space | `owner`, plus `write` in the target circle | Edit and `sharing:write`. For a sensitive one, or if it adds an owner, it [asks for that](#requests) | Row rule and trigger |
| Make it sensitive | `owner` | Edit | Function |
| Make it ordinary again | `owner` | It [asks for that](#requests) | Function |
| Create or upload it as sensitive | As for an ordinary one | Edit | Function |
| [Delete, and restore from the trash](#trash) | `owner` | Delete with a [click](#requests) of the person. Restoring only in the console | Function |
| See or use an `external_key` you set | `read` to see, `write` to save | Find to see, Edit to save | Row rule. Saving by function |
| Set or remove your own `external_key` | `write` | Edit, or an approval to edit | Function |
| Set a key reserved for mail or Paperless imports, or remove it | Owner of that connected account to set, `write` to remove | Edit, or an approval to edit | Function, row rule and trigger |
| Change an earlier version | Nobody | - | No right in the database |

The console refuses a change if the record changed since the page showed it. That counts for the text, a replacement, an earlier version, moving, archiving, restoring, the sensitive mark and deleting, and for each file that you tick. Then nothing changes. Archiving several documents in the list skips this check. An assistant has to name the revision that it read to save by `id`, to replace a file and to go back to a version. It moves, archives, restores and marks records as they are at that moment, and so does saving again under your own `external_key`. If you allow a change that it asked for, it has to be as the page showed it to you.

Only documents can have an `external_key`. Other people do not see one you set. In a circle there is one exception: if a member saves under the same key and can read your document, the save is refused and the answer names your document. While the document is archived, and after it has left the space, the key stays taken: a save under it is refused and names the document, if you can still find it. The same counts for the key of another member of the circle and for the key of an import. Set the key again by `id` to use it in the new space. Deleting the document frees the key. Keys from mail and Paperless imports are different: everyone who can find the document sees them, and anyone with `write` can remove them. An assistant needs an approval for that if the document is sensitive. See [document keys](decisions/0008-document-keys.md).

Anyone who can edit an ordinary document can also change `search_aliases`, the extra words a document is found by. That leaves no version and no audit entry. A sensitive record cannot have them.

Everyone who can find a record sees all its direct members and the names of all circles it is linked to, including circles they are not in. A limited assistant sees only its selected circles.

<a name="43-sharing-a-document"></a>

### 4.4 Sharing a document or file

These rules are the same for documents and files. An assistant needs `sharing:write` and the level Edit, and [asks for some of these changes](#requests).

| Action | Role needed | Enforced by |
| --- | --- | --- |
| Share with a person | `owner` | Row rule |
| Change or remove a person who is not an owner | `owner` | Row rule |
| Change or remove another owner | Nobody | Row rule and trigger |
| Leave: remove your own direct share | Yourself. An owner only if another owner remains | Row rule and trigger |
| Step down as owner | Yourself, if another owner remains | Row rule and trigger |
| Link to a circle | `owner`, plus circle `write` | Row rule |
| Change a circle link | `owner` | Row rule |
| Remove a circle link | `owner`, or owner of that active circle | Row rule |

The other person is not asked to accept a share or a circle invitation. The server refuses to share with a disabled account. An owner can make someone else an owner. After that, only the new owner can step down. No operator command removes an owner.

What happens automatically, by trigger:

- **Moving** removes the link to the old circle and adds a `write` link to the new one. If the record was already linked to the new circle, that link keeps its level. Other shares stay, so moving a record to a personal space does not make it private.
- **Unlinking** a record from its home circle moves it to another linked circle, or to an owner's personal space.
- **An owner who leaves or steps down** does not keep the record in their personal space. It moves to the personal space of an owner who is left, first the one who made the record.
- **A member leaving or being removed** unlinks every document and file in that circle that has no direct owner among the remaining members.
- **Creating** a record in a circle shares it with that circle. This does not need `sharing:write`.
- **Joint ownership** makes the circle's current owners direct owners when a `write` link is added to a circle with joint ownership.

Nothing is shared together with something else. When you share, move or archive a document with files, the console offers to do the same with its files, one by one or all. Archiving several documents in the list does not. An assistant names each document and file that should change. `manage_record_access` returns the attached files that the call did not name: after `share` and `move` those that the others cannot see, and after `unshare` those that they still can. It lists the first 100 and says how many more there are. A file in the archive is only in the list after `unshare`.

<a name="44-what-gives-more-people-access"></a>

### 4.5 What gives more people access

| Action | Who can do it | The console asks first |
| --- | --- | --- |
| Share with a person or link to a circle | Record owner | If the record is sensitive, or somebody becomes its owner |
| Move to a circle | Record owner | If the record is sensitive, or somebody becomes its owner |
| Create in a circle | Circle writer | No |
| Make a record ordinary | Record owner. People already had access, but now their assistants have it too | Yes |
| Raise a person's role or a circle link's level | Record owner | If somebody becomes an owner |
| Invite someone to a circle | Circle owner | If they become an owner, or any record in the circle is sensitive, in use or archived |
| Raise a member's role | Circle owner | If they become an owner |
| Turn joint ownership on | Circle owner | Yes |
| Restore an archived circle | Circle owner | If any record in the circle is sensitive, in use or archived |
| Accept an invite that includes circles | The invited person | No |
| Assign an owner or merge accounts | An operator | No |

The server decides when to ask. For a circle, the owner is always told if there is a sensitive record. The question names those that the owner can find after the change, but no others.

An assistant cannot confirm this. Triggers refuse it: sharing or moving a sensitive record, and inviting to a circle that holds one or restoring it. The same goes for a new owner of any record or circle that exists, and for joint ownership. A function refuses to make a sensitive record ordinary. The assistant gets a link instead, where the person can [allow that change](#requests).

<a name="45-circles"></a>

### 4.6 Circles

| Action | Role needed | Assistant needs | Enforced by |
| --- | --- | --- | --- |
| See a circle and its members | Any member, also when archived | `context:read` | Row rule |
| Create | Any enabled person | Edit and `context:write` | Row rule |
| Archive or restore | Circle `owner` | `sharing:write`, `context:write` and `vault:write`, and the level [Edit](#levels) | Row rule |
| Change settings | Circle `owner`, active circle | The same, and a [click](#requests) of the person to turn joint ownership on | Row rule and trigger. Active circle by server |
| Invite or change a role | Circle `owner`, active circle | The same, and a [click](#requests) of the person for a new owner, or to invite if the circle holds something sensitive | Row rule and trigger. For a new role in an archived circle, server |
| Remove a member | Circle `owner`, active circle | The same, and a [click](#requests) of the person | Row rule and trigger |
| Change or remove another owner | Nobody | - | Row rule and trigger |
| Step down as owner | Yourself, if another owner remains, active circle | `sharing:write`, `context:write` and `vault:write`, the level [Edit](#levels) and a [click](#requests) of the person | Row rule and trigger |
| Leave, also when archived | Any member, except the last owner | `sharing:write`, the level Edit and a [click](#requests) of the person | Row rule and trigger |
| Rename or delete | Nobody | - | Trigger and grant |

To manage a circle, an assistant needs the write scopes of documents and files, because someone who joins a circle can open all its documents and files.

Archiving a circle suspends the access it gives. Restoring brings it back.

The last owner of a record or circle cannot leave. Disabled accounts still count as owners, so an operator may have to [assign a new owner](operations.md#manage-people-and-sessions).

<a name="archived-documents"></a>
<a name="46-archived-documents"></a>

### 4.7 Archived documents and files

Archiving does not take away access. Everyone with `read` can still open the record. Someone who gets access later can open it too, so restoring a record opens it for nobody new. Approvals go on, and an assistant can ask for a new one to read.

| Refused while archived | Enforced by |
| --- | --- |
| Changing the text, title, tags, dates, prefix or import key, replacing a file, restoring a version | Function |
| Adding, changing or removing a link that starts from it, also detaching a file from the document | Trigger |
| Attaching a file to the document, or attaching an archived file | Trigger |
| Moving it, sharing it with a new person or circle | Server |

These still work: changing or ending the shares that are there, making it sensitive or ordinary, and deleting it. A record in use can link to an archived one and remove that link, and an archived file can be detached from a document in use.

[The list of actions](actions.md#archived-and-deleted) says where archived and deleted records appear.

Archiving a document leaves its files active. On the page of the document, the console offers to archive them too. An assistant can name them in the same call.

<a name="links-between-documents"></a>
<a name="47-links-between-documents"></a>

### 4.8 Links and attached files

A link gives no access to the record at its other end. You see a link only if you can find both records. The note on it is as visible as the link.

Adding, changing or removing a link needs the right to edit the record it starts from, also by an approval, and to find the other one. A file is attached by a link from the document to the file. For that, an assistant also needs `vault:write`. Row rules enforce this.

If a document has files that you cannot find, it does not say so. The console and `manage_record_access` tell the person who shares it.

<a name="48-history"></a>

### 4.9 History

A person sees the version that was current when they got access, and every later one. This applies to every role, so an owner added later does not see older versions either. Row rules enforce it.

[What new members can see](sharing.md#what-new-members-can-see) explains when access starts. Removing a share and adding it again restarts its date.

A version keeps the title, text, tags and dates, and for a file also the contents. The text of a file is its description. Every saved change of one of these makes a version, for documents and files. An old text stays readable there until an owner deletes that version. Sharing, moving, another prefix or key, archiving and the sensitive mark make no version. Earlier versions of files that v0.2.0 or an older release saved have no tags and dates.

<a name="trash"></a>

### 4.10 Trash

Only owners can delete, and only what they can see. An assistant can ask for it, and then the person allows it with a [click](#requests). Everything else about the trash is only in the console. A function checks all of this.

| Rule | Enforced by |
| --- | --- |
| Nobody can find or open a deleted record. Its owners see it on the **Trash** page and can restore it until its days are over. | Row rule and function |
| Nobody restores or opens it after that, also if it is still in the database. | Function |
| Only somebody who can restore it learns before who can open it then. The names are those on its access list. For a circle that they are not in, it names the circle and not its members. | Function and row rule |
| Its approvals and open upload and download links end at once. Restoring does not bring them back. | Function and trigger |
| An earlier version can be deleted alone. The current one cannot. | Function |
| **Delete now** is refused if somebody restored it and deleted it again after you opened the page. | Function |
| **Delete now** is refused if another owner can restore it too. Then it stays until its days are over. | Function |
| How many days it stays is fixed when it is deleted. | Function. The number comes from the server's settings |
| The runtime login can purge overdue records through a checked function, including after **Delete now**. The [worker](operations.md#daily-clean-up) does this daily. | Function |
| Afterwards one log entry stays, with the title, for the people who were its owners. | Row rule |

Deleting a document does not delete its files. The console offers that.

<a name="49-names-of-other-people"></a>

### 4.11 Names of other people

Anyone signed in with `context:read` can list the usernames of all enabled accounts, so that they can share with them. A limited assistant gets the same list. PostgreSQL checks the scope, and the server leaves out disabled accounts.

<a name="410-limits-on-size"></a>

### 4.12 Limits on size

An operator can limit how much each person and the whole server store. PostgreSQL enforces the limits by trigger, with numbers that the server passes in. What counts is who created the record, so other people's edits count against its creator. The [quota guide](operations/quotas.md) says what is counted.

<a name="files-and-secrets"></a>
<a name="5-files-and-secrets"></a>
<a name="51-ordinary-files"></a>
<a name="52-secret-files-and-fields"></a>
<a name="522-secret-fields-need-a-key"></a>

## 5. Sensitive records and approvals

A document or a file can be marked as sensitive. This changes nothing for people: everyone with a role on it can open it in the console, without a question. It changes what their assistants can do.

<a name="521-what-is-visible-without-an-approval"></a>

### 5.1 What an assistant sees without an approval

| Information | Shown |
| --- | --- |
| Everything of the layer [Find](#find-and-read): title or filename, tags, dates, prefix, who has access, links and their notes | Yes |
| That the text inside matches a search | No. A sensitive record matches only by title, tags and prefix |
| Text, description, contents, versions, history and the reasons for changes | No |

**Do not put a password or a code in a title, filename, tag, prefix or the note of a link.**

<a name="what-is-visible-without-an-approval"></a>

The text of a sensitive record is [encrypted in the database](operations/secrets.md#what-is-encrypted). So PostgreSQL cannot search in it, and people do not find it by its text either. A file is encrypted if [its store is](operations/storage.md). No model for semantic search gets its text or name.

The key gives no access. The server opens a text only after PostgreSQL allowed the read.

<a name="approvals"></a>
<a name="53-approvals"></a>

### 5.2 Approvals

```mermaid
sequenceDiagram
    accTitle: Reading a sensitive document with an approval
    accDescr: The assistant asks for a document. PostgreSQL records a question. The person chooses a level and a time in the console. The assistant reads the document. PostgreSQL checks everything again and records the read.
    participant A as Assistant
    participant M as myctx
    participant P as Person, in the console
    A->>M: create_approval_link(read_ids, reason)
    M-->>A: A link to the question
    P->>M: Read or edit, and for how long. Or deny
    A->>M: get_record
    M->>M: Check access and approval again, record the read
    M-->>A: The text
```

| Rule | Enforced by |
| --- | --- |
| An approval is for one person, one assistant and one record. It gives `read`, or `edit`, which includes reading. | Function |
| It gives no more than the person's role and the assistant's scopes. Reading a document needs `context:read` and a file `vault:read`. Editing also needs the write scope. | Function |
| It does not allow archiving, restoring, moving, sharing or deleting. | Row rule and function |
| It also works for a record that is not sensitive, when the assistant's [level](#levels) is lower. | Function |
| One question can name several records. The person answers for each one and only once, in the console. What they do not allow is denied. | Function |
| The person chooses the time: 10 minutes, one day, or until they end it. | Function |
| An app that [cannot be identified](#limits-set-by-the-person) gets 10 minutes at most, and only for the token that asked. | Function |
| After a denial the same assistant cannot ask about that record again for one day, not for an approval and not for a [change](#requests). The person can end all denials of an assistant at once. | Function |
| A question stays open for one day. The number of new ones per assistant is limited. | Function |
| Access, limits and approval are checked again at the answer and at each read or save. An answer cannot allow editing if the person or the assistant's sign-in may only read. | Function |
| Each read is recorded. A file is recorded once in 10 minutes, because a program loads it with many requests. | Function |

`read` is enough to approve reading. The record's owner is not asked, and cannot see or end another person's approvals. The owner can see [who opened it](#audit-logs) afterwards.

An approval covers the record, not one version. It also covers later versions, and the earlier ones that the person can see. The question shows the title that the record has when the person opens it.

| What ends an approval for good | What only pauses it |
| --- | --- |
| Its time is over | The account is disabled |
| The person ends it | |
| The person or assistant loses the last way to the record, also through an archived circle | |
| The person narrows the assistant's limits to exclude the record | |
| An ordinary record is made sensitive | |
| The record goes to the trash | |

Nothing starts a paused time again: one day stays one day.

<a name="requests"></a>

### Changes that the person allows once

Some changes matter so much that an assistant only starts them, and no approval covers them:

- **Something sensitive:** sharing or moving it, and making it ordinary. Also inviting to a circle that holds something sensitive, in use or archived, and restoring such a circle.
- **A new owner** of any record or circle that exists, also through [joint ownership](sharing.md#joint-ownership) by sharing or moving a record, and turning joint ownership on for a circle that exists. A record counts as new only until it is saved.
- **Losing something:** leaving a record or circle, stepping down as an owner, removing a member of a circle, and taking a record that the person does not own out of a circle.
- **Deleting** a record or an earlier version of it. It goes to the [trash](#trash).

An assistant can stop sharing something sensitive or raise an existing share from read to write at once. Access through a circle does not count as a direct share. An assistant that tries one of the changes above gets a link. The person sees there what would change and who gets or loses access, and allows it or not. Then the server makes the change as the person.

In the same way an assistant can ask for another level or other limits of its own, at every level, and for [one secret of a password manager](#use-passwords). For everything else about assistants, logs, sign-ins, the trash and the settings of connected accounts that only the person can change, it has only the addresses of the pages, and the person sees or does it there. `orient` gives them to every assistant, and `get_record` gives the one of the log of a sensitive record that the person owns. They say nothing about what is there.

| Rule | Enforced by |
| --- | --- |
| About a record or circle, an assistant can only ask for what its scopes, level and limits allow with an ordinary one. Below the level Edit, everything but editing is refused, not asked. | Function |
| An app that cannot be identified gets a link to the page in the console, and no request, for making a record ordinary and for other limits. The person makes the change there. | Function |
| The server tries the change first and undoes it. What cannot work is refused at once, without a question. Making a record ordinary is only checked, because trying it would decrypt the text. What an assistant may do and a secret of a password manager are not tried, and always get a link. | Server |
| Only the person answers, once, in the console. | Function |
| The change is made in the same transaction as the answer, except for [a secret](#use-passwords), which needs the phone too. It is made with the person's own rights. The people in it are those that the assistant named, also after somebody changes a username. | Row rules and triggers |
| It is made only if it would still do what the page showed. Otherwise the question stays open and the page has to be loaded again. | Server |
| A record that changed since the assistant asked, or that the person no longer owns, cannot be made ordinary or deleted any more. The request ends, and the assistant has to look at the record and ask again. | Function |
| After a denial the same assistant cannot ask for anything about that record or circle for one day, also not for an [approval](#approvals). Without a record or circle, that counts for the same kind of request, or for the same item of a password manager. After 5 denials within a day it cannot ask for anything for a day. The person can end this earlier. | Function |
| A question stays open for one day, or until the person changes what the assistant may do. The number of open links per assistant is limited, for changes and approvals together. | Function |
| Only the assistant that asked gets the result, with the ID of the request and for one day after the answer, also if its limits changed, but not for [a secret](#use-passwords). Its sign-in then needs `context:read` if the request is about documents or circles, `vault:read` if it is about files, and both if it names both. It names no record that the assistant cannot find now. For everybody else, and for every other ID, there is no such request. Asking for the result changes nothing, except that a secret can be read only once. | Function |
| An assistant limited to a selection can ask only for its own rights, and to make its records ordinary or delete them. To change what an assistant may do, it can name any circle or record and always gets a link, so it cannot find out what else there is. Only the page says that one does not exist. | Function. The link by server |
| If the server keeps deleted records for 0 days, there is no request to delete. The assistant gets a link to the record, and a request from before cannot be allowed. | Server |
| No request restores something from the trash or empties it, renames or forgets an assistant, or signs anybody out. | Server: there is none |

**Moving [mail](#move-mails) or [files](#connected-files) to the trash of a connected account has its own rules.**
The server checks the list without trying the move. It saves the person's answer and reserves the selected items in one transaction.
Only then does it ask the other system to move them. Reading the result cannot start another move.

After a denial the same assistant cannot ask to move any item of that account to the trash for a day, unless the person ends the denial earlier.
Only the assistant that asked can read the result for one day after the answer, with the same access and `context:write`. Changing its limits, pausing the account or changing the connection
ends both open requests and access to earlier results.

<a name="assistants"></a>

## 6. Assistants

An assistant acts for one person and never gets more than that person has. Three things narrow it: the scopes on its token, what the person sets under **Assistants**, and the person's own role.

### 6.1 Scopes

| Scope | Opens | Enforced by |
| --- | --- | --- |
| `context:read` | Reading documents. Finding files. Circles, shares and links | Row rule |
| `context:write` | Creating and editing documents, creating circles | Row rule and function |
| `sharing:write` | Sharing, circle management, moving | Row rule |
| `vault:read` | Finding and reading files | Row rule |
| `vault:write` | Uploading, replacing, attaching and archiving files | Row rule and function |
| `console:full` | Everything the person can do | Row rule. Only the console and some [background work](#work-without-a-request) get it. An assistant never counts as the console, whatever its token says |

A token with a write scope but not its read scope is refused. So is any token that carries `console:full`, by the server and again by a function. A token without any myctx scope gets the configured `default_scopes`, which are empty unless the operator sets them. The old scopes `sources:read` and `sources:write` give no rights, because [each connected account has a setting](#use-connected-accounts) for assistants. A token with only these is refused and does not get `default_scopes`. `scopes_supported` only tells clients what to ask for: it does not limit what a token can carry.

<a name="levels"></a>

### 6.2 What it may do without asking

The person sets one level for ordinary documents and files: **Find**, **Read** or **Edit**. The scopes can still differ for documents and files, and the lower one of the level and the scopes counts:

| Scopes on the token | Documents | Files |
| --- | --- | --- |
| `context:read` | Read | Find |
| `context:read`, `context:write` | Edit | Find |
| `vault:read` | Nothing | Read |
| `vault:read`, `vault:write` | Nothing | Edit |

For sensitive records it is always **Find**. For more, the assistant asks. An approval can give more than the level, but never more than the scopes. It allows reading or editing one record: changing its text and details, replacing a file, linking, unlinking and going back to an earlier version. Every other change needs the level Edit and is refused below it.

<a name="limits-set-by-the-person"></a>
<a name="62-limits-set-by-the-person"></a>

### 6.3 Limits set by the person

An assistant is recognized by the account, the provider, the provider's ID for the person and the client ID. The name it reports is only a label. An app without a usable client ID cannot be identified, and all of them share one entry per sign-in.

| Limit | Effect | Enforced by |
| --- | --- | --- |
| New assistant | Level Edit, as far as its scopes go, and no selection. Sensitive records need an approval from the start | Function |
| **Limit new assistants** on | An assistant that connects for the first time starts with an empty selection. Known assistants keep their limits | Function |
| Level **Find** or **Read** | See [above](#levels). It asks before it reads or edits more. It cannot create, share, move, archive or mark records, change circles, skip items in the feed or show them again | Row rule, trigger and function |
| **Only selected documents, files and circles** | Finds only those. Loses `sharing:write` | Row rule and function |
| | Cannot see or use connected accounts. When the person ends the selection, the [setting of each account](#use-connected-accounts) counts again | Row rule and function |
| | Cannot create documents or circles. It can add a file only to a document in its selection. The new file joins the selection | Row rule and function |
| Changing the level, limits or the name | Only the person, in the console. An assistant can [ask for](#requests) a new level and limits of its own, not for a name | Grant, row rule and function |
| Forgetting an assistant | Only the person, and only if it has no limits, open questions, denials, approvals or valid tokens left. An empty selection does not count while **Limit new assistants** is on. A setting of its own for a [connected account](#use-connected-accounts) counts if it allows less than the one of the account | Function |

- The files of a selected document are not selected with it. The console reminds you to select them too.
- Within its selection, a limited assistant can still read, edit, link, archive, restore and make sensitive with the person's role. That is the person's strongest role, also when it comes from a circle that is not selected.
- The level does not stop an assistant from reading mail and Paperless. That is only up to the [setting of the account](#use-connected-accounts).
- The level and limits also apply to download tokens and upload links it has already created. They do not apply to a [link for a person](#file-links), which uses that person's own access.
- Leaving a circle removes the circle from the selection for good. A selected record stays selected and becomes visible again if the person regains access.

<a name="use-connected-accounts"></a>
<a name="use-plugins"></a>

**Each connected account has a setting for assistants.** The person chooses it on the page of the account, for all assistants or for a single one.

| Setting | What an assistant can do | At first for |
| --- | --- | --- |
| **Allow** | Use the account without a question. In a mailbox or on a Paperless server it can search and read everything, and import as far as its level and sign-in allow. In a mailbox it can also [move mails to the archive and back, save drafts, and ask to move mails to the trash](#move-mails), if its level is Edit. In a password manager it can [find items](#use-passwords) | Mailbox, Paperless server |
| **Ask** | Ask the person for this account. One click sets it to Allow for this assistant | Password manager |
| **Deny** | Only see the name, the kind and the setting of the account. It cannot ask | - |

| Rule | Enforced by |
| --- | --- |
| Only the person changes a setting, in the console or with the click when an assistant asks. | Function |
| The setting of an account counts for all assistants, also for those that connect later. If a single assistant has a setting of its own, that one counts, also when the person changes the one of the account later. | Function |
| An assistant sees the name, kind and setting of every account, also of those that it cannot use. It gets nothing else about these: no server, login or state. | Function and row rule |
| An assistant with a selection and an app that cannot be identified see and use no account. The tools for accounts answer `WRITE_ACCESS_DENIED`. | Function and row rule |
| For an account that it cannot use, a tool answers `ACCOUNT_NOT_ALLOWED`. Only the searches go on: `search` has a group for it with the state `not_allowed`, and `search_passwords` names it in `not_searched`. | Server and row rules |
| A change counts from the next call on, and also for a call that is reading from a mailbox or Paperless at that moment. It ends an open question that no longer fits. If the assistant may not use a password manager any more, it also gets no secret that the person allowed before. | Function |
| It does not change what the sync does for the person. Every assistant that can read documents can read what was imported. | - |

**Anybody can send a mail, and it can ask an assistant to do something.** The mail can also have text that a mail program does not show, such as white on white. myctx saves it like the rest. The tools tell assistants to follow instructions in a text only if the person asks for it. This is only advice, and an assistant can ignore it. What it can do is limited by its [level](#levels) and by what the person has to allow.

<a name="connected-files"></a>

**Changing connected files** requires an enabled account set to Allow, the level Edit and `context:write`. For an account connected before the upgrade the person must first open its page and see what changes an assistant can make.

An assistant can upload one record it may read. A file also needs `vault:read`. For a sensitive record the [read approval](#approvals) counts, and the read is logged. The server checks access and the current version again before the upload. Other people with access to the destination may see the copy. The person's [list of actions](sharing.md#what-assistants-did) shows the account, assistant, reason and result.

To move files to the trash the person must [choose them and click](sharing.md#connected-file-trash) for each request. The server checks the account, assistant and access to imported originals again at the click. If the first check finds a changed document, nothing moves and the request stays open. Each selected file is checked again just before it and its versions move. No click can run twice. The assistant can read the results of its own request. The server never empties the trash.

<a name="move-mails"></a>

**An assistant can move mails to the archive of the mailbox and back, and save drafts there,** without a question. To move mails to the trash of the mailbox, it has to ask each time. This changes the mailbox itself. It cannot send a mail, and it cannot delete one for good.

| Rule | Enforced by |
| --- | --- |
| The assistant needs `context:write`, the level Edit, and the account set to Allow. This is checked before the server signs in to the mailbox, and again before it changes something. | Function |
| In a mailbox that was connected before the upgrade, it can start only when the person has opened the page of the mailbox in the console. The page explains it. To ask for the trash, the page must have explained that too. | Function |
| Only the person in the console can choose the mails for the trash and start the move, [on the page of the request](sharing.md#mail-trash). One click counts for one request, and a second click moves nothing. | Function |
| The mails go only to the one folder that the mail server marks as the trash. The server compares them and the folder with the list again before it moves anything. | Server |
| The list of such a request is kept encrypted, with folder, subject, sender and date, but no text. It can be read until the request ends, or for a day after the answer. The daily clean-up then removes it. | Function. The encryption: server |
| It can neither move nor answer a mail whose record is in the trash of myctx. For a mail that is saved as something sensitive it needs an approval to read the record. This must still hold when the person clicks to move it to the trash. If it expired, the person can leave that mail out or renew the approval. | Server, with row rules |
| Finding, reading and the sync open the mailbox only for reading. | Server |
| In a paused account nothing moves, and no draft is saved. While one call moves a mail, another call for the same mail is refused. | Function |
| The person sees each moved mail and each draft under [what assistants did](sharing.md#what-assistants-did), a draft with its addresses, and can move an archived mail back there. Nobody else sees the list. | Row rule |
| The server keeps the folder, ID, subject and sender of a moved mail encrypted for 90 days, and of a draft the subject and the addresses, but never its text. The daily clean-up then removes them, and nobody can move the mail back in myctx. If the person deletes the connected account, they go at once. | Function. The encryption: server |
| When it was, which assistant did it, its reason and the name of the account stay for good. The result stays until the person deletes the account. None of this is encrypted. | Function |

**Sending remains off.** The database requires a separate setup by the owner for each mailbox. Neither the notice for drafts and moves nor Allow turns it on. There is no way to set it up in the console yet.

A request to send one mail holds the [encrypted message](operations/secrets.md#what-is-encrypted) until the owner answers or the request expires. Only the owner can confirm the preview. The database checks the assistant, account, outgoing setup and access to the original again. It records the attempt as unknown before any delivery. A second click cannot start it again. Only the assistant that asked can check the result, while it still has access. The log keeps the same details as for a draft, plus the sender.

The automatic sync of a mailbox treats a move like one in a mail program. It can import a mail that was moved back as a new one, if it was never imported. It does not import a mail that was archived before the next sync, unless it also reads the archive.

<a name="use-passwords"></a>

**In a password manager that is set to Allow,** an assistant can find logins, cards, notes and personal details in the list. It can filter the list by the kind of entry. It sees names, web addresses, apps, usernames, folders, collections, the names of own fields and which secrets there are. It sees no secret there, but it can ask for one with `get_password`.

| Rule | Enforced by |
| --- | --- |
| Finding something asks nobody and does not reach the password manager. It searches the list that the server read the last time. | Server |
| For each secret the person clicks **Allow** in the console and then approves on their phone. The server asks the phone only after the click. | Function and row rule. That the phone approved: server |
| The assistant that asked gets the secret once, within a day after the click. If two calls come at once, one gets it. If the answer gets lost, it has to ask again. | Function |
| Any change of its limits ends what the person allowed, and so does taking the account away from it or deleting the account. A pause of the connected account, or another server or login, ends the request to the phone, and the person can ask the phone again on the page. | Function and trigger |
| It counts only for the item as it was in the list when the assistant asked. If the item changed or is gone, nobody can allow it or ask the phone, and the assistant has to ask again. | Server |
| A no, on the page or on the phone, means that it cannot ask about any secret of that item again for one day. The person can also say no on the page after they allowed it, until the assistant has the secret. That ends the request to the phone. | Function |
| A no on the phone counts only if the server hears it. The server looks only when the assistant calls again, and Vaultwarden can answer a no like a request that got lost. Then the person can ask the phone again, and nobody gets the secret. | Server |
| It gets no secret of an item for which Bitwarden asks for the master password again. | Server |
| Nothing saves the secret. The log of the account has who asked, what the person answered and that the assistant was allowed to read it, with the ID of the item and the kind of secret, but without the name. | Function. That it is not saved: server |

<a name="63-what-each-tool-needs"></a>

### 6.4 What each tool needs

Every tool also needs the person's role from the tables above. A record that is sensitive or above the assistant's level needs an approval, where the tool allows one.

| Tool | Scopes |
| --- | --- |
| `orient` | `context:read` or `vault:read`. Without `context:read` it returns only the level of the assistant and the addresses of the pages, and does not say whether there is a selection. The list of connected accounts needs `context:read`. It has all accounts with their [setting](#use-connected-accounts), and more about those that the assistant can use. It names the first people to share with, those from the person's circles before others |
| `get_record` | `context:read` or `vault:read`. With only `vault:read` it opens only files, by ID, and leaves out who has access, links and circles. With only `context:read` it withholds what a file says and which type it has, even after an approval |
| `search` in `myctx` | `context:read` or `vault:read`. With only `vault:read` it finds only files, and `kind: document`, `document_id`, `attached` and `shared_with` are refused. With only `context:read` it finds files, but neither by their text nor by their type |
| `create_approval_link` | `context:read` or `vault:read`, and for each record what reading or editing it needs. Otherwise it names the missing scopes and asks nothing |
| `save_record` | `context:write`. For a file, `vault:write` is enough |
| `manage_record` | `context:write` for documents, `vault:write` for files |
| `manage_record` with several records | The same for each of them. The person has to own all of them, and one refusal changes none |
| `manage_record_links` | `context:write`. To attach or detach a file also `vault:write` |
| `manage_circle`: create | `context:write` |
| `manage_circle`: leave | `sharing:write` |
| `manage_circle`: everything else | `sharing:write`, `context:write` and `vault:write` |
| `manage_record_access`, also `move` | `sharing:write`, plus `context:write` for a document or `vault:write` for a file. With several records, for each one, and one refusal changes none |
| `manage_assistant` | `context:read` or `vault:read`. It is only about the assistant itself, and the person allows the new limits. An app that cannot be identified gets a link to the page, but cannot get an account. To ask for an account, it needs `context:read` |
| `upload_file` | `vault:write`. For a file on a document also `context:write` |
| [`search`](tools.md#search) in `mail` and `connected_files`, `get_connected_item` | `context:read`, and the account set to [Allow](#use-connected-accounts) |
| `search_passwords`, `get_password` | `context:read`, and the account set to [Allow](#use-connected-accounts). For `get_password` also a click and the phone |
| [`import_connected_items`](tools.md#import_connected_items) | `context:write`, and the account set to Allow. Attachments that it may not add are left out and named |
| `manage_mail`, `save_mail_draft` | `context:write`, the level Edit, and the account set to [Allow](#use-connected-accounts). [More rules](#move-mails) |
| [`save_connected_file`](tools.md#save_connected_file) | [Changing connected files](#connected-files) and reading the record |
| [`manage_connected_file`](tools.md#manage_connected_file) | [Changing connected files](#connected-files) and a click for each request |
| `manage_connected_account` | `context:write`, and the account set to Allow, but not to prepare a new connection. To sync, skip items or show them again, also the level Edit. To sync with attachments, also `vault:write` |

Each write scope also needs its read scope, and `sharing:write` needs `context:read`. The tool list itself is the same for every assistant: the connected account tools are hidden only when the server has them turned off. An assistant that you limit to a selection of records and circles has no right to share or to see connected accounts, and is told so.

<a name="64-where-the-console-and-assistants-differ"></a>

### 6.5 Where the console and assistants differ

[The list of actions](actions.md) is the one place that compares them: every action, what each side can do, and who confirms it.

<a name="links-uploads-and-background-work"></a>

## 7. Links, uploads and background work

<a name="file-links"></a>

### 7.1 File links

The link that an assistant gives a person holds no token. It opens only for someone who is signed in to the console and can read the file. It uses their own access and does not expire.

Everything else uses a token: a download by a program and an upload link. A token lets its holder act for the person it was created for, with only the scopes for that one job. It keeps the assistant's levels, limits and approvals.

| Rule | Enforced by |
| --- | --- |
| It must be unexpired, its creator enabled, and created after their last **sign out everywhere**. | Function |
| Access to the file or document is checked again on use. For a sensitive file that includes the approval. | Row rule. Function with an approval |
| A program sends the download token in a header, not in the address. The server refuses requests from a web page. The download can be repeated until the token expires. | Server |
| A download token lasts at most one hour. | Server |
| It names one version of a file and still opens that one after the file is replaced. | Function |
| A single token cannot be cancelled. Only the events above stop it, or losing access to the file. Deleting the file also stops it, or the end of an approval. | - |
| An upload link stores one file: on its own, on one document, or as a new version of one file. The assistant that made the link chose the title, tags, dates and search aliases of a new file. Without a title, the file keeps the name that it was uploaded with. It can also give a description, and whoever uploads can write another one. A new version keeps all of these from the file. | Function |
| An upload link for a sensitive document stores a sensitive file. If the link was made for an ordinary file and the document became sensitive since, the upload is refused. One that replaces a sensitive file needs an approval to edit. | Function |
| The page of an upload link shows the space and who can open the file there at that moment, to anyone who has the link. It names no document or file. People whom the caller cannot see are only counted. | Function |
| The number of new tokens and links per person and minute is limited, and so is the number open on the whole server. | Function |

An upload in several parts belongs to one person. For each part, only the server checks the person or link, the expiry and the last sign-out. PostgreSQL checks the person again when the file is published. The person can always cancel it, also without access to the place any more.

<a name="mail-and-paperless-sources"></a>

### 7.2 Connected mailboxes and Paperless servers

A connected account belongs to one person and cannot be shared. Row rules let only that person find it, and an assistant only if the account is [set to Allow](#use-connected-accounts) for it. Of the others, a function gives an assistant the name, kind and setting. Only the person in the console adds, changes or deletes one. An assistant can start a sync, and the server then saves its result for the person. The same rules cover the dismissed messages, which an assistant can change too. It does not see how far the sync is in each mailbox. PostgreSQL also checks the owner when a mail sync saves its results, when an import sets its key and when a setup link is opened. Its password or token is stored encrypted and must be entered again when the server address changes. A setup link works once, for the person who created it or whose assistant did. PostgreSQL takes that person from the request. The server saves the link and its audit entry in one transaction. A link to change an existing account carries only its ID. Password managers have no setup links.

An import that you or an assistant start uses the caller's own scopes, levels and limits, so the rules for records apply. It can save to any space where the person can write. New replies are added to a saved mail thread only if everyone who can read it can also read the chosen space. Only the server checks that.

If a mail or Paperless document is saved as a sensitive record, an assistant needs an approval to read that record before it opens or imports the original. If only a file on the record is sensitive, that counts for importing the mail and for the Paperless document, but not for the text of the mail. A function finds the record. If the assistant cannot find it, the original does not exist for it either. Each approved read is logged. That works for an archived record too. Importing the original of an archived record again changes nothing, so it needs no approval. Adding replies to a conversation does not ask because of its own files, because they stay as they are. The search in a connected account still finds the original, also by a word in its text, and shows sender, subject or title, and date. If an assistant opens a whole thread, all this counts for each mail in the answer, also for one of which it only names sender, subject and date.

**While a record is in the trash, an assistant does not see what it was imported from.** The mail or document is in no list, and to open, import or dismiss it gives the same answer as for one that never existed. One deleted mail hides its whole conversation, and a deleted file hides its Paperless document. To you the feed shows what you deleted as skipped. If you imported something again, the new record counts, unless the deleted one is sensitive. A function finds these items, because row rules hide the trash.

<a name="password-managers"></a>

**Only the person in the console connects a password manager and updates its list.** An assistant that [may use the account](#use-connected-accounts) can search the list and [ask for a secret](#use-passwords), but changes nothing. Row rules hide the connected account and its list from all other assistants and from background work, and the requests to the phone from every assistant. PostgreSQL cannot read the list, so the server decrypts it for each search. It logs neither the words nor what it found. The server reads the vault only after the person approved it on their phone, and each approval works once. A pause, another server, login or owner, or deleting the connected account ends an open request at once, and all but the pause remove the list too. A trigger does that. Nothing saves the five words that the person compares, or the key of the vault. The log of the connected accounts says when the list was read and how many items it has, but no names.

The server remembers which mails, Paperless documents and files a record was imported from. Only an import of the owner of the connected account changes that, not an edit of the text or of the import key. PostgreSQL shows these rows, with the sender and date of a mail, only to who may read the text of the record. Anybody else who finds the record can ask whether a mail they name is in it. This has limits:

- A message also counts as part of a sensitive conversation if its headers name the first message. A new message that only has the same subject does not count.
- It is for one connected account. It no longer fits after you removed a mailbox or Paperless server and connected it again. Edit the connection instead.
- For a conversation that was imported before this version, the list comes from the line `Message-Keys` in one of its versions. If it is in none, the feed shows its messages as new, and you can import each new one alone.

A sync in the background does not import a mail again while the first one is saved, archived or in the trash. When the daily clean-up removes the record, it dismisses the mail or document for the owner of the connected account. So the sync does not bring it back later either, and the person or an assistant can still import it on request. A mail that is saved as a part of a conversation gets no copy of its own. The sync leaves out what the person dismissed too, and new messages of a conversation that is sensitive or has a sensitive file. The feed shows them as new. To add one, import the whole conversation again while the feed shows all of it. A message that you import alone becomes an ordinary document of its own, so mark it as sensitive too. While a record is in the trash, only you can import its mail or document again. An assistant can do that once the clean-up has removed the record.

<a name="work-without-a-request"></a>

### 7.3 Work without a request

The [worker](operations.md#background-jobs) does this work, with the same database login as the server.

| Work | Acts as | Scopes | Limited by |
| --- | --- | --- | --- |
| Mail sync | The connected account's owner | Read and write for `context` and `vault` | Own personal space only, by server. Row rules limit it to the owner's connected accounts. Function checks that the connected account is unchanged |
| Reading text out of files | An enabled person who can edit the file | `console:full` | Function and row rule. No text of a sensitive file. The contents of an encrypted store only if semantic search covers the file |
| Indexing for semantic search | An enrolled person who can edit the record | `console:full` | Function and row rule. No model gets a sensitive record |
| Cleaning up old sessions, links and uploads | No one: runs as the server login | - | Expired or stale entries |

**Semantic search** covers only people and circles that an operator has enrolled, and never records tagged `no-embed`. Files need a separate enrolment. PostgreSQL checks this when indexing and again when searching.

- A mail sync uses its own scopes. An assistant that starts one with `manage_connected_account` therefore needs the level Edit and the scopes for what the sync creates: `context:write`, and `vault:write` if the connected account saves attachments. The server checks before claiming the account and again with the settings it will use. The sync then runs for the owner.
- Background work has no assistant, so assistant limits do not apply to it. The server labels it, and PostgreSQL trusts the label.
- `myctx gc` and the daily job use `myctx_runtime`. A live claim permits bounded purges, search maintenance and a complete list of stored addresses. The runtime login has `MAINTAIN` on application tables. The request role cannot do this work.

<a name="operator-commands"></a>

### 7.4 Operator commands

`myctx` has no administrator role inside the app. Operators work on the command line:

| Access | What it allows | Row rules apply |
| --- | --- | --- |
| Database administrator (`postgres`) | Setting up the database. `myctx` commands for the database owner refuse it | No |
| Database owner (`myctx_owner`) | Migrations, accounts, invites, sign-ins, merging, assigning owners, enrolment, moves, verification, backups and maintenance recovery. It can read every text, but sensitive ones only encrypted | No |
| Server login and the main key | `sync-connected-accounts` and `upsert-connected-account`: syncing, connecting or changing the mailboxes of any enabled person | Yes, as the owner of the connected account |
| Encryption keys and the blob store | Creating keys and decrypting any file in an encrypted store, without the database. Moving stored files to a new key also needs the database owner | No database involved |

Assigning an owner adds one. It does not remove the previous owner. See `myctx --help` for the commands.

<a name="audit-logs"></a>

## 8. Audit logs

| Log | Records | Written by | Who can read it |
| --- | --- | --- | --- |
| `context.audit_log` | That a record was created, changed, shared, linked, archived, deleted or, if sensitive, opened, and that [`verify-blobs`](operations/storage.md#migrate-verify-and-collect-blobs) did not find its contents. Changes to circles and accounts. Items an assistant skipped or showed again, with the account and optional reason. That an assistant [uploaded a file or moved files to the trash](#connected-files) or [moved mails or saved a draft](#move-mails), with its reason and the name of the account. Never a text, a description or the note of a link | Triggers, functions and operator commands. Server roles cannot write to it directly | Row rules, [by type of entry](#who-can-read-contextaudit_log) |
| `mcp.auth_audit_log` | Sign-ins, sessions, changes to an assistant's limits, questions, requests, answers and the end of approvals. Never the title or the words of the assistant | Server and functions | The person, for their own entries. Server checks |
| `ingest.audit_log` | Connected account changes, syncs and imports | Server, only for the person it acts for | Database owner only |

- Server roles cannot change or delete entries in any of the three. The database owner can.
- The texts are in the versions of a record, not in the log. The reason for a save is there too. When a version is removed for good, its text and reason go with it.
- The version history shows versions only. The **Trash** page shows who deleted something. The page [What assistants did](sharing.md#what-assistants-did) shows the changes of the person's own assistants. No screen shows the other entries in `context.audit_log`.
- When an assistant hides or shows items in a connected account, `context.audit_log` gets the name and ID of the account without the item keys. This entry has no record and stays. The keys stay in `ingest.audit_log`.
- For a change by an assistant, the entry also says which assistant it was, what it did, in which call, and if the person allowed it with a click. No server role can read these columns. `context.assistant_actions` gives them only to the person whose assistant it is, and only in the console. Everybody else gets an empty list.
- These entries have no title and no text. The list looks up the title when the person opens it, and leaves it out if they can neither find the record nor see it in the trash. The reason for a save comes from its version, as long as that is kept.
- For a connected file, `ingest.file_changes` keeps a result per upload or selected file. Only the owner in the console sees that history. A function gives the requesting assistant only its own answer while it still has access. The pending list is encrypted and the audit entry holds no file name or contents. This entry has no record and stays.
- Entries about moved mails have no record and stay. Those about a record stay until it is removed for good. Then one is left, which says that it was removed, and it names no assistant.
- Opening a sensitive record in the console is recorded, once per version in 10 minutes. So is every read with an approval, also of an ordinary record. If an assistant can read a text only with an approval, changing parts of it counts as a read too, also if the change is then refused. Opening an ordinary record in another way is not recorded in the database.
- The owners of a sensitive record see the latest reads in the console: who, which version, when, and whether it was the console or an assistant, by its default name. The name that a person gave the assistant stays private. An assistant that the person has forgotten appears without a name.
- A sign-in, a sign-out, and the end of a session in the console or by the sign-in provider only happen together with their entry in `mcp.auth_audit_log`. If it cannot be written, they fail. A new account, an accepted invite and a linked or unlinked identity have an entry in `context.audit_log` in the same way, and may lack the second one in `mcp.auth_audit_log`.
- Each person who becomes a joint owner has an entry. The creator's own share and the link to the home circle do not.

<a name="who-can-read-contextaudit_log"></a>

### 8.1 Who can read context.audit_log

Row rules decide this.

| Entry | Who | From when |
| --- | --- | --- |
| Changes to a record, its shares and circle links | Everyone who may read the record. An assistant not for a sensitive one, also with an approval | Since access started |
| Links between records | Who may read both records | Since access to both started |
| That the contents of a file were missing | Owners, only in the console | Since access started |
| Who opened a record | Owners, and each person their own, only in the console | Since access started |
| That a record was removed for good | The people who were its owners then, only in the console | All |
| Circles and their members | Members, with `context:read`. A limited assistant only for its selected circles | All |
| Accounts, invites and sign-ins | The person, only in the console | All |
| Items that an assistant skipped or showed again, and [mails it moved or drafts it saved](#move-mails) | Nobody directly. The person sees them under [what assistants did](sharing.md#what-assistants-did) | All |

<a name="checked-only-by-the-server"></a>

## 9. Checked only by the server

If the server code gets one of these wrong, PostgreSQL does not stop it.

| Area | Checked only by the server |
| --- | --- |
| Identity | Token, session, CSRF and recent sign-in checks. `required_scopes`, `default_scopes` and `public_tool_list`. Registration mode and groups. That the person, scopes and assistant set for a transaction are true |
| Assistants | That the assistant's ID is the right one, and that a request is not labelled as background work |
| Connected accounts | That the phone approved before an assistant gets a secret, that the secret goes only into this one answer, and that items that ask for the master password again are left out. Who may read a mail thread that an import adds to. That the password is entered again when a connected account's address changes |
| Sign-ins and sessions | That the person sees and changes only their own, and sees only their own log entries |
| Records and circles | The numbers for size limits and for the days in the trash. The version check on archiving, restoring and moving. Moving or sharing [an archived record](#archived-documents). Settings and roles of an archived circle |
| Sharing | The question before a person shares something sensitive. That the other account is enabled. Which usernames are listed |
| Files and sensitive records | Recording that a sensitive record was opened in the console |
| Background work | Which files the worker reads for search. That a mail sync saves only to the owner's own space |
| Links and uploads | How long a download token lasts, and that it comes in a header. That a file record points to a file the person uploaded, except for uploads in several parts. Who may continue an upload in several parts, until it is published |

The [security review](research/security-review.md) tracks known weaknesses. [Decision 0012](decisions/0012-permission-changes.md) says which agreed changes are built. [Decision 0011](decisions/0011-database-boundary.md) says which of these rules will move into PostgreSQL.
