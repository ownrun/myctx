# Permissions reference

This page lists who can do what in myctx today and where each rule is enforced. For everyday use, start with [sharing and access](sharing.md). [Decision 0001](decisions/0001-access-model.md) explains why the rules live in PostgreSQL.

The words used here:

- The **console** is the web page a person signs in to.
- An **assistant** is any other program that connects for a person. Other pages also call it an agent or a client.
- A **scope** is a permission on an assistant's token.
- A **circle** is a group of people. A document lives in one **space**: a person's own space or one circle, its home circle. It can be shared with more circles.
- A **source** is a mailbox or Paperless server that a person connected.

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
        P1["4. Role may use<br/>the table"] --> P2["5. Scope allows<br/>the action"] --> P3["6. Document is inside the<br/>assistant's limits"] --> P4["7. Person has the<br/>needed role"]
    end
    SRV --> PG
    PG --> R["Row returned<br/>or changed"]
```

This is the path for documents, circles, files and secrets. If any check fails, the request is refused or the row stays hidden. In step 2, a new account can be created if [registration](#how-a-person-is-recognized) allows it.

The server decides **who** is asking. For documents, circles, files, secrets and mail or Paperless sources, PostgreSQL decides **what** that person and assistant can reach. It trusts the person, scopes and assistant that the server sets for the transaction. Sessions and sign-ins work differently: [the server filters them](#tables-without-row-rules).

Opening a hidden document and a missing one give the same `NOT_FOUND` answer.

### 1.1 Other ways in

| Way in | What identifies the caller | Rules |
| --- | --- | --- |
| Download by a program, approved download or upload link | The secret token | [File links](#file-links) |
| Mail and Paperless sources | Being the person who connected it, checked by row rules | [Sources](#mail-and-paperless-sources) |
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
| Console changes need the session's CSRF value and must come from the server's own address (same origin). | Server |
| Linking or unlinking a sign-in and signing out everywhere need a recent sign-in. | Server |
| Without a token, a client can only connect and list tools, and only with `public_tool_list` on. | Server |

See the [token checks](../server/myctx-oauth/src/broker/oidc.rs), the [session checks](../server/myctx-oauth/src/broker/session.rs) and the [settings](../examples/config/config.toml).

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
| Provider signs the person out ([back-channel logout](../examples/config/config.toml)) | Matching ones end | End when the provider names the person | Keep working until they expire |
| Token revoked at the provider | Not affected | Refused at once with `introspect` on. Otherwise works until it expires | Keep working until they expire |
| Removed from the allowed group (`group` mode) | End at the next group check | Work until they expire. New ones without the group are refused | Keep working until they expire |
| Sign-in unlinked | Those using it end | Refused in `invite_only` mode. In the other modes, the next use can create a new, empty account | Keep working until they expire |

- An assistant that can renew its token at the provider can connect again after **sign out everywhere**. Revoke it at the provider too.
- Every transaction on documents, files and secrets checks again that the account is enabled. A request that is already running when the person signs out can finish.
- Linking a sign-in or accepting an invite can finish if it started before **sign out everywhere**.

### 2.4 Merging accounts

An operator can merge one account into another. Sign-ins, documents, sources, shares and circle memberships move over. Where both accounts had access, the stronger role and the earlier start date win. Where only the old account had access, the new account keeps its role and start date. The old account is disabled and its sessions and invites end.

Limits and approvals for assistants do not move. Assistant tokens issued before the merge work on the new account without the old limits, so set the limits there again.

<a name="database-roles"></a>

## 3. Database roles

People are not database roles. Each person is a row in `context.users`, and the server passes that person's ID to PostgreSQL with every request. Adding a person never creates a role.

There are three roles. The PostgreSQL administrator creates them once, with [`setup.sql`](../database/sql/setup.sql). None of them can create another role.

```mermaid
flowchart TD
    accTitle: How the database is set up
    accDescr: The administrator postgres creates the three roles and hands the database to context. The role context then creates the tables, row rules and grants. The running server uses myctx_mcp.
    A["postgres<br/>administrator"] -->|"1. creates three roles once,<br/>hands over the database"| O["context<br/>database owner"]
    O -->|"2. migrations"| T["Tables, functions<br/>and row rules"]
    O -->|"3. grants"| R["myctx_mcp, myctx_user<br/>may use only what they need"]
    R -->|"4. every request"| P["Row rules compare the person's ID<br/>with owners, shares and circles"]
```

### 3.1 Which role a request uses

The server logs in to PostgreSQL as one role. For documents, files, secrets and sources it switches to `myctx_user` in each transaction. When the connection returns to the pool, the role and all settings are reset.

```mermaid
flowchart LR
    accTitle: Database roles
    accDescr: The server logs in as myctx_mcp, which cannot reach notes or files. For each transaction it switches to myctx_user, whose rows depend on the person and the scopes. The owner role context is used only for maintenance.
    M["myctx_mcp<br/>server login"] -->|"every request"| U["myctx_user"]
    U --> N["Schema context:<br/>documents, circles, sharing"]
    U --> F["Schema vault:<br/>files, secrets, approvals"]
    U --> I["Schema ingest:<br/>mail and Paperless sources"]
    M --> S["Schema mcp:<br/>sign-ins, sessions"]
    O["context<br/>owner login"] -->|"migrations and operator commands"| D["Everything, without row rules"]
```

| Role | Can log in | Notes (`context`) | Files and secrets (`vault`) | Sources (`ingest`) | Sign-ins (`mcp`) |
| --- | --- | --- | --- | --- | --- |
| `context` | Yes, for operators | All rows | All rows | All rows | All rows |
| `myctx_mcp` | Yes, the server | No | No | Only which sources to sync, whose they are, when they last changed and whether they are due | Yes, all people's rows |
| `myctx_user` | No | Rows the row rules allow | Rows the row rules allow | Rows the row rules allow | No |

- `context` owns the tables, so the row rules do not apply to it. The same is true inside the functions it owns. Those functions must check access themselves.
- Files and secrets need their own scopes. Without them `myctx_user` finds none. [A test](../database/sql/rules/01_access.tests/notes_only.sql) checks every table and function of the `vault` schema.
- No server role can delete documents, circles, files or a document's set of secret fields. Documents, circles and files can be archived. A writer can remove single secret fields in the console, but not the last one. Earlier values stay in the history.
- A transaction without a person or without scopes finds no documents, circles, files, secrets or sources and cannot write. A few helper functions still answer, for example whether a username exists.
- A transaction with scopes must also have an assistant ID, the console scope or the label for [background work](#73-work-without-a-request). Otherwise PostgreSQL stops it with an error when it reads or changes a record or source. Registering an assistant at sign-in is the exception, because that creates its ID.
- At startup the server checks the roles and rights in the database and refuses to run if they are wrong. `myctx db check` does [the same check](../database/sql/check.sql). The server also [tries](../server/myctx/src/self_check.rs) to read and write without a person.

Anyone who has the `myctx_mcp` password can act as any enabled person and read all their documents, file records and sources. Secret values and source passwords are encrypted in the database. But this login can also create a console session for another person, and the server then shows them the secrets. The database owner can do the same. Protect both passwords like the data itself.

<a name="tables-without-row-rules"></a>

### 3.2 Tables without row rules

A server role that can reach these tables sees everyone's rows. The server filters them by person.

| Tables | Reachable by |
| --- | --- |
| Browser sessions, sign-ins in progress, used logout tokens and upload sessions (`mcp`) | `myctx_mcp` |
| Linked identities, invites, corrections to the approval log and the key that ties an approval to a token (`mcp`) | `myctx_mcp`: read only. Changes go through functions |
| Sign-in log (`mcp.auth_audit_log`) | `myctx_mcp`: read and add only |
| List of accounts, including disabled ones (`mcp.users_ro`) | `myctx_mcp`: read only |
| Applied migrations (`public._sqlx_migrations`) | `myctx_mcp`: read version, checksum and result only |
| Accounts (`context.users`) | No server role. Functions and views only |

File links, setup links, quotas and the indexing queue have no grants at all. The server reaches them only through functions.

See the [role definitions](../database/sql/setup.sql) and the [rules](../database/sql/rules/) for the exact grants and policies.

<a name="documents-circles-and-sharing"></a>

## 4. Documents, circles and sharing

### 4.1 The role on a document

Roles are `read`, `write` and `owner`. Each includes the one before.

```mermaid
flowchart TD
    accTitle: Working out a person's role on a document
    accDescr: A direct share gives its own role. Each active circle gives the lower of the person's circle role and the document's link level. The strongest result wins. An assistant limited to other documents gets no access.
    D["Direct share:<br/>its role"] --> MAX
    C1["Circle 1, if active:<br/>lower of circle role and link level"] --> MAX
    C2["Circle 2, if active:<br/>lower of circle role and link level"] --> MAX
    MAX["Strongest one wins"] --> A{"Assistant limited to<br/>other documents?"}
    A -->|Yes| Z["No access"]
    A -->|No| R["Role: none, read, write or owner"]
```

- A circle link is `read` or `write`, so circle access alone never makes anyone an owner. [Joint ownership](sharing.md#joint-ownership) adds the circle's owners as direct owners instead. They stay owners after they leave the circle.
- Being the creator gives nothing by itself. The creator is added as a direct owner when the document is created.
- The space a document lives in gives no access by itself. It does decide where `external_key` applies and whether the document can be indexed for semantic search. Creating or moving a document into a circle also links it to that circle.

Reads and writes use one function for this, `context._document_access_for_user`. Search uses a second copy of the same rules, `context._search_access`, which works on many documents at once. A change to one must be made in both.

### 4.2 Documents

The console holds every scope. The **Scope** column applies to assistants.

| Action | Role needed | Scope | Enforced by |
| --- | --- | --- | --- |
| Read, search, see who has access | `read` | `context:read` | Row rule |
| Create in your own space | Any enabled person | `context:write` | Row rule |
| Create in a circle | Circle `write`, active circle | `context:write` | Row rule |
| Edit title, text, tags and dates | `write` | `context:write` | Row rule |
| Archive or restore | `owner` | `context:write` | Trigger. Scope by row rule |
| Move to another space | `owner`, plus `write` in the target circle | `context:write` + `sharing:write`, plus `vault:write` if it has a file, even an archived one, or a secret | Row rule and trigger |
| Delete for good | Nobody | - | Grant |
| See or use an `external_key` you set | `read` to see, `write` to save | `context:read`, `context:write` | Row rule |
| Set or remove your own `external_key` | `write` | `context:write` | Function |
| Set a key reserved for mail or Paperless imports | Owner of that source | `context:write` | Trigger |

`context:write`, `sharing:write` and `vault:write` count only together with the matching read scope.

An edit by ID is refused if the document changed since you read it. Only the server checks this. Saving again under your own `external_key`, archiving in bulk and moving in the console skip this check.

Other people do not see an `external_key` you set. In a circle there is one exception: if a member saves under the same key and can read your document, the save is refused and the answer names your document. A key stops working when the document leaves the space. Keys from mail and Paperless imports are different: every reader sees them, and anyone with `write` can remove them. See [document keys](decisions/0008-document-keys.md).

Anyone with `write` can also change `search_aliases`, the extra words a document is found by. That leaves no version and no audit entry.

Readers see all direct members of a document and the names of all circles it is linked to, including circles they are not in. A limited assistant sees only its selected circles.

### 4.3 Sharing a document

| Action | Role needed | Scope | Enforced by |
| --- | --- | --- | --- |
| Share with a person | `owner` | `sharing:write` | Row rule |
| Change or remove a person who is not an owner | `owner` | `sharing:write` | Row rule |
| Change or remove another owner | Nobody | - | Row rule and trigger |
| Leave: remove your own direct share | Yourself. An owner only if another owner remains | `sharing:write` | Row rule and trigger |
| Step down as owner | Yourself, if another owner remains | `sharing:write` | Row rule and trigger |
| Link to a circle | `owner`, plus circle `write` | `sharing:write` | Row rule |
| Change a circle link | `owner` | `sharing:write` | Row rule |
| Remove a circle link | `owner`, or owner of that active circle | `sharing:write` | Row rule |

The other person is not asked to accept a share or a circle invitation. The server refuses to share with a disabled account. An owner can make someone else an owner. After that, only the new owner can step down. No operator command removes an owner.

What happens automatically, by trigger:

- **Moving** removes the link to the old circle and adds a `write` link to the new one. If the document was already linked to the new circle, that link keeps its level. Other shares stay, so moving a document to a personal space does not make it private.
- **Unlinking** a document from its home circle moves it to another linked circle, or to an owner's personal space.
- **A member leaving or being removed** unlinks every document in that circle that has no direct owner among the remaining members.
- **Creating** a document in a circle shares it with that circle. This needs only `context:write`.
- **Joint ownership** makes the circle's current owners direct owners when a `write` link is added to a circle with `auto_co_own`.

### 4.4 What gives more people access

| Action | Who can do it | Asks first if there is a secret |
| --- | --- | --- |
| Share with a person or link to a circle | Document owner | Yes |
| Move to a circle | Document owner | Yes |
| Create in a circle | Circle writer. Needs only `context:write` | No. A new document has no secret yet |
| Add a secret to a document that is already shared | Document writer, in the console | No |
| Raise a person's role or a circle link's level | Document owner | No |
| Invite someone to a circle | Circle owner | Yes, if any document in the circle has one |
| Raise a member's role | Circle owner | No |
| Restore an archived circle | Circle owner | Yes, if any document in the circle has one |
| Accept an invite that includes circles | The invited person | No |
| Assign an owner or merge accounts | An operator | No |

The question about secrets is asked only by the server. For a circle, the owner is told that there is a secret, even in a document they cannot open, but not which one.

### 4.5 Circles

| Action | Role needed | Scope | Enforced by |
| --- | --- | --- | --- |
| See a circle and its members | Any member, also when archived. The console lists archived circles only to owners | `context:read` | Row rule. Console list by server |
| Create | Any enabled person | `context:write` | Row rule |
| Archive or restore | Circle `owner` | `sharing:write` | Row rule |
| Change settings | Circle `owner`, active circle | `sharing:write` | Row rule. Active circle by server |
| Invite, change a role or remove a member | Circle `owner`, active circle | `sharing:write` | Row rule and trigger |
| Change or remove another owner | Nobody | - | Row rule and trigger |
| Step down as owner | Yourself, if another owner remains, active circle | `sharing:write` | Row rule and trigger |
| Leave, also when archived | Any member, except the last owner | `sharing:write` | Row rule and trigger |
| Rename or delete | Nobody | | Trigger and grant |

Archiving a circle suspends the access it gives. Restoring brings it back.

The last owner of a document or circle cannot leave. Disabled accounts still count as owners, so an operator may have to [assign a new owner](operations.md#manage-people-and-sessions).

<a name="archived-documents"></a>

### 4.6 Archived documents

Archiving does not take away access. Everyone with `read` can still open the document and, in the console, its files and secrets. Assistants cannot use approvals until it is restored.

PostgreSQL still allows most changes to an archived document. The server refuses these:

- editing it, moving it, or sharing it with a new person or circle
- uploading, replacing or restoring files, and changing secret fields

These still work: changing or removing existing shares, archiving one of its files, and linking from it to another document as an assistant. The console refuses that last one.

Changing whether a file is secret and reading a secret through an approval are refused by PostgreSQL.

### 4.7 Links between documents

A link gives no access. Reading one needs `read` on both documents. Adding, changing or removing one needs `write` on the source, `read` on the target and `context:write`. Row rules enforce this.

### 4.8 History

A person sees versions of documents and secret fields written since they got access. For files they also see the version that was current at that moment. This applies to every role, so an owner added later does not see older versions either. Row rules enforce it.

- [What new members can see](sharing.md#what-new-members-can-see) explains when access starts. Removing a share and adding it again restarts its date.
- When a document moves into a circle, the entry for the move does not show what the document said before. When it moves from a circle to a personal space, the version made by the move is missing from the history, also for owners.

### 4.9 Names of other people

Anyone signed in with `context:read` can list the usernames of all enabled accounts, so that they can share with them. A limited assistant gets the same list. The server checks the scope and leaves out disabled accounts.

### 4.10 Limits on size

An operator can limit how much each person and the whole server store. PostgreSQL enforces the limits by trigger, with numbers that the server passes in. What counts is who created the document or file, so other people's edits to a document count against its creator.

<a name="files-and-secrets"></a>

## 5. Files and secrets

Files and secrets use the role on their document. A smaller audience needs a separate document.

### 5.1 Ordinary files

| Action | Role needed | Where | Scope | Enforced by |
| --- | --- | --- | --- | --- |
| Open, download or search the Files page | `read` | Console, assistant | `vault:read` | Row rule |
| Find in the main search | `read` | Console, assistant | `context:read` + `vault:read` | Function |
| Upload or replace | `write` | Console, assistant | `vault:write` | Row rule |
| Archive or restore one file | `write` | Assistant | `context:write` + `vault:write` | Row rule. `context:write` by server |
| Open an earlier version | `read` | Console | Not for assistants | Row rule for the date. Console-only by server |
| Restore an earlier version | `write` | Console | Not for assistants | Row rule. Console-only by server |
| Change the contents of a file | Nobody. A replacement is a new file | - | - | Trigger |
| Find or read stored contents without a file | Nobody. Uploading the same contents does not show that someone else has them | - | - | Row rule. The upload by server |
| Change an earlier version | Nobody. When the current file is made secret or unprotected, its earlier versions follow | - | - | Trigger |

### 5.2 Secret files and fields

An assistant's scopes never open a secret. It needs an approval, described below.

| Action | Role needed | Where | Enforced by |
| --- | --- | --- | --- |
| Open a secret file | `read` | Console | Row rule |
| Upload a new secret file, or replace one | `write` | Console | Row rule |
| Mark a file secret or remove protection, on an active document | `owner` | Console | Trigger |
| See the current fields | `read` | Console | Row rule |
| Change fields | `write` | Console | Row rule |
| See earlier values, from the start of your access | `read` | Console | Row rule |
| Read one field or secret file with an approval | `read` | Assistant | Function |
| See [who read the secrets](#audit-logs), from the start of your access | `owner` | Console | Function |

The console asks for no approval. Anyone who can read the document can see its secrets there.

#### 5.2.1 What is visible without an approval

| Information | Assistant needs | Enforced by |
| --- | --- | --- |
| That a document has a secret | `context:read` | Function |
| Names of secret files and secret fields | `context:read`, with `allow_secrets` on | Function. The setting by server |
| That the text inside a secret file matches a search | **Always allow** for that file | Function |
| The matching text itself | Never shown | Function |

Do not put sensitive information in names.

#### 5.2.2 The allow_secrets setting

`server.allow_secrets` is off by default. Only the server checks it.

- **It controls:** showing and changing fields, approvals, secret downloads by assistants, listing secret names to assistants, finding them in the main search, reading text out of secret files for search, forgetting unused assistants, and showing owners who read the secrets.
- **It does not control:** opening secret files in the console and finding them by name on the Files page. The console hides the controls to upload or protect a secret file, but its API still accepts both.

The server encrypts secret values before it stores them, and PostgreSQL refuses a value that is not encrypted. [What is encrypted](operations/secrets.md#what-is-encrypted) lists what stays readable in the database.

### 5.3 Approvals

```mermaid
sequenceDiagram
    accTitle: Reading one secret with an approval
    accDescr: The assistant asks for one field. PostgreSQL records a pending request. The person approves it in the console. The assistant asks again, PostgreSQL checks everything again, records the read and returns the value.
    participant A as Assistant
    participant M as myctx
    participant P as Person, in the console
    A->>M: get_secret(document, field)
    M-->>A: Pending, with an approval link
    P->>M: Allow once, Always allow or Deny
    A->>M: get_secret again
    M->>M: Check access and approval again, record the read
    M-->>A: The value
```

| Rule | Enforced by |
| --- | --- |
| The person must be able to read the document, and it must be active. Checked at the request, the decision and the read. | Function |
| The document must be inside the assistant's limits. Checked at the request and the read. | Function |
| Only the person whose assistant asked can see or decide the request, and only in the console. | Row rule and function |
| An approval covers one file, or one top-level field with everything inside it. | Function |
| **Allow once** works for the same token, one time, for a short period. | Function |
| **Always allow** works for the same person, sign-in and client ID on any device. An app without a client ID cannot get it. For a file, it also lets that assistant's searches match the text inside, without showing it. | Function |
| The number of new requests is limited per person. All their assistants share the limit. | Function |

`read` is enough to approve. The document's owner is not asked, and cannot see or revoke another person's approvals. The owner can see the latest reads afterwards.

An assistant can rename a document before it asks. The request therefore also shows the title the document had when the secret was saved, or when the person got access if that was later. No earlier title appears if that rename also moved the document from a personal space to a circle, because the history then hides the old title.

| What ends an approval for good | What only pauses it |
| --- | --- |
| The field changes or is removed | The document is archived |
| The secret file is replaced, restored, archived or unprotected | The account is disabled |
| The person or assistant loses the last route to the document, including through an archived circle | `server.allow_secrets` is turned off |
| The person revokes it, or narrows the assistant's limits to exclude the document | |

A paused **Always allow** works again when the cause is undone.

<a name="assistants"></a>

## 6. Assistants

An assistant acts for one person and never gets more than that person has. Three things narrow it: the scopes on its token, the limits the person sets under **Agents**, and the person's own role.

### 6.1 Scopes

| Scope | Opens | Enforced by |
| --- | --- | --- |
| `context:read` | Documents, circles, links | Row rule |
| `context:write` | Creating and editing documents, creating circles | Row rule |
| `sharing:write` | Sharing, circle management, moving | Row rule |
| `vault:read` | Ordinary files | Grant and row rule |
| `vault:write` | Uploading, replacing and archiving ordinary files | Grant and row rule |
| `sources:read` | The person's own mail and Paperless sources | Server and row rules |
| `sources:write` | Importing from sources and managing them | Server and row rules |
| `console:full` | Everything the person can do, including secrets | Row rule. Only the console and some [background work](#work-without-a-request) get it |

A token with a write scope but not its read scope is refused. So is any token that carries `console:full`, by the server and again by a function. A token without any myctx scope gets the configured `default_scopes`, which are empty unless the operator sets them. `scopes_supported` only tells clients what to ask for: it does not limit what a token can carry.

### 6.2 Limits set by the person

The [Agents](sharing.md#agent-access) page sets limits per assistant. An assistant is recognized by the account, the provider, the provider's ID for the person and the client ID. The name it reports is only a label. Apps without a usable client ID share one entry per sign-in.

| Limit | Effect | Enforced by |
| --- | --- | --- |
| New assistant | No limits until the person sets them | Function |
| **Limit new agents** on | An assistant that connects for the first time starts with an empty selection. Known assistants keep their limits | Function |
| **Allow ordinary files** off | Loses `vault:read` and `vault:write` | Function |
| **Only selected documents and circles** | Sees only those. Loses `sharing:write` | Row rule and function |
| **Only selected documents and circles** | Loses `sources:read` and `sources:write` | Function works out the scopes. Row rules apply them |
| **Only selected documents and circles** | Cannot create documents or circles | Row rule |
| Changing the limits or the name | Only the person, in the console | Grant, row rule and function |
| Forgetting an assistant | Only the person, and only if it has no limits, approvals or valid tokens left. An empty selection does not count while **Limit new agents** is on | Function |

- Within its selection, a limited assistant can still edit, link, archive and restore documents with the person's role. That is the person's strongest role, also when it comes from a circle that is not selected.
- Turning files off does not stop it reading mail and Paperless sources. A selection does.
- Limits apply to download tokens and upload links it has already created. They do not apply to a [link for a person](#file-links), which uses that person's own access.
- Leaving a circle removes the circle from the selection for good. A selected document stays selected and becomes visible again if the person regains access.

### 6.3 What each tool needs

Every tool also needs the person's role from the tables above.

| Tool | Scopes |
| --- | --- |
| `orient`, `search_documents`, `get_document` | `context:read`. Ordinary files also need `vault:read`. The source list in `orient` also needs `sources:read` |
| `save_document` | `context:write`. Adding co-owners or other circles also needs `sharing:write` |
| `manage_document`: archive, restore | `context:write`. For one file also `vault:write` |
| `manage_document`: move | `context:write` + `sharing:write`. With a file or secret also `vault:write` |
| `manage_document_links` | `context:write` |
| `manage_circle`: list | `context:read` |
| `manage_circle`: create | `context:write` |
| `manage_circle`: everything else | `sharing:write` |
| `manage_document_access` | `sharing:write` |
| `search_files`, `get_file` | `vault:read`. The document's title also needs `context:read` |
| `create_upload_link`, `upload_file` | `vault:write` |
| `get_secret` | `context:read` or `vault:read`, plus an approval |
| `search_sources`, `get_source_document` | `sources:read` |
| `import_source_document` | `sources:write` + `context:write`. Without `vault:write` the attachments are left out |
| `manage_source` | `sources:write`. To sync or turn on automatic sync, also `context:write`, and `vault:write` if the source saves attachments |

Each write scope also needs its read scope, and `sharing:write` needs `context:read`. The tool list itself is the same for every assistant: `get_secret` and the source tools are hidden only when the server has them turned off.

### 6.4 Where the console and assistants differ

| Action | Console | Assistant |
| --- | --- | --- |
| Version check when moving a document | No | Yes |
| Question about secrets when moving to your own space | Not asked | Asked |
| List archived circles | Only for their owners | For every member |
| Link from an archived document | Refused | Allowed |
| Archive or restore one file | Not available | Available |
| Open or restore earlier file versions | Available | Not available |
| Sync a mail source set to manual | Allowed | Refused |

<a name="links-uploads-and-background-work"></a>

## 7. Links, uploads and background work

<a name="file-links"></a>

### 7.1 File links

The link that an assistant gives a person holds no token. It opens only for someone who is signed in to the console and has `read` on the document. It uses their own access and does not expire.

Everything else uses a token: a download by a program, an approved download of a secret file and an upload link. A token lets its holder act for the person it was created for, with only the scopes for that one job. It keeps the assistant's limits.

| Rule | Enforced by |
| --- | --- |
| It must be unexpired, its creator enabled, and created after their last **sign out everywhere**. | Function |
| Access to the file or document is checked again on use. | Row rule. Function for a secret file |
| A program sends the download token in a header, not in the address. The server refuses requests from a web page. The download can be repeated until the token expires. | Server |
| A download token lasts at most one hour. | Server |
| A single token cannot be cancelled. Only the events above stop it, or losing access to the document. | - |
| An ordinary download token never opens a file that has become secret. | Row rule |
| A secret file link works once and needs a valid approval. A failed transfer still uses it up. | Function |
| An upload link stores one file on one document. | Function |
| An upload link never stores a secret file. | Row rule |
| The number of new tokens and links per person and minute is limited, and so is the number open on the whole server. | Function |

An upload in several parts belongs to one person. For each part, only the server checks the person or link, the expiry and the last sign-out. PostgreSQL checks the person again when the file is published.

<a name="mail-and-paperless-sources"></a>

### 7.2 Mail and Paperless sources

A source belongs to one person and cannot be shared. Row rules let only that person find, change or delete it, and an assistant only with `sources:read` or `sources:write`. The same rules cover the position in each mailbox and the dismissed messages. PostgreSQL also checks the owner when a mail sync saves its results, when an import sets its key and when a setup link is opened. Its password or token is stored encrypted and must be entered again when the server address changes. A setup link works once, for the person who created it.

An import that you or an assistant start uses the caller's own scopes and limits, so the row rules for documents apply. It can save to any space where the person can write. New replies are added to a saved mail thread only if everyone who can read it can also read the chosen space. Only the server checks that.

<a name="work-without-a-request"></a>

### 7.3 Work without a request

The [worker](operations.md#background-jobs) does this work, with the same database login as the server.

| Work | Acts as | Scopes | Limited by |
| --- | --- | --- | --- |
| Mail sync | The source's owner | Read and write for `context`, `vault` and `sources` | Own personal space only, by server. Row rules limit it to the owner's sources. Function checks that the source is unchanged |
| Reading text out of files | Each enabled person | `console:full` if secrets are allowed. Otherwise `context:read`, `vault:read` and `vault:write` | Row rule: files on active documents they can edit |
| Indexing documents for semantic search | An enrolled person who can edit the document | `context:read` and `context:write` | Function and row rule |
| Indexing files and names | The same | `console:full` | Function and row rule. Only the server leaves out secret files and names |
| Cleaning up old sessions, links and uploads | No one: runs as the server login | - | Expired or stale entries |

**Semantic search** covers only people and circles that an operator has enrolled, and never documents tagged `no-embed`. Files need a separate enrolment. PostgreSQL checks this when indexing and again when searching. Secret files and names are indexed only with `allow_secrets` on and a [local provider](operations/search.md#optional-semantic-search). Secret values are never indexed.

- A mail sync uses its own scopes. An assistant that starts one with `manage_source`, or turns on automatic sync, therefore needs the scopes for what the sync creates: `context:write`, and `vault:write` if the source saves attachments. Only the server checks that.
- Background work has no assistant, so assistant limits do not apply to it. The server labels it, and PostgreSQL trusts the label.

<a name="operator-commands"></a>

### 7.4 Operator commands

`myctx` has no administrator role inside the app. Operators work on the command line:

| Access | What it allows | Row rules apply |
| --- | --- | --- |
| Database administrator (`postgres`) | Setting up the database. `myctx` commands for the database owner refuse it | No |
| Database owner (`context`) | Migrations, accounts, invites, sign-ins, merging, assigning owners, enrolment and blob maintenance | No |
| Server login and the key for source passwords | `sync-sources` and `upsert-source`: syncing, creating or changing the mail sources of any enabled person | Yes, as the owner of the source |
| Database owner and the key for secrets | `db encrypt-secrets`, and decrypting every secret value | No |
| Encryption keys and the blob store | Creating keys and decrypting any file in an encrypted store, without the database. Moving stored files to a new key also needs the database owner | No database involved |

Assigning an owner adds one. It does not remove the previous owner. See `myctx --help` for the commands.

<a name="audit-logs"></a>

## 8. Audit logs

| Log | Records | Written by | Who can read it |
| --- | --- | --- | --- |
| `context.audit_log` | Every version of documents. Changes to shares, circles, links, accounts, files and secret fields. Secret names, never values | Triggers, functions and operator commands. Server roles cannot write to it directly | Row rules, [by type of entry](#who-can-read-contextaudit_log) |
| `mcp.auth_audit_log` | Sign-ins, sessions, approvals and approved reads | Server and functions | The person, for their own entries. Server checks. A document's owners also see approved reads of its secrets, through a function |
| `ingest.audit_log` | Source changes, syncs and imports | Server, only for the person it acts for | Database owner only |

- Server roles cannot change or delete entries in any of the three. The database owner can.
- The document **History** view shows document versions only. No screen shows the other entries in `context.audit_log`, such as shares, circles, links between documents and files.
- Reading a secret field in the console is recorded in `context.audit_log`. An approved field read is recorded there and in the person's own log. An approved file download is recorded only in the person's own log. Opening a secret file in the console, or any ordinary file, is not recorded in the database.
- A document's owners see the latest reads of its secrets under **Vault secret**: who, which field or file, when, and whether it was the console or an assistant, by its default name. A function reads the other person's log for this. The name that person gave the assistant stays private. An assistant that the person has forgotten appears without a name.
- If writing a sign-in entry fails, the sign-in still goes ahead.
- Each person who becomes a joint owner has an entry. The creator's own share and the link to the home circle do not.

<a name="who-can-read-contextaudit_log"></a>

### 8.1 Who can read context.audit_log

Row rules decide this. Only document versions and, for owners, reads of secret fields are shown anywhere today.

| Entry | Who | From when |
| --- | --- | --- |
| Document versions | Readers, with `context:read` | Since access started |
| Shares and circle links | Readers, with `context:read` | Since access started. All of them if the document was still at version 1 when it was shared with the person or linked to their circle |
| Links between documents | Readers of both documents, with `context:read` | The rule above, for both documents |
| Circles and their members | Members, with `context:read` | All |
| Files | Readers, with `vault:read`. Secret files only in the console | Since access started |
| Secret fields | Readers, only in the console | Since access started |
| Accounts, invites and sign-ins | The person, only in the console | All |

<a name="checked-only-by-the-server"></a>

## 9. Checked only by the server

If the server code gets one of these wrong, PostgreSQL does not stop it.

| Area | Checked only by the server |
| --- | --- |
| Identity | Token, session, CSRF and recent sign-in checks. `required_scopes`, `default_scopes` and `public_tool_list`. Registration mode and groups. That the person, scopes and assistant set for a transaction are true |
| Assistants | That the assistant's ID is the right one, and that a request is not labelled as background work |
| Sources | Who may read a mail thread that an import adds to. That the password is entered again when a source's address changes |
| Sign-ins and sessions | That the person sees and changes only their own, and sees only their own log entries |
| Documents and circles | The numbers for size limits. The version check on edits. [What is refused on an archived document](#archived-documents). Settings of an archived circle |
| Sharing | Confirmation for documents with a secret. That the other account is enabled. Which usernames are listed |
| Files and secrets | `server.allow_secrets`. `context:write` for archiving one file. That earlier file versions are for the console only. Recording a secret read in the console |
| Background work | Leaving secret files and names out of semantic search unless `allow_secrets` is on and the provider is local. That a mail sync saves only to the owner's own space |
| Links and uploads | How long a download token lasts, and that it comes in a header. That a file record points to a file the person uploaded, except for uploads in several parts. Who may continue an upload in several parts, until it is published |

The [security review](research/security-review.md) tracks known weaknesses. [Decision 0012](decisions/0012-permission-changes.md) says which agreed changes are built. [Decision 0011](decisions/0011-database-boundary.md) says which of these rules will move into PostgreSQL.
