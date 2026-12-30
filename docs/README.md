# Documentation

<a name="documentation-map"></a>
<a name="1-guides"></a>
<a name="evaluate-and-try"></a>
<a name="1-evaluate-and-try"></a>
<a name="try-it-first"></a>
<a name="1-try-it-first"></a>
<a name="use-myctx"></a>
<a name="2-use-myctx"></a>
<a name="using-myctx"></a>
<a name="use-your-own-data"></a>
<a name="2-use-your-own-data"></a>
<a name="self-host-and-operate"></a>
<a name="3-self-host-and-operate"></a>
<a name="run-a-server"></a>
<a name="3-run-a-server"></a>
<a name="understand-and-contribute"></a>
<a name="4-understand-and-contribute"></a>
<a name="develop-and-evaluate"></a>
<a name="4-develop-and-evaluate"></a>

## Start here

| I want to | Guide |
| --- | --- |
| Set up my own server | [Install myctx](setup.md) |
| Try myctx with fictional data | [Run the local demo](../demo/README.md) |
| Use an existing server | [Connect my agent](agent-setup.md) |
| Save, find and share notes | [Use myctx across chats](using.md) |
| See or limit what an assistant can access | [Assistants](sharing.md#agent-access) |
| Keep a password, and let an assistant ask for it | [Sensitive notes and files](using.md#keep-a-password) |
| Delete something, or get it back | [Trash](using.md#delete-and-restore) |
| Check who can do what, and what enforces it | [Permissions reference](permissions.md) |
| Compare what the console and an assistant can do, and who confirms it | [List of actions](actions.md) |
| Understand where my data goes | [Architecture and trust boundaries](architecture.md) |

**Operators** &nbsp; [Operations](operations.md) | [Upgrade](operations.md#upgrade) | [Backups](operations/backup-and-restore.md) | [Security](../SECURITY.md)

**Contributors** &nbsp; [Contributing](../CONTRIBUTING.md) | [Build and test](build-and-test.md) | [Design decisions](decisions/) | [Search research](research/search-quality.md) | [Search review](research/search-review.md) | [Security review](research/security-review.md)

## Who owns which fact

Each fact is explained in one place. Everything else links to it.

| Fact | Owner | Rule |
| --- | --- | --- |
| What myctx is for, and where to start | `README.md` | Do not repeat it in other guides |
| Records and everyday use | `docs/using.md` | Link to it |
| Sharing and access | `docs/sharing.md` | The architecture links here for examples |
| Role, scope and enforcement of each action | `docs/permissions.md` | Update it with each change of a policy, grant, scope or MCP tool |
| Each action in the console and for assistants, and who confirms it | `docs/actions.md` | Add a row for each new console route or MCP action |
| Parts of the system and trust boundaries | `docs/architecture.md` | `SECURITY.md` and `docs/operations/` link here |
| Installation and sign-in provider | `docs/setup.md` | Guides for integrations link here for RFC 8707, CIMD and DCR |
| Operation and encryption | `docs/operations.md` and `docs/operations/` | Keep backup and restore together. Steps for one release go to `CHANGELOG.md` |
| Commands and flags | `myctx --help` | Show only commands that a guide runs |
| MCP tools, schemas and limits | `myctx-mcp` and `myctx-config` | If a limit is a setting, do not write its value into a guide or the text of a tool |
| Settings, defaults and environment variables | `self-hosting/config.toml` and `myctx-config` | Link to the template |
| Roles and tables of PostgreSQL | `database/sql/` | Explain the idea, do not list all |
| Demo cast and records | `demo/stories.sql` | Use the same people in all examples |
| Checks | `.github/workflows/ci.yml` and the files it calls | Link to the jobs, do not copy commands |
