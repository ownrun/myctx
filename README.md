# lifecontext

lifecontext is a self-hosted server for records you want to use across conversations. Save a note, attach a document, or link related records. You can find them in the web console or ask an AI assistant through the Model Context Protocol (MCP).

Each person signs in with their own account. You can share a record with one person or with a group called a **circle**.

## What the Chen family shares and what stays private

![Mom and Dad co-own the home insurance. Their three children share two editable lists and a read-only essay with them. The grandparents can read the pickup plan. A lock marks each person's private notes.](docs/assets/family.svg)

The picture shows seven accounts side by side. Each lock marks a note only that person can see. Mom is working out how much to charge for a vibe coding side project. Dad keeps notes from Alcoholics Anonymous meetings. Neither note appears in the other parent's searches.

### What the parents own together

> Which policy did we have when the basement flooded? Show me the original PDF.

Mom and Dad set up the **Household** circle as co-owners and turn on **joint ownership** before adding policies and repair receipts. Either parent can update those records and decide who else can see them.

Mom saves the insurer and coverage dates in a searchable note and attaches the policy PDF. Both parents have vault access, so Dad can find the policy and open the original from his own account.

### What the children share

Each child owns one shared record and one private record. They give Mom and Dad access directly, without sharing with their siblings.

| Owner | Shared with parents | Access | Stays private |
| --- | --- | --- | --- |
| James | School trip checklist | Read and edit | Roman Empire notes |
| Alan | Robot parts list | Read and edit | Hearts of Iron IV (HOI4) fan fiction |
| Audre | Essay draft | Read only | Cooking class notes |

Dad can mark the permission slip as signed. Mom can check off the motors she ordered so nobody buys them twice. Either parent can read Audre's latest draft, but only Audre can change it.

### How the grandparents help

Grandma and Grandpa help with pickups on Fridays. Mom and Dad share a single read-only pickup plan with them. When soccer practice moves, Dad updates the meeting point once. Both grandparents see the change without needing access to the household insurance policy or the children's notes.

Grandma keeps her reading notes on communism private. Grandpa does the same with his research on colonialism.

### Who can see an SSN?

Mom keeps her Social Security number in the **vault** on a private record. Dad can open their shared insurance policy without gaining access to her SSN. If both parents need a child's SSN, they can keep it on a separate record shared only between them.

Opening a file requires both record access and vault access. The same rule applies to secret values when the server enables them. Check who can read the record before attaching a scan. Keep the number out of searchable notes and chat.

[Set up household sharing](docs/architecture.md#household-records-and-direct-shares)

## How colleagues share project context and tickets

![Harvey's private email explains EXP-42. The Billing circle sees both tickets and their project. Gilbert identifies an importer that needs the old column, so Harvey keeps it until EXP-57 is done.](docs/assets/project.svg)

> I'm taking over the billing export. Why do we still send both `id` and `invoice_id`? What needs to happen before I can remove the old column?

Harvey and Gilbert keep a **CSV export** project record in their Billing circle. It explains who uses the export, what the team promised to support, and which decisions are still open. Harvey gives Gilbert write access in the circle. They keep a note for each ticket in Billing, link it to the project, and include the tracker URL for the current status.

A colleague joining Billing can follow **EXP-42** from the project and read Gilbert's finding. An older importer still reads `id`. **EXP-57** tracks the importer update that needs to ship before the team can remove that column.

Harvey also links a private customer email to EXP-42. The rest of the team can read the decision without seeing the email or its link. **Linking records does not share them.**

### What happens when two colleagues edit the same note?

If Harvey tries to save version 1 after Gilbert has saved version 2, the server rejects his edit. He reloads, keeps Gilbert's finding, and saves the decision as version 3. The history is **append-only**. The team can compare all three revisions in the console.

[Set up a project and link its tickets](docs/architecture.md#project-records-and-ticket-links)

## What a connected client can see and change

PostgreSQL enforces the signed-in user's permissions. A client can search the records you can read and update those you can edit. Choosing a circle for a search only filters the results. The client still has your other permissions.

When the server allows secret reads, an authorized client can request a vault value separately with `get_secret`. The server logs the read without logging the value.

Self-hosting controls where the originals live. Your AI provider can receive anything its client retrieves, including file contents and vault values. Connect only clients you trust with that access.

## Run lifecontext

You'll need PostgreSQL 18 with `pg_trgm` and `unaccent`, an OpenID Connect (OIDC) provider, and an HTTPS address. The Rust binary serves both the web console and the MCP endpoint.

- **Docker Compose** includes PostgreSQL. Follow the [Compose setup guide](docs/setup.md#docker-compose) to configure the stack, migrate the database, and create the first user.
- **Linux with systemd** uses the binary from [Releases](https://github.com/ykhrustalev/lifecontext/releases). Follow the [host installation guide](docs/setup.md#linux-with-systemd) for database roles, OIDC, and the reverse proxy.

Open the invite link printed by `lifecontext bootstrap` to sign in before the link expires. For backups, dump PostgreSQL first, then copy the uploaded files. The [restic example](examples/integrations/restic/backup.sh) shows the order.

## Connect a client

Add `https://<your-host>/mcp` to a remote MCP client and sign in with your own account. Ask it to list your spaces and circles. The [client guide](docs/agent-setup.md) covers registration, sign-in, and revocation. [Try it in two chats](docs/agent-setup.md#try-it-in-two-chats) with a fictional record.

## Further reading

- [Architecture](docs/architecture.md) covers database roles, sharing, search, and storage.
- [Operations](docs/operations.md) covers backups, upgrades, and source connectors.
- [Configuration and integrations](examples/README.md) includes examples for Caddy, Pocket ID, and Rauthy.

See [Contributing](CONTRIBUTING.md) to build and test changes. Report vulnerabilities through the [security policy](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
