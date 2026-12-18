# myctx

myctx is a self-hosted MCP server where your AI agents can store notes, files and secrets across chats and share them with people you choose.

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="run-the-demo"></a>
<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

When you update a shared note, Alex's agent can look up the new directions.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Replay of two agent sessions using fictional accounts. Timing and branding edited.*

<a name="installation"></a>

## Quick Docker Compose demo

Run these commands on the same computer as your coding agent. Compose starts myctx, PostgreSQL and a local sign-in service. The first build can take several minutes.

```sh
git clone https://github.com/ykhrustalev/myctx.git
cd myctx/examples/integrations/rauthy-external-as
docker compose up -d --build --wait
```

**Local use only.** The demo uses HTTP and public test passwords. Use fictional data.

## Connect your agent

Paste this into your coding agent and sign in as `demo@localhost` with `LocalDevUser123!`.

```text
Connect to myctx at http://localhost:8090/mcp and help me sign in.
Run orient to check that I can read and save notes.
If you can't add an MCP server here, walk me through it.
```

<a name="try-it"></a>
<a name="try-it-in-two-chats"></a>

## Usage

**Save a private note.**

> Save "Studio access" privately in myctx. After 6 pm, use the courtyard entrance.

**Open a fresh chat** with any agent signed in to the same account.

> Check myctx. Which entrance should I use at the studio at 7 pm? Cite the note.

The answer should be **courtyard entrance**, citing **Studio access**.

<a name="one-record-many-clients"></a>

**Optional sharing test.** Sign in once as `alex@localhost` in a separate profile with the demo password. Return to `demo@localhost` and [allow sharing](docs/agent-setup.md#try-it-in-two-chats) for that agent.

> Give alex read-only access to "Studio access" in myctx.

Stop the demo from the same directory with `docker compose down`. This keeps the demo data.

<a name="documentation"></a>

[Install myctx](docs/setup.md) on your own server or [browse the documentation](docs/README.md).
