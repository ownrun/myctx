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

Ask your agent to save a private note.

```text
Save "Studio access" privately in myctx. After 6 pm, use the courtyard entrance.
```

Switch agents or open a fresh chat on the same account.

```text
I'm arriving at the studio at 7 pm. Which entrance should I use?
Check myctx and cite the note.
```

You should get **courtyard entrance**, citing **Studio access**.

<a name="one-record-many-clients"></a>

**Optional sharing test.** Sign in once as `alex@localhost` with the same demo password in a separate client profile. Return to your original session.

```text
Request sharing permission if needed, then give alex read-only access
to "Studio access" in myctx.
```

Now change the directions.

```text
The courtyard is closed for repairs. Update "Studio access" in myctx
to use the side entrance after 6 pm.
```

Ask the 7 pm question again. You should get **side entrance**. If you shared the note, Alex can ask too.

Stop the demo from the same directory with `docker compose down`. This keeps the demo data.

<a name="documentation"></a>

[Documentation](docs/README.md) covers production setup, architecture and OAuth requirements.
