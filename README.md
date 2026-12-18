# myctx

myctx is a self-hosted MCP server for sharing context across AI agents.

Save notes, files and secrets with one agent. Retrieve them with another, even in a new chat. You choose what to share and with whom.

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

When you update a shared note, Alex's agent can look up the new directions.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Two agent sessions with fictional accounts. Replay edited for timing and branding.*

<a name="run-the-demo"></a>

## Quick Docker Compose demo

Run this on the same computer as your coding agent. The first build can take several minutes.

```sh
git clone https://github.com/ykhrustalev/myctx.git
cd myctx/examples/integrations/rauthy-external-as
docker compose up -d --build --wait
```

**Local use only.** The demo uses HTTP and public test passwords. Use fictional data.

<a name="connect-your-agent"></a>
<a name="usage"></a>
<a name="try-it"></a>
<a name="try-it-in-two-chats"></a>
<a name="one-record-many-clients"></a>

[Connect your agent and try it in two chats](examples/integrations/rauthy-external-as/README.md#connect-a-client)

<a name="installation"></a>
<a name="documentation"></a>

## Self-hosting

You can use a free hostname. You'll need a server and a compatible sign-in provider.

Paste this into a coding agent with access to your server.

```text
Install myctx using https://github.com/ykhrustalev/myctx/blob/main/docs/setup.md
Help me choose a hostname and set up sign-in. Ask before spending money
or exposing the server. Connect my agent and verify my permissions.
```

[Installation guide](docs/setup.md) | [Documentation](docs/README.md)
