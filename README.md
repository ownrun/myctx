# myctx

myctx is a self-hosted MCP server for sharing context across AI agents.

Save notes and files with one agent. Retrieve them with another, even in a new chat. You choose what to share and which secret fields an agent may read.

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

When you update a shared note, Alex's agent can look up the new directions.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Two agent sessions with fictional accounts. Replay edited for timing and branding.*

<a name="installation"></a>
<a name="documentation"></a>
<a name="self-hosting"></a>

## Install on your own server

You'll need a Linux server and a compatible sign-in provider. A free hostname works.

Give this to a coding agent with access to your server.

```text
Install myctx for ongoing use on my server. Follow
https://github.com/ykhrustalev/myctx/blob/main/docs/setup.md
Check my sign-in provider first. Help me choose a hostname, configure
HTTPS and set up backups. Ask before spending money or going public.
Connect my agent and verify my permissions.
```

[Installation guide](docs/setup.md) | [Documentation](docs/README.md)

<a name="run-the-demo"></a>
<a name="connect-your-agent"></a>
<a name="usage"></a>
<a name="try-it"></a>
<a name="try-it-in-two-chats"></a>
<a name="one-record-many-clients"></a>

## Quick Docker Compose demo

[Try myctx locally in two chats](examples/integrations/rauthy-external-as/README.md) using public test accounts and fictional data. [Approve a secret read](examples/integrations/rauthy-external-as/README.md#23-approve-one-secret-read-optional) from your agent in the web console.
