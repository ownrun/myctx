# <img src="crates/myctx-web-server/assets/icon.svg" width="32" height="32" align="absmiddle" alt="" /> myctx

**myctx is shared memory for AI agents.** Connect your agents to one self-hosted MCP server where they can save and look up notes and files.

Ask one agent to save a note explaining why your CSV export still needs the `id` column. A week later, ask another, "Can we drop `id` from the export yet?" It can [look up the decision](docs/using.md#save-a-note) and cite the note without needing the original chat.

You choose which notes and files each agent can find, read or edit. You can share them with other people, too.

[Live preview](https://ownrun.github.io/myctx/) | [Try the demo](#run-the-demo) | [Install](#installation) | [Connect an agent](docs/connect-assistant.md)

[![CI](https://github.com/ownrun/myctx/actions/workflows/ci.yml/badge.svg)](https://github.com/ownrun/myctx/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/ownrun/myctx)](https://github.com/ownrun/myctx/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE) [![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ownrun-myctx-92e1145a/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ownrun-myctx-92e1145a)

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

## Share the directions, keep the lease private

Share the studio directions with Alex. When the entrance changes, update the note once. Alex's assistant gets the new directions on its next lookup.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Two agent sessions with fictional accounts. Replay edited for timing and branding.*

Attach the lease to the same note. [Sharing a note does not share its files](docs/sharing.md#files), so Alex sees neither the lease nor that it exists. When a file should go along, such as a floor plan, tick it when you share.

<a name="let-your-assistant-read-one-secret"></a>

## Let your assistant ask first

Mark the note containing your Wi-Fi password as **sensitive**. For a passport scan, mark the file itself as sensitive, even if it is attached to a note. An agent that finds either by title or filename needs your approval to open it. It sends you a link where [you decide](docs/sharing.md#vault-access-and-attachments) whether it may read or also edit the record, and for how long.

For ordinary records, [set a limit for each agent](docs/sharing.md#agent-access). You can let one edit your notes and restrict another to reading a single document. What you delete goes to the [trash](docs/using.md#delete-and-restore) first.

<a name="installation"></a>
<a name="documentation"></a>
<a name="self-hosting"></a>

## Install on your own server

[Choose a deployment template](self-hosting/installer/README.md) with bundled sign-in or your own provider. A free hostname works.

Give this to a coding agent with access to your server.

```text
Install myctx for ongoing use on my server. Follow
https://github.com/ownrun/myctx/blob/main/docs/server-installation.md
Check my sign-in provider first. Help me choose a hostname, configure
HTTPS and set up backups. Ask before spending money or going public.
Connect my agent and verify my permissions.
```

[Installation guide](docs/server-installation.md) | [Documentation](docs/README.md)

<a name="run-the-demo"></a>
<a name="connect-your-agent"></a>
<a name="usage"></a>
<a name="try-it"></a>
<a name="try-it-in-two-chats"></a>
<a name="one-record-many-clients"></a>

## Quick Docker Compose demo

Use public test accounts and fictional data. [Start the demo](demo/README.md), [try it in two chats](demo/README.md#try-it-in-two-chats), [share the directions](demo/README.md#share-the-note) or [approve access to one of two sensitive notes](demo/README.md#23-approve-one-secret-read-optional).
