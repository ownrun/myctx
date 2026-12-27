# <img src="server/myctx/assets/icon.svg" width="32" height="32" align="absmiddle" alt="" /> myctx

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ownrun-myctx-92e1145a/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ownrun-myctx-92e1145a)

myctx is a self-hosted MCP server for sharing notes and files across AI assistants.

Save a note with one assistant. Update it with another. Choose who can see the note, and what an assistant may open only after asking you.

[Live preview](https://ownrun.github.io/myctx/) | [Try the demo](#run-the-demo) | [Install](#installation) | [Connect an assistant](docs/agent-setup.md)

[![CI](https://github.com/ownrun/myctx/actions/workflows/ci.yml/badge.svg)](https://github.com/ownrun/myctx/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/ownrun/myctx)](https://github.com/ownrun/myctx/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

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

Mark a note with the Wi-Fi password or a passport scan as **sensitive**. Your assistants still find it by its title, but cannot read it. When one needs it, it sends you a link. [You decide](docs/sharing.md#vault-access-and-attachments) whether it may only read or also edit, and for 10 minutes, a day or until you end it.

[Limit each assistant](docs/sharing.md#agent-access) to selected notes, files or circles, and choose whether it may find, read or edit the rest without asking. What you delete goes to the [trash](docs/using.md#delete-and-restore) first.

<a name="installation"></a>
<a name="documentation"></a>
<a name="self-hosting"></a>

## Install on your own server

[Choose a deployment template](one-click-deploy/README.md) with bundled sign-in or your own provider. A free hostname works.

Give this to a coding agent with access to your server.

```text
Install myctx for ongoing use on my server. Follow
https://github.com/ownrun/myctx/blob/main/docs/setup.md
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

Use public test accounts and fictional data. [Start the demo](examples/integrations/rauthy-external-as/README.md), [share the directions](examples/integrations/rauthy-external-as/README.md#share-the-note) or [try a one-time approval](examples/integrations/rauthy-external-as/README.md#23-approve-one-secret-read-optional).
