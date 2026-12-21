# <img src="server/myctx/assets/icon.svg" width="32" height="32" align="absmiddle" alt="" /> myctx

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ownrun-myctx-92e1145a/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ownrun-myctx-92e1145a)

myctx is a self-hosted MCP server for sharing notes and files across AI assistants.

Save a note with one assistant. Update it with another. Choose who can see the note and which secrets an assistant can read.

[Live preview](https://ownrun.github.io/myctx/) | [Try the demo](#run-the-demo) | [Install](#installation) | [Connect an assistant](docs/agent-setup.md)

[![CI](https://github.com/ownrun/myctx/actions/workflows/ci.yml/badge.svg)](https://github.com/ownrun/myctx/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/ownrun/myctx)](https://github.com/ownrun/myctx/releases) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

## Share the directions, keep the lease private

Share the studio directions with Alex. When the entrance changes, update the note once. Alex's assistant gets the new directions on its next lookup.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Two agent sessions with fictional accounts. Replay edited for timing and branding.*

Alex can open files attached to the shared note. Keep the lease on a [separate private document](docs/sharing.md#links-and-visibility). You can link the two without revealing the lease or the link to Alex.

## Let your assistant read one secret

Keep the Wi-Fi password and router PIN in separate fields on a private note. [Approve one read](docs/sharing.md#vault-access-and-attachments) of the password. The PIN still needs its own approval. Mark a passport scan as a **secret file** to require the same decision for a download.

[Limit each assistant](docs/sharing.md#agent-access) to selected notes or circles. You can let it request a password while keeping file downloads off.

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
