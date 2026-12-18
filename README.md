# lifecontext

**Shared context for your AI agents and the people you choose.**

Save a note with one assistant. Update it with another. Share it once and someone else can ask their own agent for the latest version.

Lifecontext is a self-hosted [Model Context Protocol (MCP) server](docs/architecture.md) for notes and files. You choose what your agent saves and who can read it.

[Connect an assistant](docs/agent-setup.md) | [Try MCP locally](examples/integrations/rauthy-external-as/README.md) | [Install your own server](docs/setup.md)

<!-- contents -->
**Contents** &nbsp; [1. Save a note and switch agents](#1-save-a-note-and-switch-agents) | [2. Share once and update the directions](#2-share-once-and-update-the-directions) | [3. Optional vault demo](#3-optional-vault-demo) | [4. How access works](#4-how-access-works) | [5. Documentation](#5-documentation)
<!-- /contents -->

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Replay of two agent sessions using a demo MCP client and fictional accounts. Timing shortened.*

<a name="try-it"></a>
<a name="try-it-in-two-chats"></a>

## 1. Save a note and switch agents

[Connect an assistant](docs/agent-setup.md#check-the-connection) with permission to read and write notes. You can try this on your own in the [local sandbox](examples/integrations/rauthy-external-as/README.md).

```text
Save a private note in lifecontext called "Studio access".
After 6 pm, use the courtyard entrance.
```

Switch assistants or open a fresh chat on the same account.

```text
I'm arriving at the studio at 7 pm. Which entrance should I use?
Check lifecontext and cite the note.
```

The answer should point you to the **courtyard entrance** and cite **Studio access**.

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="one-record-many-clients"></a>

## 2. Share once and update the directions

**Trying it solo?** Skip to the update below.

To try this with someone else, [check sharing permissions](docs/agent-setup.md#try-it-in-two-chats) and replace `alex` with their username on your server.

```text
Give alex read-only access to "Studio access" in lifecontext.
```

Alex can now ask the same 7 pm question from their own account. Their agent should find the courtyard entrance too.

**Update the original note.** Ask an assistant with write access on your account to make the change.

```text
The courtyard is closed for repairs. Update "Studio access" in
lifecontext to use the side entrance after 6 pm.
```

Ask the 7 pm question again in a fresh chat. Your agent should now say **side entrance**. If you shared the note, Alex can get the new directions without you sending another message.

## 3. Optional vault demo

Everyone visiting the studio needs directions. If only a few people need the door code, store it on a separate record and share that record with them.

<details>
<summary>Try a fictional door code and compare two clients on Alex's account</summary>

Use an [isolated test server with secret tools enabled](docs/agent-setup.md#studio-vault). **Never paste a real code into this demo.** Your chat provider may retain what you enter or retrieve.

```text
Create a separate private note called "Studio key" in lifecontext.
Use set_secret to store the fictional door_code DEMO-4826 on it.
Keep the code out of the note body and search terms.
```

[Anyone who can read this record](docs/sharing.md#vault-access-and-attachments) and has vault access can retrieve the entire secret as soon as you share it. There is no time or location check.

```text
Give alex read-only access to "Studio key" in lifecontext.
Ask me to confirm before sharing the attached secret.
```

After you confirm, Alex can ask a trusted assistant to retrieve the code.

```text
Use get_secret on "Studio key" in lifecontext to show me the fictional door code.
```

An ordinary note read shows that a secret exists. A notes-only client gets `INSUFFICIENT_SCOPE` when it requests the secret. A client with `vault:read` gets **DEMO-4826**. Lifecontext audits the successful read.

The two shells below use demo helpers to summarize real MCP responses. Both use Alex's account.

![The first shell reads the note but cannot retrieve the code. The second has vault access and retrieves the fictional code.](docs/assets/dist/studio-reveal.gif)

</details>

<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

## 4. How access works

![Different assistants connect to one server. PostgreSQL checks each person's access and the permissions granted to their assistant.](docs/assets/shared-context.svg)

[Record permissions](docs/sharing.md) determine what each person can access. [Client permissions](docs/agent-setup.md#client-permissions) limit what their assistant can do on their behalf. A client may send retrieved information to its model provider. Removing access prevents future reads through that grant, but cannot recall copies already made.

Use the web console to [review access](docs/sharing.md#record-roles-and-circle-roles), inspect revision history or check an original file. Operators use the [CLI](docs/operations.md#run-administration-commands) to manage the server.

<a name="run-the-demo"></a>

To explore permissions without an AI account, [download the offline preview](https://github.com/ykhrustalev/lifecontext/releases/latest/download/lifecontext-demo.html) or [run the browser demo](examples/demo/README.md#browser-demo).

<a name="documentation"></a>

## 5. Documentation

[Connect an assistant](docs/agent-setup.md) | [User guide](docs/using.md) | [Sharing](docs/sharing.md) | [Setup](docs/setup.md) | [All guides](docs/README.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
