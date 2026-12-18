# myctx

myctx is a self-hosted MCP server where your AI agents can store notes, files and secrets across chats and share them with people you choose.

![Me, every Monday. The favorite AI assistant changes, but the same folder of notes, drafts and receipts stays in the middle.](docs/assets/models.svg)

<a name="run-the-demo"></a>
<a name="three-interfaces-one-server"></a>
<a name="how-it-works"></a>

When you update a shared note, Alex's agent can look up the new directions.

![Alex asks where to enter at 7 pm. After you update the shared note, the same question gets a new answer, from the courtyard to the side entrance.](docs/assets/dist/studio-share.gif)

*Replay of two agent sessions using fictional accounts. Timing and branding edited.*

## Installation

This setup uses a fresh Linux host with Git, Docker Compose, Python 3 and Caddy. Compose starts PostgreSQL for you.

Point your domain at the host, open ports 80 and 443 for Caddy and replace the example domains below.

**Configure sign-in first.** Your OpenID Connect provider must support MCP client registration (CIMD or DCR) and resource indicators (RFC 8707).

- Register a public client named `myctx-console` with authorization code flow, PKCE S256 and redirect URI `https://ctx.example.com/oauth/callback`.
- Add your account to the `myctx` group. Include the group in access tokens and allow `openid profile email groups` for console sign-in.
- Issue agent tokens for the exact audience `https://ctx.example.com/mcp`. Enable `context:read` and `context:write` for notes and `sharing:write` for sharing.

**Build and start myctx.** Pass your hostname, exact issuer URL and public client ID to `prepare.py`.

```sh
git clone https://github.com/ykhrustalev/myctx.git
cd myctx/examples/integrations/docker
python3 prepare.py ctx.example.com https://id.example.com myctx-console
docker build -f Dockerfile -t myctx:local ../../.. &&
  echo 'MYCTX_IMAGE=myctx:local' >> .env
docker compose config -q
docker compose up -d --wait postgres
docker compose run --rm admin migrate
docker compose run --rm admin check
docker compose up -d --wait myctx
```

Add the generated `Caddyfile` site block to your Caddy configuration, reload Caddy and sign in at `https://ctx.example.com`.

## Connect your agent

Choose one client. For a solo test, omit `sharing:write`.

**Codex CLI** opens your browser to sign in.

```sh
codex mcp add myctx --url https://ctx.example.com/mcp
codex mcp login myctx --scopes context:read,context:write,sharing:write
```

In **Claude Code**, add the server and sign in through `/mcp`.

```sh
claude mcp add --transport http myctx https://ctx.example.com/mcp
```

Ask your agent to run `orient` in myctx and check your username and granted permissions.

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

To share the note, replace `alex` with the other person's myctx username. Skip this step for a solo test.

```text
Give alex read-only access to "Studio access" in myctx.
```

Now change the directions.

```text
The courtyard is closed for repairs. Update "Studio access" in myctx
to use the side entrance after 6 pm.
```

Ask again in a fresh chat. You should get **side entrance**. If you shared the note, Alex can get the same answer from their own agent.

<a name="documentation"></a>

[Documentation](docs/README.md)
