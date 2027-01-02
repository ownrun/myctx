# Local MCP agent demo

This local demo uses HTTP and public [test accounts](bootstrap/users.json). Use fictional data. To look at myctx without starting anything, open the [offline page](preview/README.md). Never expose this stack to the internet or reuse its credentials or volumes for a permanent installation.

<a name="start-the-stack"></a>

## 1. Start

Run this on the same computer as your coding agent. The demo runs the published image of the latest release, so use the files of the same release.

The [bootstrap job](../docs/server-installation.md#database-bootstrap) initializes a fresh database and checks it on restart. Databases created by the previous demo scripts are not supported.

In v0.1.10 and earlier, the demo is in `examples/integrations/rauthy-external-as`. Use that directory in the commands below if you check out one of them.

**Have an older demo?** Stop it with `docker compose down` in its directory first, because both use the same ports. The new demo starts with its own empty data and leaves the old data alone.

```sh
git clone https://github.com/ownrun/myctx.git
cd myctx
git checkout "$(git describe --tags --abbrev=0)"
cd demo
docker compose up -d --wait
```

Run the remaining commands from this directory. [Stop or delete the demo](#reset-local-state) when done.

<details>
<summary>macOS Podman + Nix</summary>

After `podman machine start`, run from the repository root.

```bash
cd demo
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
nix run nixpkgs#docker-compose -- up -d --wait
```

Below, use `nix run nixpkgs#docker-compose --` for `docker compose`.

</details>

<a name="verify-live-services"></a>

### 1.1 Verify

```bash
curl -fsS http://localhost:8085/auth/v1/ping && echo "rauthy ok"
curl -fsS http://localhost:8085/auth/v1/.well-known/openid-configuration && echo
curl -fsS http://localhost:8090/.well-known/oauth-protected-resource/mcp && echo

docker compose exec myctx myctx doctor
```

Discovery `issuer` must match `authorization_servers` exactly, trailing slash included; `resource` must be `http://localhost:8090/mcp`.

<a name="connect-a-client"></a>

<a name="2-connect"></a>

## 2. Connect your agent

Paste this into a coding agent running on the same computer as the demo.

```text
Add http://localhost:8090/mcp as myctx-local and help me sign in.
Run orient to check that I can read and save notes without file access.
If you can't add an MCP server here, walk me through it.
```

Sign in as `demo@localhost` with `LocalDevUser123!` in the browser. If you need to add the server manually, use the name `myctx-local` and the URL in the prompt.

<a name="connect-pi-via-rauthy-oauth-21"></a>

<details>
<summary>Alternative registration options for pi</summary>

```bash
# Auto: CIMD via https://pi.dev/oauth/client.json, then DCR
pi mcp add myctx-local --url http://localhost:8090/mcp
# Offline: DCR only
# pi mcp add myctx-local --url http://localhost:8090/mcp --oauth-client-registration dcr
pi mcp login myctx-local
pi mcp list
```

Or merge [pi-mcp.json](pi-mcp.json) into `~/.pi/agent/mcp.json`, or `.pi/mcp.json` with `pi mcp login -l`.

</details>

<a name="test-mcp-tools-in-pi"></a>
<a name="try-it-in-two-chats"></a>

<a name="21-test"></a>

### 2.1 Try it in two chats

Ask your agent to save a private note.

> Save "Studio access" privately in myctx. After 6 pm, use the courtyard entrance.

Open a fresh chat with any connected agent signed in to the same account.

> Check myctx. Which entrance should I use at the studio at 7 pm? Cite the note.

The answer should be **courtyard entrance**, citing **Studio access**.

<a name="share-the-note"></a>

### 2.2 Share the note (optional)

In a separate client profile, sign in as `alex@localhost` with the same demo password. Ask the agent to run `orient` to confirm it is Alex, then search myctx for **Studio access**. On a fresh demo, the private note should be missing.

Return to the original profile. Ask an agent with `sharing:write` to share the note, or [share it in the web console](../docs/sharing.md#share-one-note) as `demo@localhost`.

> Give alex read-only access to "Studio access" in myctx.

Ask the 7 pm question as Alex. Confirm the answer is **courtyard entrance**. Now update the note from the original profile.

> The courtyard is closed. Update "Studio access" in myctx to use the side entrance after 6 pm.

In a fresh chat as Alex, ask the same question and request a new myctx lookup. The answer should now be **side entrance**, citing the same note.

To test revocation, open **Studio access** as `demo@localhost` in the [web console](http://localhost:8090/). Under **Access > People with access**, click **Remove** beside Alex and confirm. A new myctx search as Alex should no longer find the note. Earlier chat replies still contain the directions.

<a name="23-approve-one-secret-read-optional"></a>

### 2.3 Allow one of two sensitive notes (optional)

After the first start, prove the copy of the demo database key and restart. This test key is public. Use it only with the fictional demo data.

```sh
printf '%s\n' 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=' |
  docker compose run --rm -T admin db key prove --database-key-file /dev/stdin
docker compose restart myctx
```

Ask your agent to save two sensitive notes with made-up text.

> Save two private notes in myctx and mark them as sensitive. "Home Wi-Fi": The password is DEMO-maple-42. "Router": The PIN is DEMO-private.

An assistant finds a sensitive note by its title, but has to ask you before it can read the text. Open a fresh chat signed in as `demo@localhost`, because the first one still knows both texts.

> A guest needs the Wi-Fi. What do my notes Home Wi-Fi and Router in myctx say?

The agent should show one review link for both notes and wait. Open the link, sign in as `demo@localhost`, and check who asks and why. Remove the check mark from **Router**, leave **Only read** and **One day** for **Home Wi-Fi**, and click **Allow 1 of 2**. Return to the same chat.

> I answered. Go on.

The agent should return `DEMO-maple-42` and nothing from **Router**. It cannot ask for **Router** again for one day.

<details>
<summary>Try repeat access and end it</summary>

In a fresh chat with the same client and account, ask for the Wi-Fi password again. It should work without a question, because you allowed the whole note for a day, also on [other devices](../docs/sharing.md#vault-access-and-attachments).

Open [Assistants](http://localhost:8090/?tab=agents), choose the assistant and open **All approvals**. End the one for **Home Wi-Fi**. Request a fresh read in a new chat. Expect another review link.

</details>

<details>
<summary>Optional exercise with record limits</summary>

Open [Assistants](http://localhost:8090/?tab=agents), choose the assistant and select **Edit access**. Select **Only selected documents, files and circles**, check **Home Wi-Fi** and save. In a fresh chat, ask for a new search for **Studio access**. The assistant should no longer find it. You can restore **All documents and files that you can access** after the test.

</details>

## 3. Revoke

1. Open the [Rauthy Admin UI](http://localhost:8085/auth/v1/admin) with [.env.example](.env.example) credentials.
2. **Sessions**: delete sessions (stops refresh, triggers back-channel logout).
3. **Users > demo@localhost > Groups**: remove `myctx` to block new logins and tokens.
4. To revoke issued tokens immediately, follow the [session guide](../docs/operations.md#manage-people-and-sessions) or run the following commands. Confirm the username is `demo` before revoking its sessions.
   ```bash
   docker compose run --rm --no-deps admin users list
   docker compose run --rm --no-deps \
     admin users revoke-sessions demo
   ```
5. Clear cached client tokens (`pi mcp logout myctx-local`).

<a name="reset-local-state"></a>

<a name="4-reset"></a>

## 4. Stop or reset

Run `docker compose down` in the directory where you started the demo. This keeps the data for next time.

To delete all demo data, including uploads and sign-in accounts, run the following command instead.

```bash
docker compose down -v
```
