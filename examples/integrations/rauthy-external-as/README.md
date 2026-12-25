# Local MCP agent demo

This local demo uses HTTP and public [test accounts](bootstrap/users.json). Use fictional data. Never expose this stack to the internet or reuse its credentials or volumes for a permanent installation.

<!-- contents -->
**Contents** &nbsp; [1. Start](#1-start) | [2. Connect your agent](#2-connect-your-agent) | [3. Revoke](#3-revoke) | [4. Stop or reset](#4-stop-or-reset)
<!-- /contents -->

<a name="start-the-stack"></a>

## 1. Start

Run this on the same computer as your coding agent. The first build can take several minutes.

The [bootstrap job](../../../docs/setup.md#database-bootstrap) initializes a fresh database and checks it on restart. Databases created by the previous demo scripts are not supported.

**Keeping an older demo?** Stop it with `docker compose down` and keep its checkout and `.env` file. In the new checkout, set `COMPOSE_PROJECT_NAME=myctx-agent-fresh` in the demo directory's `.env` before starting. This gives the new demo separate volumes.

```sh
git clone https://github.com/ownrun/myctx.git
cd myctx/examples/integrations/rauthy-external-as
docker compose up -d --build --wait
```

Run the remaining commands from this directory. [Stop or delete the demo](#reset-local-state) when done.

<details>
<summary>macOS Podman + Nix</summary>

After `podman machine start`, run from the repository root.

```bash
cd examples/integrations/rauthy-external-as
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
nix run nixpkgs#docker-compose -- up -d --build --wait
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

Return to the original profile. Ask an agent with `sharing:write` to share the note, or [share it in the web console](../../../docs/sharing.md#share-one-note) as `demo@localhost`.

> Give alex read-only access to "Studio access" in myctx.

Ask the 7 pm question as Alex. Confirm the answer is **courtyard entrance**. Now update the note from the original profile.

> The courtyard is closed. Update "Studio access" in myctx to use the side entrance after 6 pm.

In a fresh chat as Alex, ask the same question and request a new myctx lookup. The answer should now be **side entrance**, citing the same note.

To test revocation, open **Studio access** as `demo@localhost` in the [web console](http://localhost:8090/). Under **Access > People with access**, click **Remove** beside Alex and confirm. A new myctx search as Alex should no longer find the note. Earlier chat replies still contain the directions.

### 2.3 Approve one secret read (optional)

In the [web console](http://localhost:8090/), sign in as `demo@localhost`. Create a separate private document called **Home Wi-Fi**. Choose **Add secret**, enter the first row, then **Add field** for the second. Click **Save secret**. Keep both values out of the document body.

| Field name | Fictional value |
| --- | --- |
| `wifi_password` | `DEMO-maple-42` |
| `router_pin` | `DEMO-private` |

The demo starts with ordinary note permissions. You decide whether to release each field when the assistant asks.

Return to the chat signed in as `demo@localhost`.

> What is the wifi_password in my Home Wi-Fi note?

The agent should show a review link and wait. Open it, check the client and field, and click **Allow once**. Return to the same chat.

> Approved. Retry the same request.

The agent should return only `DEMO-maple-42`. The same request cannot be used twice. If the agent refreshed its token, request a new link.

> Now request router_pin from the same note.

The PIN needs its own approval. Choose **Deny**. The agent should stop without receiving the PIN.

<details>
<summary>Try repeat access and revoke it</summary>

Ask for `wifi_password` again. If **Always allow** is available, select it and retry in chat. This choice can cover [multiple devices](../../../docs/sharing.md#vault-access-and-attachments). In a fresh chat with the same client and account, ask for a new read. It should work without another prompt.

In [Secrets](http://localhost:8090/?tab=secrets), find `wifi_password`, choose **View access** and click **Revoke**. Request a fresh read in a new chat. Expect another approval link.

</details>

<details>
<summary>Try a secret file without enabling ordinary file access</summary>

Create a text file named `router.txt` containing only the fictional text `DEMO-green`. Open **Home Wi-Fi** in the console, choose **Files > Upload file** and select `router.txt`. Check **Secret file** and click **Upload secret file**. Ask the assistant in the same chat.

> Open the secret file router.txt on Home Wi-Fi and tell me what it says. Use get_secret with its file ID.

Check that the agent wants to download `router.txt` from **Home Wi-Fi**. Choose **Allow once** and reply "Approved" in chat. An assistant with HTTP access can download the file and report **DEMO-green**. Request it again to see a fresh prompt. A previous password approval gives no access to this file.

</details>

<details>
<summary>Optional exercise with record limits</summary>

Open [Agents](http://localhost:8090/?tab=agents), choose the assistant and select **Edit access**. Select **Only selected documents and circles**, check **Home Wi-Fi** and save. In a fresh chat, ask for a new search for **Studio access**. The assistant should no longer find it. You can restore **All documents I can access** after the test.

</details>

## 3. Revoke

1. Open the [Rauthy Admin UI](http://localhost:8085/auth/v1/admin) with [.env.example](.env.example) credentials.
2. **Sessions**: delete sessions (stops refresh, triggers back-channel logout).
3. **Users > demo@localhost > Groups**: remove `myctx` to block new logins and tokens.
4. To revoke issued tokens immediately, follow the [session guide](../../../docs/operations.md#manage-people-and-sessions) or run the following commands. Confirm the username is `demo` before revoking its sessions.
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
