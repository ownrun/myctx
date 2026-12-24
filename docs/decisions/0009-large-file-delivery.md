# Deliver large files as resumable downloads

**Proposed**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

## 1. Context

The server already streams downloads. It checks access, decrypts large
files one 1 MiB record at a time and never holds a large file in memory.
Large files still fail to arrive for these reasons:

- **The file link buttons fail in Chrome.** The page sets a `no-referrer`
  policy, so Chrome submits the form with `Origin: null`. The
  [origin check](../../server/myctx-http/src/files/headers.rs) rejects it
  with `403`. API tests set the header themselves and miss this.
- **Interrupted downloads start again.** The server treats every `If-Range`
  as a mismatch. File links also send no `ETag`, which Chrome needs to resume.
- **The file link cookie expires after two minutes**, before the link does.
- **MCP clients receive a web page.** The link from `get_file` opens a
  confirmation page for a person. Programs have no download URL, although
  `create_upload_link` already gives them one for uploads.

Playback is out of scope.

## 2. Decision

Send the file through the server, to browsers and to MCP clients. A browser
gets one download that can resume. A program can also read the file in chunks
without saving it. Show a file directly only when it is small enough to be
useful that way.

### 2.1 When must a file be downloaded?

| File | Shown directly | Otherwise |
| --- | --- | --- |
| Image or PDF in a browser | Up to 25 MiB | Download |
| Text in the console | First part, existing limit | Download for the rest |
| Image returned to an agent | Existing inline limit | Link |
| Anything else | Never | Download |

Downloads have no limit of their own. The
[upload limit](../../examples/config/config.toml) decides how large a file can be.

A browser needs a whole image, and often most of a PDF, before the file is
useful. PDFs saved for web viewing can show their first page early. At
10 Mbit/s, 25 MiB takes about 20 seconds. A download shows progress, goes
straight to disk and can resume. The number is a judgment. Keep it as one
constant.

Above the limit, **Open File** on a file link downloads the file. The page
does not explain why, because it shows no file details before the click.

### 2.2 How does each recipient get the file?

| Recipient | Steps | After an interruption |
| --- | --- | --- |
| Person in the console | Select **Download** | Resume while signed in |
| Person with a file link | Open the link, select **Download** | Resume until the link expires |
| MCP client or script | `GET` a fixed URL with the token in a header | Repeat the request from the last byte. After expiry, call `get_file` again with the same file ID. |
| Program reading in chunks | `GET` the same URL with a `Range` for each chunk | Ask for the same chunk again |
| MCP client requesting a protected file | One [approved download](0005-secret-read-approvals.md) | Start again with a new link. Approval for one read must be requested again. |

A plain `GET` of a link never returns the file. This keeps chat apps that
preview links from downloading it.

#### 2.2.1 Outside the browser

`get_file` returns the page link and, separately, what a program needs:

| Field | For |
| --- | --- |
| `download_url` | A person. Opens the page. |
| `raw_download_url` | A program. The full address of `/f/raw`, with nothing secret in it. |
| `raw_download_header` | The header to send with it, `Authorization: Bearer <token>` |

```sh
curl -sSf -H "$RAW_DOWNLOAD_HEADER" -C - -o report.zip.part "$RAW_DOWNLOAD_URL" &&
  echo "$CHECKSUM  report.zip.part" | shasum -a 256 -c &&
  mv report.zip.part report.zip
```

Repeat the command to resume. Any HTTP client that can set a header works the
same way. The link token is the same in `download_url` and
`raw_download_header`, so keep both private.

The bytes never pass through the MCP connection or the model. The client needs
somewhere to run an HTTP request and permission to reach this server. If it
has neither, it gives `download_url` to the person.

Always check `checksum` from `get_file`. `curl` also reports success when the
partial file is too long or came from another file. If the check fails, delete
the partial file and start again. Do the same when `curl` exits with `33`.
Older files stored in PostgreSQL cannot resume.

#### 2.2.2 Read in chunks

A program can process a file without storing it. There are two ways:

| Way | Use it when |
| --- | --- |
| One `GET`, processing the body as it arrives | The program keeps up with the download. This is the simplest and needs the fewest requests. |
| One `GET` with a `Range` for each chunk | The program pauses, needs only part of the file, or must continue after a failure |

```python
offset, total, digest = 0, None, hashlib.sha256()
while total is None or offset < total:
    headers = {
        "Authorization": raw_download_header.split(": ", 1)[1],
        "Accept-Encoding": "identity",
        "Range": f"bytes={offset}-{offset + CHUNK - 1}",
    }
    with session.get(raw_download_url, headers=headers, stream=True, timeout=60) as reply:
        sent = reply.headers.get("Content-Range", "")
        if reply.status_code != 206 or not sent.startswith(f"bytes {offset}-"):
            raise RuntimeError(reply.status_code)  # see the table below
        chunk = reply.content
    total = int(sent.rsplit("/", 1)[1])
    if len(chunk) != min(CHUNK, total - offset):
        raise RuntimeError("Incomplete chunk")
    process(chunk)
    digest.update(chunk)
    offset += len(chunk)
if digest.hexdigest() != checksum:
    raise RuntimeError("The file is damaged")
```

Start with chunks of 8 MiB, or another multiple of 1 MiB. The server decrypts whole
1 MiB records, so smaller or unaligned chunks repeat work. With S3, every chunk
also usually costs two storage requests. Read one chunk at a time and reuse the
connection.

| Reply | What the program does |
| --- | --- |
| `206` | Process the chunk and ask for the next one |
| `200` | The server sent the whole file. Older files stored in PostgreSQL ignore `Range`. At offset 0, process the body and stop. Otherwise discard earlier results and start again. |
| `404` | The link expired or access was removed. Call `get_file` again. Continue from the same offset if `checksum` is unchanged. Stop if that fails. |
| `416` | The offset is past the end of the file. An empty file also has no chunks. |
| `503`, or a chunk that arrives incomplete | Wait, then ask for the same chunk again. Do not process a partial chunk. |

The server gives a new version a new file ID, so chunks do not normally mix
versions. The database does not enforce this. The final checksum catches it,
but only after the program has processed the data. Do not commit results until
it matches. A program that reads only part of a file cannot make this check.

An approved download of a protected file ignores `Range`, because its link
works once. Process the body as it arrives. Its result has no checksum.

### 2.3 What is the security tradeoff?

| Question | Answer |
| --- | --- |
| Where is the file decrypted? | In the server. It travels over TLS to the recipient. Storage never receives keys. |
| When is access checked? | At the start, on every resume and for every chunk |
| What does revocation stop? | New downloads, resumes and the next chunk, not a transfer already running |
| Can a link be reused? | Yes, until it expires. Anyone holding it can use it, in a browser or a program. |
| Where can the token leak? | From the conversation, the shell history of a script, or a page link in a chat or proxy log. The program URL holds no token, so it is safe in logs and link previews. |
| What limits a leak? | The token opens one file, read-only, with the permissions of the agent that asked. It expires with the link. |
| What about sensitive files? | Mark them as protected. An agent then needs approval, each link works once and the read is recorded. |
| Is a resumed file verified? | Encrypted stores authenticate every record sent. The server checks the whole file's SHA-256 only when one request reads all of it. A program must check the file it assembled. |

The plaintext local store verifies neither kind of download. Use an
[encrypted store](../operations/storage.md) for sensitive files.

Keep the default link lifetime. Protected file links share that setting, so
raising it for large files would weaken them too. Use the console when a
download needs longer.

## 3. Alternatives considered

- **Presigned storage URLs.** They save server bandwidth, but storage holds
  ciphertext. The recipient would need a file key that cannot be revoked, and
  the request would bypass database access checks.
- **Load the file into a browser `Blob`.** The whole decrypted file sits in
  memory. An interruption loses it.
- **Accept `Origin: null`.** This would fix the buttons by weakening a check
  that also protects other forms.
- **Make programs use the browser's cookie.** This already works if the program
  sends the server's own `Origin`. But it needs two requests, puts the token in
  URLs and replaces the cookie of a person using the same link. The cookie adds
  no secrecy, because anyone holding the link can request one.
- **Put the token in the program URL.** Proxies record URLs, and chat apps
  open them. A header avoids both.
- **Reuse the client's MCP access token.** It would tie the download to the
  client. But the client keeps that token from the model and its shell, and it
  opens far more than one file.
- **Return the file in the MCP result.** Base64 adds a third to the size, and
  the whole file would sit in memory and could reach the model. Keep this for
  small images.
- **Return chunks from an MCP tool.** Each chunk would be a tool call whose
  result reaches the model, a third larger as base64. Reconsider this for
  clients that must read long text files and cannot make HTTP requests.
- **Recheck access during a transfer.** It adds work and cannot recall bytes
  already sent.

## 4. Consequences

Every byte uses server bandwidth and a transfer slot. Slots are shared by all
users of a process, including for uploads. A slow reader can hold one for the
whole transfer. The
[idle timeout](../../server/myctx-http/src/files/download.rs) releases only a
reader that stops completely. If slots run out, raise
[`max_concurrent_transfers`](../../server/myctx-config/src/files.rs) or limit
connections per client at the proxy.

- **Very large files belong in the console.** Each S3 request has a
  [time limit](../../server/myctx-blobs/src/s3/types.rs) that grows with its
  size, up to four hours. At that limit, 10 GiB needs about 6 Mbit/s. A resume
  starts a new request, but a file link will have expired by then.
- **Chunks free the slot between requests.** A program that pauses does not
  block other users. Each chunk repeats the link and access checks.
- **A long pause can end an S3 download.** This can happen after the S3 request
  timeout, two minutes by default. The person has to resume it. Programs that pause
  should read in chunks.
- **Resuming is not always automatic.** After a network failure, Chrome can
  wait for the person to select **Resume**.
- **Opening a link again replaces its cookie.** The earlier browser cannot
  resume. Programs do not use the cookie and are not affected.
- **Larger PDFs lose their preview** and the jump to a matching page. The
  console offers a download instead.

### 4.1 Implementation

No migration or setting is needed. Steps 1 and 3 are implemented. Steps 2 and 4
are not.

1. **Fix the buttons.** Set the referrer policy in the
   [download](../../server/myctx-http/src/files/links/download.rs) and
   [upload](../../server/myctx-http/src/files/links/upload_page.html) pages to
   `strict-origin`. The link token stays out of `Referer`. Change the `<meta>`
   tag. It overrides the `no-referrer` header, which the server and the
   [bundled proxy](../../one-click-deploy/https.yaml) both send.
2. **Resume.** Give `ManagedBlob` an optional `ETag`. On file links, derive it
   from the file ID and checksum instead of exposing the checksum. Honor a range
   when `If-Range` matches it exactly. Otherwise send the whole file. Answer
   `412` when `If-Match`, which Firefox sends, does not match. Set it for the
   console and ordinary file links, never for approved downloads. Send the same
   value for `HEAD`. Set the cookie's `Max-Age` to the time the link has left.
   The database still enforces expiry. Add `no-transform` to `Cache-Control` so
   that a proxy does not compress the file and invalidate the `ETag`.
   In the console, send `no-store` for protected files. The browser may keep a
   copy of them today.
3. **MCP clients.** Add `GET` and `HEAD` for `/f/raw`. Read the link token
   from `Authorization` and refuse any `Origin` header, as
   [raw uploads](../../server/myctx-http/src/files/links/upload.rs) do. Then
   share the access check and response with `/f/{tok}/raw`, which still
   requires the cookie. Add the two fields to
   [`GetFileOutput`](../../server/myctx-mcp/src/schema/files.rs) for files the
   server stores. The tool list and server instructions are close to their
   [size limits](../../server/myctx-mcp/src/lib.rs), so the tool description
   only names `raw_download_url`. The
   [stateless server decision](0007-stateless-server.md#22-which-links-can-i-reuse)
   names this route.
   Chunks need no further code, because the shared response already handles
   `Range`.
4. **Preview limit.** Apply the constant in
   [`classify_preview_kind`](../../server/myctx-http/src/content/parsing.rs),
   the [console handler](../../server/myctx-http/src/content/files.rs) and
   file links. Exempt text. Compare the whole file's size, because `serve`
   passes only the requested range's length to its callback. In the console,
   decide before choosing the `ETag` and content type. If a list has no size
   for an older file, offer the preview and let the handler decide.

### 4.2 Acceptance tests

| Exercise | Required result |
| --- | --- |
| Select **Download** on a file link in a real browser | The file arrives. `Referer` never contains the token. |
| Submit the upload form in a real browser | The file is stored |
| Submit the form from another site or with `Origin: null` | `403` |
| Resume with a matching, then a different `If-Range` | `206` from the offset, then `200` with the whole file, even if the range is past its end |
| Resume a file link after two minutes, then after expiry | `206`, then `404` |
| Remove access or protect the file, then resume | `404` |
| `GET /f/raw` without a token, or with a token and a foreign `Origin` | `403` |
| `GET /f/{tok}/raw` without the cookie | `403` |
| Use the token of an approved protected download on `/f/raw` | `404` |
| Download with the token while a browser uses the same link | Both can resume |
| Run the script, interrupt it and continue with a new link | The checksum matches. Running it again changes nothing. |
| Read a file in chunks through `/f/raw`, with a last partial chunk | Every reply is `206` and the checksum matches |
| Remove access between two chunks | `404` for the next one |
| Pause more chunk readers than there are transfer slots | Another download still starts |
| Read an older file stored in PostgreSQL with `Range` | `200` with the whole file |
| Fetch a file link with a plain `GET` | A page without the filename or contents |
| Send `Range` to a protected download | The whole file, with no `ETag` |
| Open a PDF just below and just above the limit | Preview, then download, in the console and on file links |
| Request a range of a PDF above the limit with `inline=1` | An attachment |
| Open a text file above the limit in the console | The first part, as before |
| Open a protected file in the console | `Cache-Control` contains `no-store` |
| Drop the network in Chrome and Firefox | The download continues with `206`. Record what Safari does. |
