# Start myctx with a key from another machine

**Not built yet.** This guide belongs to [decision 0025](../decisions/0025-key-from-outside.md), which is proposed. It says why the main key exists and what it opens.

Here the secrets in `config.toml` are encrypted, and the main key is never on the disk of the server. Another machine sends it at each start. So whoever takes the server or its disk cannot open the secrets.

**You need:**

- The encrypted part in [`config.toml`](../decisions/0025-key-from-outside.md#config), and a copy of the main key that is not on either machine.
- Another machine that is always on and in another place, such as a small computer at home. It has the main key, so nobody else uses it, and nobody can log in to it from the server.
- `age` 1.3.0 or newer on that machine, and `curl` on the server.

## How it works

```mermaid
sequenceDiagram
    accTitle: How the main key comes to myctx
    accDescr: Once, a person saves the public half of the transport key on the other machine. systemd or Docker starts myctx. It waits and listens at unlock_listen. The other machine asks for the status over SSH, encrypts the main key for the transport key and sends it with a POST request. myctx opens the config, forgets the key and answers. The same process then starts and runs. It keeps the address, where it now only says that it runs. After a restart a new process waits again.
    participant B as systemd, Docker
    participant M as myctx
    participant O as Other machine<br/>or person
    Note over M,O: Once: save the public half<br/>of the transport key
    B->>M: Start
    Note over M: Waiting for the key
    O->>M: GET /status
    M-->>O: waiting
    O->>M: POST /unlock, main key,<br/>encrypted for the transport key
    M->>M: Open it and the config,<br/>forget the main key
    M-->>O: Accepted, or why not
    Note over M: Running.<br/>Still the same process
    O->>M: GET /status
    M-->>O: running
    B->>M: Restart
    Note over M: Waiting for the key again
```

**myctx says in which state it is:**

| State | `/status` at `unlock_listen` | `/healthz` | `/readyz` | Everything else |
| --- | --- | --- | --- | --- |
| Waits for the key | `waiting` | 200 | 503, `waiting_for_key` | 503 |
| Runs | `running` | As today | As today | Works |

- **A waiting myctx counts as running for systemd and Docker,** so they do not restart it.
- **"Accepted" means that the config is open.** If myctx really runs, `/readyz` says it, as today.
- **myctx keeps the address as long as it runs.** After the key, it only answers `/status` and refuses `/unlock`.
- **A request has a time limit and a small size,** and requests from web pages are refused. The log never has the key.

## 1. Let myctx wait for the key

Add the address to `config.toml`, and restart myctx:

```toml
[secrets]
unlock_listen = "127.0.0.1:8091"
```

- **Never give the reverse proxy this address.** Nobody on the internet may reach it.
- **In containers** it is `0.0.0.0:8091`. Publish it only on the server itself: `127.0.0.1:8091:8091`.
- **A separate worker** has an address of its own: `myctx worker --unlock-listen 127.0.0.1:8092`. `myctx serve --with-worker` needs only one.
- **Give myctx a user of its own.** Another program of the same user can read what myctx can read.

<a name="transport"></a>

## 2. Save the transport key

At its first start, myctx makes a small key pair, the transport key. It works like the host key of SSH: the other machine encrypts the main key with the public half, and only this server can open it. So another program that takes the port gets a text that it cannot open.

Show the public half on the server, and save it on the other machine as `server.pub`:

```sh
sudo -u myctx myctx transport-key
# With Docker
docker compose exec myctx myctx transport-key
```

- **The private half is in `/var/lib/myctx/transport.key`.** Only the user of myctx can read it. `transport_key_file` in `[secrets]` names another place. It is a post-quantum `age` key, like the main key. A server and a worker with the same folder use the same one.
- **It does not belong into a backup.** `backup-manifest` leaves it out.
- **myctx takes the main key only in this form.** It refuses one that is not encrypted, or is encrypted for another server.

By hand, this is enough at each start:

```sh
age -a -R server.pub main.key | ssh server curl -sS --data-binary @- http://127.0.0.1:8091/unlock
```

## 3. Make a login that can do only this

On the server, save this as `/usr/local/bin/myctx-unlock`. Only root may change it:

```sh
#!/bin/sh
case "${SSH_ORIGINAL_COMMAND:-}" in
  status) exec curl -sS --max-time 10 http://127.0.0.1:8091/status ;;
  unlock) exec curl -sS --fail-with-body --max-time 30 --data-binary @- http://127.0.0.1:8091/unlock ;;
  program) exec sudo /usr/local/sbin/myctx-program ;;
  *) echo "use status, unlock or program" >&2; exit 1 ;;
esac
```

Make a user for it, and allow the SSH key of the other machine only this script, in `authorized_keys`:

```text
restrict,command="/usr/local/bin/myctx-unlock" ssh-ed25519 AAAA... other machine
```

So this login cannot read `config.toml` or reach the database. For a separate worker, add two more lines with port 8092 and names of their own. Without step 5, leave out the line for `program`.

## 4. Send the key at each start

On the other machine, a folder such as `/etc/myctx-unlock` has `main.key`, `server.pub` and an empty file `seen`. Only the user of this script can read it:

```sh
#!/bin/sh
set -eu
cd "${1:-/etc/myctx-unlock}"
state=$(ssh myctx status)
if [ -z "$(find seen -mmin -15)" ]; then
  echo "The server did not answer for 15 minutes. If it is still yours, run: touch seen" >&2
  exit 1
fi
if [ "$state" = waiting ]; then
  age -a -R server.pub main.key | ssh myctx unlock
fi
touch seen
```

- **Run it each minute,** for example with a systemd timer, and let it tell you when it fails.
- **It sends nothing after a long break,** because somebody may have taken the server. Then look first. Choose the time so that a normal restart fits in. The break also counts if the other machine was off.
- **`myctx` is a name in the SSH settings** of this user, with the address, the user and the key of step 3. Save the host key of the server once, and set `StrictHostKeyChecking yes`.

<a name="program"></a>

## 5. Check the program too, if you want

systemd knows which process is myctx, and Linux shows which program this process was started from. On the server, save this as `/usr/local/sbin/myctx-program`. It runs as root, because nobody else may look:

```sh
#!/bin/sh
pid=$(systemctl show -p MainPID --value myctx)
sha256sum < "/proc/$pid/exe"
```

Allow the login of step 3 to run it, with `visudo`:

```text
myctx-unlock ALL=(root) NOPASSWD: /usr/local/sbin/myctx-program
```

**Each release has a signed list of the hashes of its programs,** `SHA256SUMS`. GitHub signs it when our release workflow runs, as for [the program itself](../../SECURITY.md#verify-a-linux-binary). The other machine needs `gh` for it, logged in to any GitHub account. Put these lines before the one with `age`:

```sh
  running=$(ssh myctx program | cut -d ' ' -f 1)
  trusted() { grep -qxF "$running  myctx-linux-x86_64" SHA256SUMS; }   # or myctx-linux-arm64
  if ! trusted; then
    gh release download --repo ownrun/myctx --pattern SHA256SUMS --output new --clobber
    gh attestation verify new --repo ownrun/myctx --signer-workflow ownrun/myctx/.github/workflows/release.yml
    mv new SHA256SUMS
    trusted
  fi
```

Start with an empty file `SHA256SUMS`. If the program that runs is not in the list, the script gets the list of the newest release and checks its signature. If the program is not in that list either, the script stops and sends nothing.

- **It finds a wrong or changed program,** also if the file on the disk is the right one again.
- **Nobody has to do anything for an update to the newest release.** From then on, the script refuses the older one.
- **With Docker,** the image has the same program. Only the first line of `myctx-program` is another one: `pid=$(docker inspect -f '{{.State.Pid}}' myctx)`, with the name of your container.
- **If you build myctx yourself,** there is no such signature. Put the hash of your own build into `SHA256SUMS` in the same form, and leave out the lines with `gh` and `mv`.
- **The signature says who built the program, not who answers.** Root on the server can still send the right hash for a wrong program.
- **It does not replace the transport key,** because myctx can stop between the check and the sending.

## What it does not stop

| Question | What answers it | What it does not stop |
| --- | --- | --- |
| Is it my server? | The SSH host key, and the address that the other machine connects to | Somebody who has the disk and also takes over the address |
| Was it in other hands? | The time that it was away | Somebody who is fast |
| Can only myctx open what I send? | The transport key | Root, another program of the same user, or somebody with the disk |
| Is it a program from our release? | The hash and the signed list of step 5 | Root, who can also change the answer, and a debugger of the same user |

<a name="tpm"></a>

**Nothing on the server itself can stop root.** Root can change each answer, and can read the keys from the memory of myctx later. Only a chip that root does not control can show what was started:

- **A TPM can hold the transport key,** and give it out only if the machine started the same system as before. If somebody changed it, nobody can open what the other machine sends. This also helps against a stolen disk.
- **The TPM must see the whole system, also the program files.** Many systems measure only the kernel. Then a changed myctx is not noticed.
- **It does not help against somebody who becomes root later,** while the right system runs.

The steps for a TPM are still missing here. `transport_key_file` can name a file that systemd got from the TPM, so the key is sent in the same way.

## If something happens

| What | What to do |
| --- | --- |
| The server was away for too long | Find out why. Then run `touch seen` |
| myctx refuses the key, because the transport key is another one | This is right after a restore or a new installation. Otherwise find out why first. Then do step 2 again |
| myctx cannot start, because another program has the port | Stop that program. It may have the encrypted main key. It cannot open it, but it can send it again later, and can open it with the disk. So delete `transport.key`, restart myctx and do step 2 again |
| The other machine is lost or broken | Send the key by hand, as in step 2, with your copy |
| Somebody has the other machine | [Replace the main key](../decisions/0025-key-from-outside.md#replace), and remove its SSH key from the server. With a copy of the config, they can also open all secrets in it |
