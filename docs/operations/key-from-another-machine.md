# Start myctx with a key from a second machine

This guide uses the [encrypted settings](secrets.md#encrypted-settings) and the [private listener](../decisions/0025-key-from-outside.md#endpoints).

**This protects the settings you encrypt when somebody copies the disk.** Move secrets out of plain text and keep the main key and offline copies off the server. A running server has the opened values in memory.

On a rented server, the provider has the disk and its snapshots. So the main key is not on that server. A second machine has it, and sends it at each start. The best one is a small computer at home:

```mermaid
flowchart LR
    accTitle: A rented server and a computer at home
    accDescr: The server is a VM at a provider. Its disk has the encrypted config, but not the main key. The second machine is at home. It has the main key, but not the config. It connects to the server over SSH and sends the main key at each start. So the provider cannot open the secrets from the disk alone.
    subgraph B["Second machine, at home"]
        MK["Main key"]
    end
    subgraph A["Server, at a provider"]
        C["Encrypted config,<br/>data"]
    end
    MK -- "at each start,<br/>over SSH" --> C
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class MK key
    class C data
```

| Somebody has | What they can open |
| --- | --- |
| The disk or a snapshot of the server | Plain settings and any keys left in files |
| The second machine | Nothing. It has the main key, but no config |
| Both | All secrets |
| The memory of the running server, as its provider can have | All secrets |

**You need:**

- The encrypted part in [`config.toml`](../decisions/0025-key-from-outside.md#config), and a copy of the main key that is on neither machine.
- **A second machine.** It can be very small, and one can serve several servers:
  - **A computer at home** is the best choice. It connects to the server and never the other way round, so it needs no open port and no fixed address, and no provider can read it. Encrypt its disk, because somebody can steal it.
  - **A VM at another provider,** or at least in another account, works too. Then you trust two providers.
  - **Use it for little else,** and let nobody log in to it from the server. **Never keep a readable backup of the server on it.** Then whoever has this one machine has everything.
- `age` 1.3.0 or newer on the second machine, and `curl` on the server. No TPM and no special VM.

## 1. Let myctx wait for the key

Set the address in the existing `[secrets]` table of `config.toml`. Leave `--key-file` off the service command. Start myctx and let it wait.

```toml
[secrets]
unlock_listen = "127.0.0.1:8091"
```

- **Never give the reverse proxy this address.** Nobody on the internet may reach it.
- **In containers** it is `0.0.0.0:8091`. Publish it only on the server itself: `127.0.0.1:8091:8091`.
- **A separate worker** needs its own address. On a host use `myctx worker --unlock-listen 127.0.0.1:8092`. For a worker in Compose use `--unlock-listen 0.0.0.0:8092` and publish `127.0.0.1:8092:8092`. Send the key to both processes. With `serve --with-worker` send it once.
- **Give myctx a user of its own.** Another program of the same user can read what myctx can read.

<a name="transport"></a>

## 2. Save the transport key

At the first start in waiting mode, myctx creates `/var/lib/myctx/transport.key`. To change the path set `transport_key_file` in `[secrets]`. The service needs a private writable directory. Keep this file out of backups. Processes sharing the file use the same public key. With separate files, save and use the right public key for each process.

The second machine encrypts the main key with the [transport key](../decisions/0025-key-from-outside.md#transport) of this server. Keep its private half readable only by the service. Show its public half on the server, and save it on the second machine as `server.pub`:

```sh
sudo -u myctx_runtime myctx transport-key
# With Docker
docker compose exec -T myctx myctx transport-key
```

By hand, this is enough at each start:

```sh
age -a -R server.pub main.key | ssh -T server curl -sS --fail-with-body --max-time 30 --data-binary @- http://127.0.0.1:8091/unlock
```

Read `GET /status` at the private address for `waiting` or `running`. A successful `POST /unlock` means the settings opened. It does not tell you whether the database and stores passed their checks. While waiting, the server answers `/healthz` but its local `/readyz` answers 503 with `waiting_for_key`. Check readiness again after sending the key.

After a reboot myctx can wait for the database, but it can exit if S3 is still unreachable. Once S3 is available, check that each process has restarted. If you unlock by hand, send the key again to each waiting process and check readiness.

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

Make a user for it, and allow the SSH key of the second machine only this script, in `authorized_keys`:

```text
restrict,command="/usr/local/bin/myctx-unlock" ssh-ed25519 AAAA... second machine
```

So this login cannot read `config.toml` or reach the database. For a separate worker, add two more lines with port 8092 and names of their own. Without step 5, leave out the line for `program`.

## 4. Send the key at each start

On the second machine, a folder such as `/etc/myctx-unlock` has `main.key`, `server.pub` and an empty file `seen`. Only the user of this script can read it:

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
- **It sends nothing after a long break,** because somebody may have taken the server. Then look first. Choose the time so that a normal restart fits in. The break also counts if the second machine was off.
- **`myctx` is a name in the SSH settings** of this user, with the address, the user and the key of step 3. Save the host key of the server once, and set `StrictHostKeyChecking yes`.

<a name="program"></a>

## 5. Check the program too, if you want

**This helps only as long as you can trust the system of the server.** It finds a wrong version or a changed program file. But the server itself says what runs on it, so somebody with root can send the right answer for a wrong program. Only [a chip](#tpm) can help there.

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

**Each release has a list of the hashes of its programs,** `SHA256SUMS`. On the second machine, put these lines before the one with `age`:

```sh
  running=$(ssh myctx program | cut -d ' ' -f 1)
  trusted() { grep -qxF "$running  myctx-linux-x86_64" SHA256SUMS; }   # or myctx-linux-arm64
  if ! trusted; then
    curl -fsSL -o new https://github.com/ownrun/myctx/releases/latest/download/SHA256SUMS
    mv new SHA256SUMS
    trusted
  fi
```

Start with an empty file `SHA256SUMS`. If the program that runs is not in the list, the script gets the list of the newest release. If the program is not in that list either, the script stops and sends nothing.

- **It finds a wrong or changed program,** also if the file on the disk is the right one again.
- **Nobody has to do anything for an update to the newest release.** From then on, the script refuses the older one.
- **With Docker,** the image has the same program. Only the first line of `myctx-program` is another one: `pid=$(docker inspect -f '{{.State.Pid}}' myctx)`, with the name of your container.
- **If you build myctx yourself,** put the hash of your own build into `SHA256SUMS` in the same form, and leave out the lines with `curl` and `mv`.
- **It does not replace the transport key,** because myctx can stop between the check and the sending.

## Limits

- **Ordinary notes stay readable on the disk of the server,** because they are not encrypted in the database yet. Whoever wants to protect them too encrypts the disk and opens it at each start. The system does that, not myctx, and this guide has no steps for it.
- **The memory of a running server has all secrets.** Root and the provider can read it.
- **Without the second machine, a running myctx goes on.** Only the next start waits, until the machine is back or a person sends the key. Two such machines are possible.
- **If it sends the key by itself, it answers nearly every restart,** also a wrong one. A person who sends it by hand can ask first why the server restarted.

| Question | What answers it | What it does not stop |
| --- | --- | --- |
| Is it my server? | The SSH host key, and the address that the second machine connects to | Somebody who has the disk and also takes over the address |
| Was it in other hands? | The time that it was away | Somebody who is fast |
| Can only myctx open what I send? | The transport key | Root, another program of the same user, or somebody with the disk |
| Is it a program from our release? | The hash and the list of step 5 | Root, who can also change the answer, and a debugger of the same user |

<a name="tpm"></a>

**Nothing on the server itself can stop root.** Root can change each answer, and can read the keys from the memory of myctx. A TPM or a confidential VM can add more where there is one, because its chip shows what was started. Nothing here needs them, and the steps for them are not in this guide.

## If something happens

| What | What to do |
| --- | --- |
| The server was away for too long | Find out why. Then run `touch seen` |
| myctx refuses the key, because the transport key is another one | This is right after a restore or a new installation. Otherwise find out why first. Then do step 2 again |
| myctx cannot start, because another program has the port | Stop that program. It may have the encrypted main key. It cannot open it, but it can send it again later, and can open it with the disk. So delete `transport.key`, restart myctx and do step 2 again |
| The second machine is lost or broken | Send the key by hand, as in step 2, with your copy |
| Somebody has the second machine | [Replace the main key](../decisions/0025-key-from-outside.md#replace), and remove its SSH key from the server. With a copy of the config, they can also open all secrets in it |
