# Start myctx with a key from a second VM

**Not built yet.** This guide uses what [decision 0025](../decisions/0025-key-from-outside.md) proposes: the encrypted config, the main key and [the two endpoints](../decisions/0025-key-from-outside.md#endpoints) that take it.

On a rented server, the provider has the disk and its snapshots. So the main key is not on that server. A second VM has it, and sends it at each start:

```mermaid
flowchart LR
    accTitle: Two VMs at two providers
    accDescr: The server is a VM at the first provider. Its disk has the encrypted config, but not the main key. The second VM is at another provider. It has the main key, but not the config. It sends the main key at each start. So neither provider can open the secrets from the disk alone.
    subgraph B["Second VM, provider B"]
        MK["Main key"]
    end
    subgraph A["Server, provider A"]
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
| The disk or a snapshot of the server | No secret of the config |
| The disk or a snapshot of the second VM | Nothing. It has the main key, but no config |
| Both, for example because both are in one account | All secrets |
| The memory of the running server, as its provider can have | All secrets |

**You need:**

- The encrypted part in [`config.toml`](../decisions/0025-key-from-outside.md#config), and a copy of the main key that is on neither VM.
- **A second VM at another provider, or at least in another account.** Then nobody has both the encrypted config and the main key. It can be very small, and one can serve several servers. A computer at home works too. Use it for nothing else, and let nobody log in to it from the server.
- `age` 1.3.0 or newer on the second VM, and `curl` on the server. No TPM and no special VM.

## 1. Let myctx wait for the key

Add the address to `config.toml`, and restart myctx:

```toml
[secrets]
unlock_listen = "127.0.0.1:8091"
```

- **Never give the reverse proxy this address.** Nobody on the internet may reach it.
- **In containers** it is `0.0.0.0:8091`. Publish it only on the server itself: `127.0.0.1:8091:8091`.
- **A separate worker** has an address of its own, such as `127.0.0.1:8092`.
- **Give myctx a user of its own.** Another program of the same user can read what myctx can read.

<a name="transport"></a>

## 2. Save the transport key

The second VM encrypts the main key with the [transport key](../decisions/0025-key-from-outside.md#transport) of this server, so that no other program can open it. Show its public half on the server, and save it on the second VM as `server.pub`:

```sh
sudo -u myctx myctx transport-key
# With Docker
docker compose exec myctx myctx transport-key
```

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

Make a user for it, and allow the SSH key of the second VM only this script, in `authorized_keys`:

```text
restrict,command="/usr/local/bin/myctx-unlock" ssh-ed25519 AAAA... second VM
```

So this login cannot read `config.toml` or reach the database. For a separate worker, add two more lines with port 8092 and names of their own. Without step 5, leave out the line for `program`.

## 4. Send the key at each start

On the second VM, a folder such as `/etc/myctx-unlock` has `main.key`, `server.pub` and an empty file `seen`. Only the user of this script can read it:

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
- **It sends nothing after a long break,** because somebody may have taken the server. Then look first. Choose the time so that a normal restart fits in. The break also counts if the second VM was off.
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

**Each release has a list of the hashes of its programs,** `SHA256SUMS`. On the second VM, put these lines before the one with `age`:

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

- **Ordinary notes stay readable on the disk of the server,** because they are not encrypted in the database. Whoever wants to protect them too encrypts the disk and opens it at each start. The system does that, not myctx, and this guide has no steps for it.
- **The memory of a running server has all secrets.** Root and the provider can read it.
- **Without the second VM, a running myctx goes on.** Only the next start waits, until the VM is back or a person sends the key. Two such VMs are possible.

| Question | What answers it | What it does not stop |
| --- | --- | --- |
| Is it my server? | The SSH host key, and the address that the second VM connects to | Somebody who has the disk and also takes over the address |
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
| The second VM is lost or broken | Send the key by hand, as in step 2, with your copy |
| Somebody has the second VM | [Replace the main key](../decisions/0025-key-from-outside.md#replace), and remove its SSH key from the server. With a copy of the config, they can also open all secrets in it |
