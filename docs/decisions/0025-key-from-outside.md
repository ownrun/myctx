# Let the server wait for a key that is not on its disk

**Proposed.** [Building it](#building) says what the prototype has and what is missing.

## 1. Context

Since [0024](0024-one-settings-file.md), `config.toml` has all secrets of the server as plain text. Whoever has the disk, a snapshot of it or a backup of the file has the address and the password of the database, the S3 keys and the tokens.

Encrypting the file alone does not change that. If the key is on the same disk, a thief has both. Other projects refuse to encrypt their settings for this reason, such as [Matomo](https://github.com/matomo-org/matomo/issues/15768). So the key has to come from somewhere else each time the server starts, and the server has to wait for it.

This is for people who rent a server or fear that somebody takes it, above all if the database is on another machine. Most people do not need it.

## 2. Decision

**A part of `config.toml` can be encrypted. The server then starts in two steps: it waits for the key, takes it, and starts.** Without an encrypted part, nothing changes.

### 2.1 One file with an open and an encrypted part

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = { secret = "database" }

[embeddings.profiles.default]
provider = "bge-m3"
host = "deepinfra"
token = "made-up-token"

[secrets]
wait_for_key_in = "/run/myctx"
encrypted = """
-----BEGIN AGE ENCRYPTED FILE-----
...
-----END AGE ENCRYPTED FILE-----
"""
```

- **The encrypted part is a list of names and values,** such as `database = "postgresql://..."`. Where a secret belongs, the open part has its name.
- **Nothing is merged, and nothing overrides anything.** A setting has either its value or a name. If the name is missing in the list, the server does not start and says which setting it is.
- **Plain text stays allowed,** as for the token above. So automation that has a store of its own for secrets needs no extra step.
- **The standard tool `age` encrypts it,** with public keys only: `age -a -r MAIN -r RESTORE secrets.toml`. myctx needs no command for that. The main key and the restore key open it, as they open the data key in the database.
- **`config.toml` with names only has no secret in it,** so everybody on the machine may read it.

### 2.2 Two steps

| Step | What the server does | `/healthz` | `/readyz` |
| --- | --- | --- | --- |
| Waiting | Has read the open part. Does not connect to the database and answers nothing else | 200 | 503, `waiting_for_key` |
| Running | Has the secrets and works as usual | 200 | 200, `ready` |

- **The server looks for the key in a folder in memory,** once a second. It reads the file, deletes it, and only then checks the key. That the file is gone is the signal that the key arrived.
- **A wrong key is deleted too.** The log says so, and the server goes on waiting.
- **After a crash or a restart it waits again.** The key is never kept for later.
- **The server and a separate worker each get the key,** because whoever takes it deletes it: `server.key` and `worker.key`.
- **Only one source for the key.** If `MYCTX_MAIN_KEY` or `MYCTX_MAIN_KEY_FILE` is set too, the server does not start.

### 2.3 Who brings the key

`myctx unlock` reads the key from its input and refuses one that does not open the secrets. It puts the key into the folder and waits until the server has taken it. If nobody takes it within 10 seconds, it deletes the key again and fails. The image has no shell, so without this command nobody could bring a key into a container.

- **A person:** `ssh server myctx unlock < key`.
- **Another machine:** [a short script](../../self-hosting/unlock/bring-key.sh) looks every 30 seconds whether the server waits, and brings the key over SSH. The other machine connects to the server, never the other way round, so the server has no login for it.
- **A TPM:** this needs no waiting. systemd opens the key with the chip and gives it to myctx as a file in memory, which `MYCTX_MAIN_KEY_FILE` names.

The script follows two rules:

- **If the server was away for too long, it gets no key** until a person starts the script again. Somebody may have taken it. [Mandos](https://www.recompile.se/mandos/man/intro.8mandos) does the same for encrypted disks.
- **If the server does not get ready with the key, the script waits twice as long before each new try.** In the first trial the database was missing, and the script brought the key every three seconds without end.

## 3. What it protects

| Somebody has | What they get |
| --- | --- |
| The disk, a snapshot or a backup of the server | The open settings. No secret, and not the address of the database |
| The other machine | The main key, but not the settings or the database |
| A backup of the server and the other machine | Everything in that backup |
| A copy of the server at the same address, with its SSH host key | **The key, if the script still trusts it.** The time limit makes this harder, but does not prevent it |
| Root on the running server | Everything, because the secrets are in its memory |

So keep no backup of the server on the machine that has the key.

It protects the secrets in the settings, nothing else. A database and files on the same disk need an encrypted disk.

## 4. Alternatives

- **Encrypt the whole file.** Then the health check, the address on which the server waits and the paths for the backup need the key too.
- **A second file for the secrets, with the same tables.** Then two files have to be put together, and entries of a list such as `[[auth.providers]]` have no name by which they fit. 0024 refused a second file too.
- **Encrypt each value.** With a post-quantum key, one short secret becomes about 2.3 KB for one key, and more for two. All secrets together are about 4.5 KB for both.
- **Change nothing in myctx, and let the other machine put the whole settings into `/run`.** This works with systemd today. But a container has no such unit, nobody learns whether the settings arrived, and the other machine has to know how each installation starts.
- **Let the other machine start and stop myctx and remove the key.** If its connection breaks halfway, the key stays. The server can delete it at the right moment by itself.
- **Let the server ask the other machine for the key.** Then the server needs a login for it, and that is on the stolen disk.

## 5. Consequences

- **If the other machine is down, the server stays down after a restart** until somebody brings the key by hand.
- **The daily clean-up has to move.** It is a process of its own, runs as the database owner and reads the S3 keys from the settings. With an encrypted part it would need the key every night. So it has to run in the worker, which has the secrets already. That changes who may delete, and needs a decision of its own before this one is complete.
- **Commands that read secrets need the key while they run,** such as `doctor` or `verify-blobs`. They take it from `MYCTX_MAIN_KEY_FILE`. But the server refuses that variable beside `wait_for_key_in`, so it must be set only for the command.
- **`backup-manifest` and `healthcheck` work without the key.**
- **To change one secret, somebody encrypts the whole list again.** They need the list from a password manager, or a key that opens the old one.
- **A new main key means encrypting the list again** as well as `myctx db key reseal`.
- **The folder for the key has to be in memory.** Otherwise a deleted key can still be found on the disk. The prototype does not check this.

<a name="building"></a>

## 6. Building it

The prototype has the names, the encrypted part, the waiting, `myctx unlock` and the script. In a trial, a second machine brought the key over SSH. The script looked every two seconds there, and the server was ready after about three, also after `kill -9`. It took a wrong key away, had no connection to the database while it waited, and wrote no secret to the log. An encrypted part made by `age` 1.3.2 opened.

Each step is a pull request of its own:

1. Names and the encrypted part, for the server and for commands.
2. Waiting, `myctx unlock`, and a check that the folder is in memory.
3. The private keys of encrypted file stores as names in `[secrets]`. This is step 5 of 0024, and their variables go away.
4. The daily clean-up in the worker, after its own decision.
5. The guide, with the script, a unit for systemd, containers and the way with a TPM.

Not tried yet: a container, a real reboot, a TPM, an S3 store and a separate worker over a longer time.
