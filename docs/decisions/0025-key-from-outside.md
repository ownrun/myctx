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

### 2.2 myctx runs and waits

| Step | What the server does | `/healthz` | `/readyz` |
| --- | --- | --- | --- |
| Waiting | Has read the open part. Does not connect to the database and answers nothing else | 200 | 503, `waiting_for_key` |
| Running | Has the secrets and works as usual | 200 | 200, `ready` |

Each part has one task:

- **systemd or Docker** starts myctx, and starts it again after a crash.
- **myctx** waits for the key, takes it, deletes it and starts its work.
- **Whoever brings the key** does so only when myctx says that it waits.

The key comes as a file in a folder in memory, which `wait_for_key_in` names:

- **myctx looks once a second.** It reads `config.toml` again with each key, because somebody may have changed it in the meantime. Then it deletes the key.
- **A wrong key is deleted too,** and so is one with which the settings have an error, such as a missing name. The log says why, and myctx goes on waiting.
- **After a crash or a restart it waits again.** The key is never kept for later.
- **Only one source for the key.** If `MYCTX_MAIN_KEY` or `MYCTX_MAIN_KEY_FILE` is set too, the server does not start.

### 2.3 The worker

**One process is the recommended setup:** `myctx serve --with-worker` takes one key, and the background jobs use what it opened. The image does this by default.

**A separate `myctx worker` waits in the same way, with a file of its own.** The two cannot share one file, because the first deletes it before the second has read it. Both use the same folder:

| File | Meaning |
| --- | --- |
| `server.waiting`, `worker.waiting` | Locked while the program waits. The lock ends with the program, also after `kill -9` |
| `server.key`, `worker.key` | The key, until the program has looked at it |
| `server.refused`, `worker.refused` | Why the program refused the last key |

If only the worker crashes, only the worker waits. The server does not pass the key on. It would have to keep it all the time for that, and now it forgets it after the start.

### 2.4 Who brings the key

`myctx unlock` reads the key from its input and gives it to the server, the worker or both, whoever waits. It succeeds only if they accepted the key, and otherwise says why not. If nobody looks at the key within 10 seconds, it deletes the key again. Without a key it only answers `waiting` or `not waiting`. The image has no shell, so without this command nobody could bring a key into a container.

- **A person:** `ssh server myctx unlock < key`.
- **Another machine:** [a short script](../../self-hosting/unlock/bring-key.sh) asks every 30 seconds whether the server waits, and brings the key over SSH. The other machine connects to the server, never the other way round, so the server has no login for it.
- **A TPM:** this needs no waiting. systemd opens the key with the chip and gives it to myctx as a file in memory, which `MYCTX_MAIN_KEY_FILE` names.

The other machine has an SSH key of its own, which can do one thing. Its line in `authorized_keys` is `restrict,command="/usr/local/bin/myctx unlock" ssh-ed25519 ...`. Without that, the login could read `config.toml`, open it with the key and reach the database.

The script follows three rules:

- **If the server was away for too long, it gets no key** until a person starts the script again. Somebody may have taken it. [Mandos](https://www.recompile.se/mandos/man/intro.8mandos) does the same for encrypted disks.
- **Nothing may start the script automatically,** such as `Restart=always` or the start of the other machine. It forgets how long the server was away when it ends, and a server that was gone for days would get the key.
- **If the server does not stay up with the key, the script waits twice as long before each new try.** In the first trial the database was missing, and the script brought the key every three seconds without end.

## 3. What it protects

| Somebody has | What they get |
| --- | --- |
| The disk, a snapshot or a backup of the server | The open settings, and all that [is still in the clear beside them](#beside) |
| The other machine | The main key. Its login can only bring a key, not read the settings or reach the database |
| A backup of the server and the other machine | Everything in that backup |
| A copy of the server at the same address, with its SSH host key | **The key, if the script still trusts it.** The time limit makes this harder, but does not prevent it |
| Root on the running server | Everything, because the secrets are in its memory |

So keep no backup of the server on the machine that has the key.

<a name="beside"></a>

**The encrypted part alone is not enough.** These are in the clear on the disk of our own installations today, and must leave it before a stolen disk has no secret:

- **The login of the database owner.** It is in `DATABASE_URL`, `CONTEXT_OWNER_PASSWORD` and `POSTGRES_PASSWORD` of the installer, and in `secrets/owner_url` of the Docker setup. An update needs it for the migrations, and the clean-up each night.
- **The password of the server,** which the installer also gives to `db bootstrap` as `MYCTX_MCP_PASSWORD`.
- **The main key,** in `MYCTX_MAIN_KEY` or the file of `MYCTX_MAIN_KEY_FILE`.
- **The private keys of encrypted file stores,** which still come from variables.

It protects secrets, nothing else. A database and files on the same disk need an encrypted disk.

## 4. Alternatives

- **Encrypt the whole file.** Then the health check, the address on which the server waits and the paths for the backup need the key too.
- **A second file for the secrets, with the same tables.** Then two files have to be put together, and entries of a list such as `[[auth.providers]]` have no name by which they fit. 0024 refused a second file too.
- **Encrypt each value.** With a post-quantum key, one short secret becomes about 2.3 KB for one key, and more for two. All secrets together are about 4.5 KB for both.
- **myctx fails without the key, and systemd or Docker starts it again and again.** This needs a little less code, and a trial with systemd and a small program in the place of myctx worked. But systemd must never give up, Docker waits longer after each failure, and the log fills with failed starts. Above all, nobody can tell a missing key from a broken start, or learn whether the key was accepted.
- **systemd hands the key over with `LoadCredential` and deletes the file.** This worked in the same trial. But systemd keeps a copy in memory as long as the service runs, and Docker has no such thing.
- **A key of its own for `[secrets]`, with the main key as one of the secrets.** Then somebody with the other machine and a backup of the database, but without `config.toml`, opens nothing. This key could also change without `myctx db key reseal`. It costs one more key to keep, and the goal was a single one. **This is still open for the owner to choose.**
- **Change nothing in myctx, and let the other machine put the whole settings into `/run`.** This works with systemd today. But a container has no such unit, nobody learns whether the settings arrived, and the other machine has to know how each installation starts.
- **Let the other machine start and stop myctx and remove the key.** Then its login can do more than bring a key. If its connection breaks halfway, the key stays. The server can delete it at the right moment by itself.
- **Let the server ask the other machine for the key.** Then the server needs a login for it, and that is on the stolen disk.

## 5. Consequences

- **If the other machine is down, the server stays down after a restart** until somebody brings the key by hand.
- **The daily clean-up has to move.** It is a process of its own, runs as the database owner and reads the S3 keys from the settings. With an encrypted part it would need the key every night. So it has to run in the worker, which has the secrets already. That changes who may delete, and needs a decision of its own before this one is complete. The login of the owner then has to leave the disk as well.
- **Commands that read secrets need the key while they run,** such as `doctor` or `verify-blobs`. They take it from `MYCTX_MAIN_KEY_FILE`. But the server refuses that variable beside `wait_for_key_in`, so it must be set only for the command.
- **`backup-manifest` and `healthcheck` work without the key.**
- **To change one secret, somebody encrypts the whole list again.** They need the list from a password manager, or a key that opens the old one.
- **A new main key means encrypting the list again** as well as `myctx db key reseal`.
- **The folder for the key has to be in memory.** Otherwise a deleted key can still be found on the disk. The prototype does not check this.

<a name="building"></a>

## 6. Building it

The prototype has the names, the encrypted part, the waiting, `myctx unlock` and the script. In a trial with a real database:

- A second machine brought the key over SSH, with a login that had only the one command. Other commands and a tunnel to the database did not work.
- The script asked every two seconds there, and the server was ready after about three, also after `kill -9`.
- A separate worker got its key while the server ran, and also when both waited at the same moment.
- Wrong keys, a list that was encrypted again in the meantime and a missing name were refused with the reason.
- While it waited, the server had no connection to the database. No key or secret was in the log.
- An encrypted part made by `age` 1.3.2 opened.

Each step is a pull request of its own:

1. Names and the encrypted part, for the server and for commands.
2. Waiting, `myctx unlock`, and a check that the folder is in memory.
3. The private keys of encrypted file stores as names in `[secrets]`. This is step 5 of 0024, and their variables go away.
4. The daily clean-up in the worker, after its own decision.
5. An update without the login of the owner on the disk.
6. The guide, with the script, a unit for systemd, containers and the way with a TPM.

Not tried yet: containers, above all two that share the folder, a real reboot, a TPM, an S3 store and a longer time.
