# Let the server wait for a key that is not on its disk

**Proposed.** The merge also decides [two choices](#choices).

## 1. Context

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets of the server as plain text. Whoever has the disk, a snapshot of it or a backup of the file has the password of the database, the S3 keys and the tokens.

Encrypting the file alone does not help. If the key is on the same disk, a thief has both. [Matomo](https://github.com/matomo-org/matomo/issues/15768) declined to encrypt its settings for this reason. So the key has to come from somewhere else at each start, and the server has to wait for it.

This is for people who rent a server or fear that somebody takes it, above all if the database is on another machine. Most people do not need it.

## 2. Decision

**A part of `config.toml` can be encrypted. The server then starts in two steps: it waits for the key, takes it, and starts.** Without an encrypted part, nothing changes.

### 2.1 One file with an open and an encrypted part

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = { secret_name = "database" }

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

The encrypted part is a flat list of names and values:

```toml
database = "postgresql://myctx_mcp:made-up-password@db.example.com/context"
```

- **Nothing is merged, and nothing overrides anything.** A setting has either its value or a name.
- **Plain text stays allowed,** as for the token above. So automation with its own store for secrets needs no extra step.
- **The standard tool `age` encrypts the list,** with public keys only: `age -a -r MAIN -r RESTORE secrets.toml`. The main key and the restore key open it, as they open the data key in the database.

### 2.2 myctx runs and waits

- **systemd or Docker** starts myctx, and starts it again after a crash.
- **myctx** waits for the key, takes it, deletes it and starts its work.
- **Whoever brings the key** does so only when myctx says that it waits.

While it waits, the server has read only the open part. It does not connect to the database. `/healthz` works, `/readyz` says `waiting_for_key`, and nothing else answers.

- **The key is a file in a folder in memory,** which `wait_for_key_in` names. myctx looks for it once a second, and deletes it also if it is wrong. Then it says why and goes on waiting.
- **After a crash or a restart it waits again.** It never keeps the key for later.
- **Server and worker in one process need one key.** This is the recommended setup, and the image does it by default.
- **A separate `myctx worker` waits in the same way, with a file of its own.** With a shared file, the first would delete it before the second has read it. The server does not pass the key on, because then it would have to keep it.

### 2.3 Who brings the key

**`myctx unlock` reads the key from its input and gives it to whoever waits.** It succeeds only if they accepted the key, and otherwise says why not. Without a key, it only says whether somebody waits.

- **A person:** `ssh server myctx unlock < key`.
- **Another machine:** a short script asks regularly whether the server waits, and brings the key over SSH. The server has no login for that machine.
- **A TPM:** systemd opens the key with the chip and gives it to myctx as a file in memory, which `MYCTX_MAIN_KEY_FILE` names. This needs no waiting.

Rules for the script:

- **Its login can do one thing.** In `authorized_keys`, it has `restrict,command="/usr/local/bin/myctx unlock"`. Otherwise it could read `config.toml`, open it with the key and reach the database.
- **If the server was away for too long, it gets no key** until a person starts the script again. Somebody may have taken it. [Mandos](https://www.recompile.se/mandos/man/intro.8mandos) does the same for encrypted disks.
- **Nothing starts the script automatically,** because it forgets how long the server was away.

<a name="choices"></a>

## 3. Two choices that the merge decides

### 3.1 How a setting names its secret

**Recommended: `{ secret_name = "database" }`, with strict rules.**

- A text is always the value itself. A table has this one key and nothing else.
- A name has only small letters, digits and `_`. So nearly every real secret in this place is refused, and the error does not show it.
- Names and list match one to one. A missing, a doubled and an unused name are errors. This also finds a name without its braces, if the list still has the secret.
- All that needs no key is checked before the server waits.

Two names that somebody swapped are not found.

**Why not `"{{ database }}"`:** with a typo it is still a text, so it could be used as the password. This happened to [Vector](https://github.com/vectordotdev/vector/issues/25849) with a similar form. Ansible and Helm also replace `{{ }}` themselves.

**The closest other form is `{ encrypted = true }`,** with the path of the setting in the list, such as `server.db_url`. Then nobody can swap names. But after renaming a setting, a store or a sign-in provider, somebody has to encrypt the whole list again.

### 3.2 One key or two

**Recommended: the main key also opens the settings.** Then there is one key to keep.

**For a second key,** with the main key as one of the secrets in the list: whoever has the other machine and a backup of the database, but not `config.toml`, could open nothing. This key could also change without `myctx db key reseal`. It is the better choice if the other machine can reach backups of the database.

## 4. What it protects

| Somebody has | What they get |
| --- | --- |
| The disk, a snapshot or a backup of the server | The open settings, and [what is still in the clear beside them](#beside) |
| The other machine | The main key. Its login can only bring a key |
| The other machine and a backup of the server | Everything in that backup |
| A copy of the server at the same address, with its SSH host key | **The key, if the script still trusts it.** The time limit makes this harder, but does not prevent it |
| Root on the running server | Everything, because the secrets are in its memory |

So keep no backup on the machine that has the key. A database and files on the same disk need an encrypted disk.

<a name="beside"></a>

**The encrypted part alone is not enough.** These are in the clear in our own installations, and must leave the disk too:

- **The login of the database owner.** The clean-up needs it each night, and an update for the migrations.
- **The passwords that the installer keeps** to set up the database.
- **The main key** in `MYCTX_MAIN_KEY` or `MYCTX_MAIN_KEY_FILE`.
- **The private keys of encrypted file stores,** which still come from variables.

## 5. Alternatives

- **Encrypt the whole file.** Then the health check and the paths for the backup need the key too.
- **A second file with the same tables.** Then two files have to be merged. 0024 refused a second file too.
- **Encrypt each value.** With a post-quantum key, one short secret becomes about 2.3 KB.
- **myctx fails without the key, and systemd or Docker starts it again and again.** This is a little less code. But nobody can tell a missing key from a broken start, or learn whether the key was accepted.
- **systemd hands over the key and deletes the file.** It keeps a copy in memory as long as the service runs, and Docker has no such thing.
- **The server asks the other machine for the key.** Then its login for that machine is on the stolen disk.

## 6. Consequences

- **If the other machine is down, the server stays down after a restart** until somebody brings the key.
- **The daily clean-up has to move into the worker.** It is a process of its own and would need the key every night. This changes who may delete, so it needs a decision of its own.
- **Commands that read secrets need the key while they run,** such as `doctor`. `healthcheck` and `backup-manifest` do not.
- **To change one secret, or the main key, somebody encrypts the whole list again.**

## 7. Building it

A prototype ran with a real database. Another machine brought the key over SSH, also after `kill -9` and for a separate worker. It does not have the strict rules of 3.1 yet. Not tried: containers, a real reboot, a TPM and an S3 store.

1. Names and the encrypted part.
2. Waiting, `myctx unlock`, and a check that the folder is in memory.
3. The private keys of encrypted file stores. This is step 5 of 0024, and their variables go away.
4. The clean-up in the worker, after its own decision.
5. An update without the login of the owner on the disk.
6. The guide, with the script, containers and the way with a TPM.
