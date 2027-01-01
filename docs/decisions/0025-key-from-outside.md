# Let the server wait for a key that is not on its disk

**Proposed.** The merge also decides [two choices](#choices).

## 1. Why

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets as plain text. Whoever gets the disk or a backup of the file has them too. Encrypting the file with a key on the same disk does not help. So the key has to come from outside at each start.

This is for people who rent a server or fear that somebody takes it. Most people do not need it, and nothing changes for them.

## 2. Decision

**A part of `config.toml` can be encrypted. Then myctx waits after each start until somebody brings the key.**

### 2.1 The settings

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = { encrypted = true }

[embeddings.profiles.default]
provider = "bge-m3"
host = "deepinfra"
token = "made-up-token"        # plain text stays allowed

[secrets]
wait_for_key_in = "/run/myctx"
encrypted = """
-----BEGIN AGE ENCRYPTED FILE-----
...
-----END AGE ENCRYPTED FILE-----
"""
```

The encrypted part is a list with the same names as the settings:

```toml
server.db_url = "postgresql://myctx_mcp:made-up-password@db.example.com/context"
```

An entry in a list of settings has its `id` in the name, such as `auth.providers.login.client_secret`. The standard tool encrypts all this, and needs no private key for that: `age -a -r MAIN -r RESTORE list.toml`.

### 2.2 The way of the key

```mermaid
sequenceDiagram
    accTitle: How another machine brings the key
    accDescr: The other machine asks over SSH who waits. It then sends the key to myctx unlock, which gives it to the server and the worker. Each checks it and answers. Then both start and forget the key.
    participant O as Other machine
    participant U as myctx unlock
    participant S as Server
    participant W as Worker
    O->>U: SSH, without a key
    U-->>O: The server and the worker wait
    O->>U: SSH, with the key
    U->>S: Key
    S->>S: Check
    S-->>U: Accepted, or why not
    U->>W: Key
    W->>W: Check
    W-->>U: Accepted, or why not
    U-->>O: Both answers
    Note over S,W: Start, then forget the key
```

A person can do the same by hand: `ssh server myctx unlock < key`.

- **The key is never a file.** myctx listens at a Unix socket in the folder `wait_for_key_in`, and only while it waits.
- **The SSH login of the other machine can only run `myctx unlock`.** So it cannot read `config.toml` or reach the database.
- **If the server was away for too long, it gets no key** until a person agrees. Somebody may have taken it.
- **With a TPM,** systemd can give the key instead. Then myctx does not wait.

### 2.3 The states of the server and the worker

```mermaid
stateDiagram-v2
    accTitle: The states of a server or a worker
    accDescr: With an encrypted part, a program first waits for the key. A wrong key changes nothing. The right key lets it start, and it runs when the database is ready. After a crash or a restart it waits again.
    [*] --> Waiting: Start
    Waiting --> Waiting: Wrong key or wrong list
    Waiting --> Starting: Right key
    Starting --> Running: Database is ready
    Running --> Waiting: Crash or restart
```

| State | Server | Worker | Has the key |
| --- | --- | --- | --- |
| Waiting | `/healthz` works, `/readyz` says `waiting_for_key`, all else gets 503 | Runs no jobs | No |
| Starting | Waits for the database, without a limit | The same | Yes |
| Running | Works as usual | Works as usual | No |

**In one process,** `myctx serve --with-worker`, both have the same state and need one key. This is the simplest setup.

**As two processes, each has its own state,** and `myctx unlock` gives the key to all that wait:

- **Only the worker waits:** people can work. Connected accounts, semantic search and the contents of new files are behind until it has the key.
- **Only the server waits:** nobody can use myctx, but the jobs go on.

<a name="choices"></a>

## 3. Two choices that the merge decides

**How a setting says that it is encrypted.** Recommended: `{ encrypted = true }`.

- Nobody invents a name, so nobody can mistype it, mix up two of them or take it for the secret.
- The marks and the list must match exactly. Otherwise myctx says which setting is wrong, and does not show its value.
- The price: whoever renames a sign-in provider or a store has to encrypt the list again.

With `{ secret_name = "database" }`, this is not needed, but each name is one more thing that can be wrong. `"{{ database }}"` is a normal text if it has a typo, and [Vector](https://github.com/vectordotdev/vector/issues/25849) used such a text as the password.

**One key or two.** Recommended: the main key also opens the list, so there is one key to keep. But then the other machine has the key to all sensitive records. With a second key only for the list, it does not. That is better if the other machine is less safe than the server, or can reach backups of the database.

## 4. What it protects

**It protects a disk that somebody reads, not one that somebody changes.**

| Somebody has | What they get |
| --- | --- |
| The disk or a backup of the server | No secret from the list, but [what is beside it](#beside) |
| The other machine | The main key, but no data |
| The other machine and a backup | Everything in the backup |
| A way to change the disk, such as the provider of a rented server | The key at the next start, because they can replace myctx |
| Root on the running server | Everything |

<a name="beside"></a>

**These also have to leave the disk:** the login of the database owner, the passwords of the installer with `RAUTHY_KEY`, the main key, the private keys of encrypted file stores, and the dump, S3 keys and password of the backup.

## 5. Alternatives

- **Encrypt the whole file.** Then the health check and the backup need the key too.
- **Encrypt each value.** One short secret becomes about 4.5 KB.
- **A second file.** 0024 refused it, because both have to fit together.
- **Put the key into `/run` as a file that myctx deletes.** This works in the prototype. But after a crash at the wrong moment the key stays there.
- **Fail without the key, and let systemd or Docker try again.** Then nobody can tell a missing key from a broken start.

## 6. Consequences

- **Without the other machine, myctx stays down after a restart** until a person brings the key.
- **The daily clean-up and updates need the key or the login of the owner too.** [0019](0019-standalone-files.md) refused to let the worker clean up, so this needs a decision of its own.
- **If the main key leaks, all secrets in the list have to change,** because it opens the list in old backups.

## 7. Building it

1. The encrypted part. Commands such as `doctor` take the key from `MYCTX_MAIN_KEY_FILE=/dev/stdin`.
2. Waiting and `myctx unlock`. If a variable gives the main key too, myctx does not start.
3. The private keys of encrypted file stores, which is step 5 of 0024. Without an encrypted part, their variables stay.
4. The clean-up and updates, after their own decision.
5. The guide, with a script for the other machine, containers, changing the key, swap and the TPM. myctx may refuse the key file of systemd today, because of its mode.

A prototype ran with a real database and a second machine, also after `kill -9` and with a separate worker. It still uses names and a key file. Not tried: myctx in containers, a real reboot, a TPM and an S3 store.
