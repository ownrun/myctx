# Encrypt the config, and let the server wait for its key

**Proposed.** It replaces [the two keys of 0019](0019-standalone-files.md#keys).

## 1. Why

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets as plain text. Whoever gets the disk or a backup of the file has them too. Encrypting the file with a key on the same disk does not help. So the key has to come from outside at each start.

This is for people who rent a server or fear that somebody takes it. Everybody else can keep a plain `config.toml`.

## 2. Decision

**The main key and the recovery key open only the encrypted part of `config.toml`. All other keys and passwords are in that part.**

### 2.1 Which key opens what

**With an encrypted config,** myctx waits after each start until somebody brings the main key:

```mermaid
flowchart LR
    accTitle: The keys with an encrypted config
    accDescr: The main key or the recovery key opens the encrypted part of config.toml, and nothing else. That part has the database key, the store key, and passwords and tokens. The database key opens sensitive records and logins. The store key opens encrypted files. The passwords and tokens log in to other services.
    MK["Main key<br/>not on the server"] --> C
    RK["Recovery key<br/>with a person"] -. "if the main key is lost" .-> C
    subgraph C["Encrypted part of config.toml"]
        DK["Database key"]
        SK["Store key"]
        PW["Passwords and tokens"]
    end
    DK --> D["Sensitive records,<br/>account logins"]
    SK --> F["Encrypted files"]
    PW --> L["Database, S3,<br/>sign-in"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef offline fill:#fef3c7,stroke:#b45309,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class MK,DK,SK,PW key
    class RK offline
    class D,F,L data
```

**With a plain config,** there is no main key and no recovery key, and myctx never waits. A store key is then a file or a variable too:

```mermaid
flowchart LR
    accTitle: The keys with a plain config
    accDescr: The database key is a file or a variable on the server, and the person keeps a copy. It opens sensitive records and logins. Passwords and tokens are readable in config.toml.
    CO["Copy of the<br/>database key<br/>with a person"] -. "if it is lost" .-> DK
    subgraph S["Readable on the server"]
        DK["Database key<br/>file or variable"]
        PW["Passwords, tokens<br/>in config.toml"]
    end
    DK --> D["Sensitive records,<br/>account logins"]
    PW --> L["Database, S3,<br/>sign-in"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef offline fill:#fef3c7,stroke:#b45309,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class DK,PW key
    class CO offline
    class D,L data
```

| Key | Opens | Who needs it, and when | If it is lost |
| --- | --- | --- | --- |
| Main key | The config | Whoever starts myctx, at each start | The recovery key opens the config |
| Recovery key | The config | A person, if the main key is lost | Make a new one and encrypt the config again |
| Database key | Sensitive records and logins of accounts | myctx, while it runs. Only with such data | **They are lost** |
| Store key | The files of one encrypted store | myctx, while it runs. Only with such a store | **They are lost** |

**To restore a backup, you need three things: the data, the config of that time, and the main key or the recovery key.** So each backup has the config in it, and a changed key needs a new backup.

### 2.2 The config

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = { encrypted = true }
database_key = { encrypted = true }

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
server.database_key = "made-up-key"
```

- **The marks and the list must match exactly.** Otherwise myctx says which setting is wrong, and does not show its value. An entry in a list of settings has its `id` in the name, such as `auth.providers.login.client_secret`.
- **The database key and the store keys are never plain text in `config.toml`,** because a backup has that file beside the data.
- **To encrypt the list, the public parts of the two keys are enough:** `age -a -r MAIN -r RECOVERY list.toml`.

### 2.3 The way of the main key

```mermaid
sequenceDiagram
    accTitle: How another machine brings the main key
    accDescr: The other machine asks over SSH who waits. It then sends the main key to myctx unlock, which gives it to the server and the worker. Each checks it and answers. Then both start and forget the key.
    participant O as Other machine
    participant U as myctx unlock
    participant S as Server
    participant W as Worker
    O->>U: SSH, without a key
    U-->>O: The server and the worker wait
    O->>U: SSH, with the main key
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
- **With a TPM,** systemd can give the main key instead, as the file that `MYCTX_MAIN_KEY_FILE` names. Then myctx does not wait.

### 2.4 The states of the server and the worker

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

| State | Server | Worker | Has the main key |
| --- | --- | --- | --- |
| Waiting | `/healthz` works, `/readyz` says `waiting_for_key`, all else gets 503 | Runs no jobs | No |
| Starting | Waits for the database, without a limit | The same | Yes |
| Running | Works as usual | Works as usual | No |

**In one process,** `myctx serve --with-worker`, both have the same state and need one key. This is the simplest setup.

**As two processes, each has its own state,** and `myctx unlock` gives the key to all that wait:

- **Only the worker waits:** people can work. Connected accounts, semantic search and the contents of new files are behind until it has the key.
- **Only the server waits:** nobody can use myctx, but the jobs go on.

## 3. What it protects

**It protects a disk that somebody reads, not one that somebody changes.**

| Somebody has | What they can open |
| --- | --- |
| A copy of the database | What is readable there, but no sensitive record |
| The disk or a backup of the server | The same, and [what is beside the config](#beside) |
| The main key or the recovery key | Nothing |
| One of these keys and a backup with the config | Everything in the backup |
| A way to change the disk, such as the provider of a rented server | Everything after the next start, because they can replace myctx |
| Root on the running server | Everything |

With a plain config, only the first row holds.

<a name="beside"></a>

**These also have to leave the disk:** the login of the database owner, the passwords of the installer with `RAUTHY_KEY`, the private keys of encrypted file stores, and the dump, S3 keys and password of the backup.

## 4. Alternatives

- **The main key also opens the database and the stores, as today.** Then the other machine has the key to all sensitive records, although the start needs only the config. A copy of the database and the recovery key would be enough to restore, without the config.
- **A key in the database, sealed for the database key, as today.** Then that key can change without encrypting the data again. But after a leak, the data has to be encrypted again anyway. So this is one more key without a use.
- **Names for the secrets,** such as `{ secret_name = "database" }`. Then a renamed sign-in provider or store does not change the list. But somebody can mistype a name, mix up two or take it for the secret.
- **A name inside a text,** such as `"{{ database }}"`. With a typo it is a normal text, and [Vector](https://github.com/vectordotdev/vector/issues/25849) used such a text as the password.
- **Encrypt the whole file.** Then the health check and the backup need the key too.
- **Put the key into `/run` as a file that myctx deletes.** This works in the prototype. But after a crash at the wrong moment the key stays there.
- **Fail without the key, and let systemd or Docker try again.** Then nobody can tell a missing key from a broken start.

## 5. Consequences

- **Without any copy of the config, sensitive records, logins and encrypted files are lost,** also if the recovery key is there. This is the largest price.
- **Without the other machine, myctx stays down after a restart** until a person brings the main key.
- **If the main key leaks together with a copy of the config, all in the list has to change.** To replace the database key, myctx encrypts the data again, and the config has the old and the new key until that is done.
- **Sensitive records need a new check.** Today myctx refuses them without a restore key. Instead, a person turns them on after they have a copy of the database key or of the encrypted config.
- **Whoever renames a sign-in provider or a store** has to encrypt the list again.
- **The daily clean-up and updates need a key or the login of the owner too.** [0019](0019-standalone-files.md) refused to let the worker clean up, so this needs a decision of its own.

## 6. Building it

1. The encrypted part. Commands such as `doctor` take the main key from `MYCTX_MAIN_KEY_FILE=/dev/stdin`.
2. Waiting and `myctx unlock`.
3. The database key. A command shows the one that the database has today, and the person puts it into the config, or into `MYCTX_DATABASE_KEY_FILE` with a plain config. The data stays as it is. `MYCTX_MAIN_KEY` without an encrypted part is then an error that says this. `myctx db key reseal` goes away.
4. The store keys, which is step 5 of 0024. The stores stay as they are, but are no longer sealed for the recovery key.
5. The clean-up and updates, after their own decision.
6. The guide, with a script for the other machine, containers, restoring, swap and the TPM. myctx may refuse the key file of systemd today, because of its mode.

**Backups from before step 3** open with the main key and the restore key of their time. So keep both as long as you keep such backups.

A prototype ran with a real database and a second machine, also after `kill -9` and with a separate worker. It has steps 1 and 2 with names and a key file, and the keys of today. Not tried: myctx in containers, a real reboot, a TPM and an S3 store.
