# Encrypt the config, and let the server wait for its key

**Proposed.** It replaces [the two keys of 0019](0019-standalone-files.md#keys).

## 1. Why

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets as plain text. Whoever gets the disk or a backup of the file has them too. Encrypting the file with a key on the same disk does not help. So the key has to come from outside at each start.

Whoever does not fear that can keep a plain `config.toml`.

## 2. Decision

**The main key and the recovery key open only the encrypted part of `config.toml`. All other keys and passwords are in that part.**

The recovery key is the new one of this page. The restore key is the old one of 0019.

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

**With a plain config,** there is no main key and no recovery key, and myctx never waits.:

```mermaid
flowchart LR
    accTitle: The keys with a plain config
    accDescr: The database key and the store key are files or variables on the server, and the person keeps copies. They open sensitive records, logins and encrypted files. Passwords and tokens are readable in config.toml.
    CO["Copies of both keys<br/>with a person"] -. "if they are lost" .-> S
    subgraph S["Readable on the server"]
        DK["Database key<br/>file or variable"]
        SK["Store key<br/>file or variable"]
        PW["Passwords, tokens<br/>in config.toml"]
    end
    DK --> D["Sensitive records,<br/>account logins"]
    SK --> F["Encrypted files"]
    PW --> L["Database, S3,<br/>sign-in"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef offline fill:#fef3c7,stroke:#b45309,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class DK,SK,PW key
    class CO offline
    class D,F,L data
```

| Key | Opens | Who needs it, and when | If it is lost |
| --- | --- | --- | --- |
| Main key | The config | Whoever starts myctx, at each start | The recovery key opens the config |
| Recovery key | The config | A person, if the main key is lost | Make a new one and encrypt the config again |
| Database key | Sensitive records and logins of accounts | myctx, while it runs. Only with such data | **They are lost** |
| Store key, the private key of a store | The files of that store. Their own keys stay sealed in the store | myctx, while it runs. Only with such a store | **They are lost** |

**The database keeps the ID of its key, but not the key.** The server and each command compare it at the start, and refuse a wrong or a missing key. Nothing makes a new key for a database that has an ID.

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

- **Each setting is sensitive or not, by its type in the code.** A sensitive one has its value or `{ encrypted = true }`.
- **For sensitive values in plain text, myctx logs one warning at each start,** with or without a main key. It names the settings and never a value.
- **The database key and the store keys are never plain text in `config.toml`.** That is an error, because a backup has this file beside the data.
- **An encrypted part without a main key is an error,** unless `wait_for_key_in` is set. Only then the server and the worker wait. Commands never wait.
- **The marks and the list must match exactly.** An entry in a list of settings has its `id` in the name, such as `auth.providers.login.client_secret`.
- **To encrypt the list, the public parts of the two keys are enough:** `age -a -r MAIN -r RECOVERY list.toml`.

### 2.3 The way of the main key

```mermaid
sequenceDiagram
    accTitle: How another machine brings the main key
    accDescr: The other machine asks over SSH who waits. It then sends the main key to myctx unlock, which gives it to the server and the worker. Each opens the config with it, forgets it and answers. Then both start.
    participant O as Other machine
    participant U as myctx unlock
    participant S as Server
    participant W as Worker
    O->>U: SSH, without a key
    U-->>O: The server and the worker wait
    O->>U: SSH, with the main key
    U->>S: Key
    S->>S: Open the config
    S-->>U: Accepted, or why not
    U->>W: Key
    W->>W: Open the config
    W-->>U: Accepted, or why not
    U-->>O: Both answers
    Note over S,W: Forget the key, start
```

A person can do the same by hand: `ssh server myctx unlock < key`.

- **`myctx unlock` writes no file.** It sends the key to a Unix socket in `/run/myctx`, or in another folder that an option names. myctx listens there only while it waits.
- **The SSH login of the other machine can only run `myctx unlock`.** So it cannot read `config.toml` or reach the database.
- **The script on the other machine gives no key to a server that was away for too long,** until a person agrees. Somebody may have taken it.
- **With a TPM,** systemd can give the main key as the file that `MYCTX_MAIN_KEY_FILE` names, without `wait_for_key_in`. Both together are an error, so that a forgotten file does not end the waiting.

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

| State | Server | Worker |
| --- | --- | --- |
| Waiting | `/healthz` works, `/readyz` says `waiting_for_key`, all else gets 503 | Runs no jobs |
| Starting | Has forgotten the main key. Waits for the database, without a limit | The same |
| Running | Works as usual | Works as usual |

**In one process,** `myctx serve --with-worker`, both have the same state and need one key. **As two processes, each has its own state,** and `myctx unlock` gives the key to all that wait. If only the worker waits, people can work, but syncs and semantic search are behind. If only the server waits, nobody can use myctx.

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

With a plain config, the disk also opens everything that is on it.

<a name="beside"></a>

**These also have to leave the disk:** the login of the database owner, the passwords of the installer with `RAUTHY_KEY`, and the dump, S3 keys and password of the backup.

## 4. Alternatives

- **The main key also opens the database and the stores, as today.** Then the other machine has the key to all sensitive records, although the start needs only the config.
- **A sealed key in the database, as today.** It can get a new main key without encrypting the data again. But after a leak, the data has to be encrypted again anyway.
- **Names for the secrets,** such as `{ secret_name = "database" }`. Somebody can mistype a name, mix up two or take it for the secret.
- **A name inside a text,** such as `"{{ database }}"`. With a typo it is a normal text, and [Vector](https://github.com/vectordotdev/vector/issues/25849) used such a text as the password.
- **Encrypt the whole file.** Then the health check and the backup need the key too.
- **Fail without the key until somebody brings it.** Then nobody can tell a missing key from a broken start.

## 5. Consequences

**The largest price: the config is now a part of each backup that nobody may lose.** 0019 promised that a dump and the restore key are enough. That ends.

| You restore | What you need |
| --- | --- |
| An encrypted config is lost | Nothing helps. Sensitive records, logins and encrypted files are lost, also with the recovery key |
| A newer database with an older config | Works, unless a key was replaced in between. Then what it encrypted is lost |
| An older database with a newer config | The config of its time, if a key was replaced since |
| A plain config | Your copies of the database key and the store keys |

A new recovery key does not open older backups.

- **Sensitive records are off until a person proves that they can recover them.** They run one command with the recovery key, or with their copy of the database key if the config is plain. It opens the config, compares the ID and turns them on. This checks more than today. A database that already has such records keeps them on.
- **To replace the database key, myctx is stopped,** and all changes in one transaction, as in [0019](0019-standalone-files.md#new-data-key). The config or the key file has the new key already, and the command reads the old one from its input. If the connection breaks at the end, the ID in the database says which one holds.
- **If the main key leaks together with a copy of the config,** all in the list has to change.
- **Without the other machine, myctx stays down after a restart** until a person brings the main key.
- **The daily clean-up and updates need a key or the login of the owner too.** 0019 refused to let the worker clean up, so this needs a decision of its own.
- **The key keeper and the page for the restore key,** which 0019 proposes, wait for a new proposal.

## 6. Building it

1. The encrypted part. Commands such as `doctor` take the main key from `MYCTX_MAIN_KEY_FILE=/dev/stdin`.
2. Waiting and `myctx unlock`.
3. The database key, which is the data key of today. The data stays as it is.
   - **Containers with a plain config move alone.** `myctx db bootstrap` opens the sealed key with the old main key, writes the database key into the same volume, reads it again and compares the ID. A new installation makes its database key there.
   - **Elsewhere a person moves it.** A command shows the key, also with the restore key if the main key is lost. It goes into the encrypted part, `MYCTX_DATABASE_KEY` or `MYCTX_DATABASE_KEY_FILE`.
   - **The sealed key stays in the database** until a later command removes it. So a crash or the way back to the old version loses nothing.
   - **After that, `MYCTX_MAIN_KEY` or its file without an encrypted part is an error** that says the next step.
   - **`backup-manifest` refuses a database key inside a store,** as it does for the main key today.
4. The store keys, which is step 5 of 0024. Each store seals the keys of its files again, without the old main key and the restore key.
5. The clean-up and updates, after their own decision.
6. The guide, with a script for the other machine, containers, restoring, swap and the TPM. myctx may refuse the key file of systemd today, because of its mode.

**Backups from before step 3** open with the main key and the restore key of their time. So keep both as long as you keep such backups.

A prototype ran with a real database and a second machine, also after `kill -9` and with a separate worker. It has steps 1 and 2 with names and a key file, and the keys of today. Not tried: myctx in containers, a real reboot, a TPM and an S3 store.
