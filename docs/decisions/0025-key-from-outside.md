# Encrypt the config, and bring its key at each start

**Proposed.** It replaces [the two keys of 0019](0019-standalone-files.md#keys).

## 1. Why

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets as plain text. Whoever gets the disk or a backup of the file has them too. Encrypting the file with a key on the same disk does not help. So the key has to come from outside at each start.

Whoever does not fear that can keep a plain `config.toml`.

## 2. Decision

**The main key opens only the encrypted part of `config.toml`. All other keys and passwords are in that part.**

A person keeps a copy of the main key offline.

### 2.1 Which key opens what

**With an encrypted config,** the main key comes from outside at each start:

```mermaid
flowchart LR
    accTitle: The keys with an encrypted config
    accDescr: The main key opens the encrypted part of config.toml, and nothing else. A person has a copy of it. That part has the database key, the store key, and passwords and tokens. The database key opens sensitive records and logins. The store key opens encrypted files. The passwords and tokens log in to other services.
    MK["Main key<br/>not on the server"] --> C
    RK["Copy of the<br/>main key<br/>with a person"] -. "if it is lost" .-> MK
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

**With a plain config,** there is no main key:

```mermaid
flowchart LR
    accTitle: The keys with a plain config
    accDescr: The database key and the store key are files or variables on the server, and the person keeps copies. They open sensitive records, logins and encrypted files. Passwords and tokens are readable in config.toml.
    CO["Copies of both<br/>keys<br/>with a person"] -. "if they are lost" .-> S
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
| Main key | The config | Whoever starts myctx, at each start | Use the copy |
| Database key | Sensitive records and logins of accounts | myctx, while it runs. Only with such data | **They are lost** |
| Store key, the private key of a store | The files of that store. Their own keys stay sealed in the store | myctx, while it runs. Only with such a store | **They are lost** |

<a name="config"></a>

### 2.2 The config

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = { encrypted = true }
database_key = { encrypted = true }

[embeddings.profiles.default]
provider = "bge-m3"
host = "deepinfra"
token = "made-up-token"              # plain text stays allowed

[files.stores.photos]
type = "s3"
bucket = "photos"
access_key_id = { encrypted = true }
secret_access_key = { encrypted = true }
# endpoint, region and prefix as today

[files.stores.photos.encryption]
mode = "encrypted"
recipient_policy = "pq-required"     # only keys that are safe against quantum computers
recipients = ["age1pq1..."]          # public part of the key of this store
store_key = { encrypted = true }     # private part, another one for each store

[files.stores.archive]
type = "s3"
bucket = "archive"
access_key_id = { encrypted = true }
secret_access_key = { encrypted = true }

[files.stores.archive.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["age1pq1..."]          # not the same as for photos
store_key = { encrypted = true }

[secrets]
main_key_file = "/run/myctx/server_key"
# For the main key, a post-quantum age key (age1pq1...)
encrypted = """
-----BEGIN AGE ENCRYPTED FILE-----
...
-----END AGE ENCRYPTED FILE-----
"""
```

`myctx` opens the encrypted part only in memory. Inside is a list with the same names as the settings:

```toml
server.db_url = "postgresql://myctx_mcp:made-up-password@db.example.com/context"
server.database_key = "made-up-database-key"
files.stores.photos.access_key_id = "made-up-id"
files.stores.photos.secret_access_key = "made-up-secret"
files.stores.photos.encryption.store_key = "AGE-SECRET-KEY-PQ-1...first"
files.stores.archive.access_key_id = "made-up-id"
files.stores.archive.secret_access_key = "made-up-secret"
files.stores.archive.encryption.store_key = "AGE-SECRET-KEY-PQ-1...second"
```

So the server works as if each mark was the value from the list, and the file on the disk does not change. For example:

```toml
[server]
public_base_url = "https://ctx.example.com"
db_url = "postgresql://myctx_mcp:made-up-password@db.example.com/context"
database_key = "made-up-database-key"
```

**A person needs only the normal `age` program,** on their own machine and not on the server:

```sh
# Once: make the main key and its public part
age-keygen -pq -o main.key
age-keygen -y main.key > main.pub

# Encrypt the list. Put the result into config.toml
age -a -R main.pub list.toml

# Open the encrypted part again, to read or change it
sed -n '/BEGIN AGE/,/END AGE/p' config.toml | age -d -i main.key
```

- **This needs `age` 1.3.0 or newer.** Older ones do not know `-pq`.
- **Open the new encrypted part once before it replaces the old one on the server.** Otherwise nobody knows if the key fits.
- **Then delete `list.toml`,** and move `main.key` to the places where the key and its copy are kept. Both are readable files.

**Rules for the config:**

- **Each setting is sensitive or not, by its type in the code.** A sensitive one has its value or `{ encrypted = true }`.
- **For sensitive values in plain text, myctx logs one warning at each start,** with or without a main key. It names the settings and never a value.
- **The database key and the store keys are never plain text in `config.toml`.** That is an error, because a backup has this file beside the data.
- **Everybody on the machine may read a `config.toml` without secrets in plain text,** for example in the Nix store. With such a secret, myctx refuses that, as today.
- **The marks and the list must match exactly.** An entry in a list of settings has its `id` in the name, such as `auth.providers.login.client_secret`.
- **The main key and the store keys are post-quantum [age](https://age-encryption.org/v1) keys** (ML-KEM-768 with X25519). myctx refuses older kinds. As today, only an old store with `recipient_policy = "legacy-read-only"` may still have one. The database key is 32 random bytes, which a quantum computer does not break either.
- **A second key is possible, but not needed.** `age -a -R main.pub -R recovery.pub list.toml` makes a list that each of the two keys opens. Then the spare stays the same if the main key is replaced.

**`main_key_file` names the file with the main key.** The option `--main-key-file` wins over the setting. Beside an encrypted part, one of them must be there.

- **Each process has a file of its own.** With `myctx serve --with-worker` there is only one. A separate worker gets another place: `myctx worker --main-key-file /run/myctx/worker_key`.
- **The server and the worker delete their file as soon as they have read it,** also if the key is wrong. If they cannot delete it, they log a warning and go on.
- **They accept only a file below `/run`,** also after following links. Anything else is an error before they read or delete it. So they cannot delete the only copy of a person, such as `/etc/myctx/main_key`, and the key is not on the disk beside the config.
- **Commands such as `myctx doctor` accept any file and never delete it,** because a person may give them their only copy.

**The health check and `backup-manifest` need no main key.** They run when the file is long gone, and use only settings that are not encrypted. `backup-manifest` keeps a file of `main_key_file` out of the backup, as it does for other private keys today, because the config is in the backup.

**myctx knows nothing about systemd, Docker or a TPM.** Anything can put the file there, such as a script, or systemd in `/run/credentials`, also from a TPM. systemd gives each unit a folder of its own there, so each unit uses the option. Nobody can delete a file there, but it ends with the service. `/run` of the host is only in memory.

**With Docker, the folder `/run/myctx` of the host is mounted into the containers.** It has to be the folder, because the file comes and goes. A Compose secret does not fit, because its file is on the disk of the host. myctx cannot see that, so the guide says it.

### 2.3 What happens at the start

```mermaid
flowchart TD
    accTitle: The start of the server or the worker
    accDescr: myctx reads the config and warns about sensitive values in plain text. With an encrypted part, it reads the main key from the file, deletes the file, opens the encrypted part and forgets the main key. Without the file, or with a wrong key, it stops. Then it connects to the database and compares the ID of the database key. It runs only if both are the same.
    A["Read config.toml.<br/>Warn about secrets in plain text"] --> B{"Encrypted?"}
    B -- "no" --> K["Wait for<br/>the database"]
    B -- "yes" --> T["Read and delete<br/>main_key_file"]
    T -- "right key" --> O["Open the config,<br/>forget the main key"]
    T -- "wrong or missing" --> X["Stop and<br/>say why"]
    O --> K
    K --> I{"Same key ID?"}
    I -- "yes, or there<br/>is no key at all" --> R["Run"]
    I -- "no" --> X
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef stop fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class T,O key
    class X stop
    class R data
```

A key is right if it opens the encrypted part, and the list in it fits the settings. [Below](#key-id) is how the key ID works.

### 2.4 Who brings the key

**Something outside knows which processes there are.** It puts a key file there for each one and starts it. myctx has no part in this. The guide has a script for it.

```mermaid
sequenceDiagram
    accTitle: How the main key comes to the server and the worker
    accDescr: Another machine asks a script on the server over SSH what does not run. Then it sends the main key. For each process that does not run, the script writes a key file of its own and starts the process. The process reads the file, deletes it, opens the config and forgets the key. At the end the script deletes files that are still there and reports.
    participant O as Person or<br/>other machine
    participant H as Script on<br/>the server
    participant S as Server
    participant W as Separate<br/>worker
    O->>H: SSH, without a key
    H-->>O: What does not run
    O->>+H: SSH, with the main key
    H->>S: Write server_key, start
    S->>S: Read and delete the file,<br/>open the config, forget the key
    H->>W: Write worker_key, start
    W->>W: Read and delete the file,<br/>open the config, forget the key
    H->>H: Do both run?<br/>Delete what is left
    H-->>-O: Done, or why not
```

- **The script deletes a file that nobody read,** for example if a process did not start or the connection broke. After a power cut it is gone anyway, because `/run` is only in memory.
- **Only the user of myctx can read the key files.** The script sets that before it writes the key into them. It also makes the folder `/run/myctx` for this user, because it is gone after a reboot. Otherwise Docker makes it, for root.
- **The script looks at the server and at the worker.** A health check of the server alone would not show that the worker is stopped.
- **The SSH login of the other machine can only run this script.** So it cannot read `config.toml` or reach the database.
- **The other machine gives no key to a server that was away for too long,** until a person agrees. Somebody may have taken it.

### 2.5 After a crash or a restart

**A new process needs the key again.** Without it, myctx stops with an exit code of its own and says in the log that the main key is missing. So a script can tell this from a broken start.

| What runs myctx | What it does without the key |
| --- | --- |
| systemd | Leaves it stopped. The unit has the exit code in `RestartPreventExitStatus=` |
| Docker with `restart: unless-stopped` | Tries again, but waits up to a minute between two tries. So the script restarts the containers itself |

While myctx is stopped, the reverse proxy shows its own error page.

<a name="key-id"></a>

### 2.6 How the database key is used

**The database remembers which key is its own, but not the key.** It has an ID that myctx calculates from the key. Nobody can calculate the key from the ID.

```mermaid
sequenceDiagram
    accTitle: How the database key is used
    accDescr: The setup saves the ID of the key in the database once. At each start the server compares it. When somebody saves a sensitive text, the server encrypts it and saves it with the ID. When somebody reads it, the server compares the ID and opens the text.
    participant P as Person
    participant S as Server
    participant D as Database
    Note over S,D: Setup, once
    S->>D: ID of the key
    Note over S,D: Each start
    D-->>S: ID
    S->>S: Same as the ID of our key?<br/>Otherwise stop
    Note over P,D: Save
    P->>S: Sensitive text
    S->>S: Encrypt with the database key
    S->>D: ID and encrypted text
    Note over P,D: Read
    D-->>S: ID and encrypted text
    S->>S: Compare the ID, open
    S-->>P: Sensitive text
```

- **The setup is `myctx db bootstrap` or `myctx db migrate`.** Nothing makes a new key for a database that has an ID.
- **If the config has a database key, but the database has no ID yet,** the server stops and says to run `myctx db migrate`.
- **So an old config cannot write texts with a wrong key** beside the old ones.

### 2.7 How a store key is used

```mermaid
flowchart LR
    accTitle: How a store key is used
    accDescr: The store key from the config opens the files key, which is sealed in the store. The files key opens the key that each file has of its own, and that opens the file.
    SK["Store key<br/>in the config"] --> G["Files key<br/>sealed in the store"] --> K["Key of one file<br/>sealed in the store"] --> F["File"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef stop fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class SK,G,K key
    class F data
```

This is as today. Only the store key is now in the config.

**Each encrypted store has a key of its own.** A store is an S3 bucket with a prefix, or a local folder. So whoever gets one store key opens only the files of that store. The [config](#config) shows two of them.

A store that shares its key with another one today keeps it, and the key is then in both lines. With a plain config, the variables for store keys stay as they are.

- **While a store key is replaced, `store_key` holds the old and the new one,** one in each line, as the key file can today.
- **A second, offline key for each store is no longer needed,** because the copy of the main key and the config open the store key. It stays possible.

<a name="replace"></a>

### 2.8 Replacing a key

| Key | How |
| --- | --- |
| Main key | Encrypt the list for the new one, and keep a new copy. The data does not change |
| Store key | Seal the files key again, as today. After a leak this is not enough: the store needs [a new files key](../operations/storage.md#respond-to-a-key-compromise) |
| Database key | Encrypt all sensitive data again, as below |

```mermaid
sequenceDiagram
    accTitle: How a person replaces the database key
    accDescr: The person stops myctx, makes a new key and puts it into the config. The command gets the old key from its input. In one transaction it opens all values with the old key, encrypts them with the new one and saves the new ID. Then the person starts myctx and makes a new backup.
    participant P as Person
    participant M as Command
    participant D as Database
    P->>P: Stop myctx, put a new key<br/>into the config
    P->>M: Old key
    M->>D: Begin
    M->>D: Open each value with the old key,<br/>encrypt it with the new one
    M->>D: Save the new ID, refuse values of the old key
    M->>D: Commit
    M-->>P: Done
    P->>P: Start myctx,<br/>make a new backup
```

The command is `myctx db key replace-data-key`. With a plain config, the new key goes into the key file or the variable. If the connection breaks at the end, the ID in the database says which key holds.

## 3. What it protects

**It protects a disk that somebody reads, not one that somebody changes.**

| Somebody has | What they can open |
| --- | --- |
| A copy of the database | What is readable there, but no sensitive record |
| The disk or a backup of the server | The same, and [what is beside the config](#beside) |
| The main key | Nothing |
| The main key and a backup with the config | Everything in the backup |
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
- **The server waits for the key, and a command `myctx unlock` gives it over a socket.** Then the key is never in a file, and the health check can say what is missing. But it needs a socket, a command and one more state in the server and in the worker, for something that a short script does too.
- **An HTTP call to the public web server brings the key.** Then the reverse proxy sees the key, and whoever takes over the domain can collect it.
- **One key file for all processes.** Then the first one cannot delete it, because the others still need it.

## 5. Consequences

**The largest price: a restore needs the encrypted config and the main key, not only the database.** 0019 promised that a dump and the restore key are enough. That ends. A person has to keep both, and myctx cannot do it for them:

- **The config can be anywhere outside the server.** If it comes from a Git repository, such as a NixOS configuration, that is the copy, also of older versions. Otherwise it belongs into the backup.
- **The copy of the main key is never in the same place as the config.** Whoever has both opens everything in the config.

| You restore | What you need |
| --- | --- |
| An encrypted config is lost | Nothing helps. Sensitive records, logins and encrypted files are lost, also with the main key |
| A newer database with an older config | Works, if the keys and the stores are still the same. What a newer key encrypted is lost |
| An older database with a newer config | The config of its time, if a key or a store changed since |
| A plain config | Your copies of the database key and the store keys |

A new main key does not open older backups. So keep the old one as long as you keep them.

- **Sensitive records are off until a person proves that they can recover them.** They run one command with their copy of the main key, or with their copy of the database key if the config is plain. It opens the config, compares the ID and turns them on. This checks more than today. A database that already has such records keeps them on.
- **If the main key leaks together with a copy of the config,** all in the list has to change, and each encrypted store needs a new files key.
- **Without the other machine, myctx stays down after a restart** until a person brings the main key. Also after a crash.
- **The daily clean-up and updates need a key or the login of the owner too.** 0019 refused to let the worker clean up, so this needs a decision of its own.
- **The key keeper and the page for the restore key,** which 0019 proposes, wait for a new proposal.

## 6. Building it

1. The encrypted part, with `main_key_file`, `--main-key-file` and the exit code. myctx has to accept the rights that systemd gives its key files.
2. The script for the key, for systemd and for Docker.
3. The database key, which is the data key of today. [Below](#move) is how it moves.
4. The store keys, which is step 5 of 0024. Each store seals its files key again, without the old main key and the restore key. A `legacy-read-only` store cannot do that. It keeps its old key until `myctx migrate-blobs` has moved its files.
5. The clean-up and updates, after their own decision.
6. The guide, with the other machine, containers, restoring, swap and the TPM. The page about backups says that the main key is not in them.

<a name="move"></a>

**How the key of today moves.** Today it is sealed in the database, and the old main key opens it. The data stays as it is.

```mermaid
flowchart LR
    accTitle: How the key of today moves
    accDescr: The old main key or the restore key opens the key that is sealed in the database. If MYCTX_MAIN_KEY_FILE names the old main key, the setup writes the key beside it by itself. Elsewhere a command shows it, and a person puts it into the encrypted part or a variable. Then the setup reads it again, compares the ID and saves the ID in the database.
    O["Old main key<br/>or restore key"] --> S["Key of today,<br/>sealed in the database"]
    S -- "MYCTX_MAIN_KEY_FILE:<br/>the setup does it alone" --> V["File beside the<br/>old main key"]
    S -- "elsewhere: a command<br/>shows it to a person" --> C["Encrypted part,<br/>file or variable"]
    V --> I["Read it again,<br/>save its ID"]
    C --> I
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef stop fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class O,S,V,C key
    class I data
```

- **It moves alone if the config is plain and `MYCTX_MAIN_KEY_FILE` names the old main key,** as in all our Compose files. `myctx db bootstrap` or `myctx db migrate` writes the file `database_key` beside it, with the same owner and rights. The server finds it there and logs a warning about the old variable.
- **In all other cases it stops, changes nothing and says the next step.** This is so with an encrypted part, if it cannot write the file, and on Railway, where the key is in the variable `MYCTX_MAIN_KEY`.
- **After it moved alone, nobody has a copy of the key yet,** and the backup leaves out the volume for keys. So the server logs a warning at each start until a person proves their copy, with the same command as for sensitive records.
- **The sealed key stays in the database, and the old restore key opens it,** until a person removes it with a command. The command refuses without a proved copy, also if sensitive records are already on.
- **Without an encrypted part, the key comes from** `MYCTX_DATABASE_KEY` or `MYCTX_DATABASE_KEY_FILE`. `backup-manifest` refuses such a file inside a store, as it does for the main key today.

**Keep the old main key and the restore key** until the last backup is gone that has a database or a store sealed for them. This can be later than step 3, because the stores change in step 4.

A prototype ran with a real database and a second machine, also after `kill -9` and with a separate worker. It opens an encrypted part with names, and has the keys of today. It waits for the key, so the script of this page is not tried yet. Also not tried: myctx in containers, a real reboot, a TPM and an S3 store.
