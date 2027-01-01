# Encrypt the config, and bring its key at each start

**Proposed.** It replaces [the two keys of 0019](0019-standalone-files.md#keys).

## 1. Why

Since [0024](0024-one-settings-file.md), `config.toml` has nearly all secrets as plain text. Whoever gets the disk or a backup of the file has them too. Encrypting the file with a key on the same disk does not help. So the key has to come from outside at each start.

Whoever does not fear that can keep a plain `config.toml`.

## 2. Decision

**The main key opens only the encrypted part of `config.toml`. All other keys and passwords are in that part.**

A person keeps a copy of the main key offline.

<a name="ways"></a>

**The person decides how to run myctx. Everybody starts with a plain config,** and can change to another way at any time:

| Way | In the config | After a crash or a restart | Protects |
| --- | --- | --- | --- |
| 1. Plain config. **The default** | Secrets as plain text | Runs again by itself | Nothing, if somebody reads the disk or the config |
| 2. Encrypted, and the key is on the server | An encrypted part. `--main-key-file` names the key, for example from systemd | Runs again by itself | A copy of the config. With a TPM also a stolen disk, but not a stolen server |
| 3. Encrypted, and the key comes from outside | An encrypted part and `unlock_listen` | Waits until somebody sends the key again | A stolen disk and a stolen server |

- **From 1 to 2 or 3,** in this order. The data does not change:
  1. Put the secrets into the encrypted part, also the database key and the store keys. Remove the variables that name their files, but **keep the files.** A key in both places is an error.
  2. Restart. myctx compares the ID of the database key, and `myctx doctor` checks the store keys.
  3. Prove your copy of the main key [with the command](#proof) for sensitive records.
  4. Only now delete the files. Old backups and an old Git history still have the plain secrets, so change the passwords if somebody else can read those.
- **Between 2 and 3:** only the way of the key changes.
- **Back to 1:** put the secrets back as plain text, and the database key and the store keys into files or variables.

**The options of each way:**

| Option | 1. Plain | 2. Key on the server | 3. Key from outside |
| --- | --- | --- | --- |
| Secrets in `config.toml` | The value | `{ encrypted = true }` | `{ encrypted = true }` |
| `encrypted` in `[secrets]` | Not there | The encrypted list | The encrypted list |
| Database key | `MYCTX_DATABASE_KEY_FILE` or `MYCTX_DATABASE_KEY` | In the list | In the list |
| Store keys | `MYCTX_STORE_<NAME>_IDENTITIES_FILE`, as today | In the list | In the list |
| Main key | None | `--main-key-file` | `unlock_listen` in `[secrets]`. For a separate worker `--unlock-listen` |
| [Transport key](#transport) | None | None | myctx makes it. `transport_key_file` in `[secrets]` can name another place |

For the server and the worker, an encrypted part without a way for the main key is an error, and so are both ways together. Commands such as `myctx doctor` always take `--main-key-file`, also in the third way.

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
| [Transport key](#transport) | The main key on its way to myctx, and nothing else | myctx, while it waits. Only in the third way | myctx makes a new one |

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
unlock_listen = "127.0.0.1:8091"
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

**`unlock_listen` is the address where myctx takes the main key,** over HTTP. Beside an encrypted part it must be there, or the option `--main-key-file`.

- **It is never the public address.** The reverse proxy does not know it, so nobody on the internet can reach it, and the proxy never sees the key.
- **A separate worker has an address of its own:** `myctx worker --unlock-listen 127.0.0.1:8092`.
- **In containers** it is `0.0.0.0:8091`, and Docker publishes it only on `127.0.0.1` of the host.
- **`--main-key-file` is the other way,** for example for systemd credentials, also from a TPM. Then myctx does not wait. Commands such as `myctx doctor` have only this option, also with `/dev/stdin`. myctx only reads the file and never deletes it.

**myctx never keeps the main key.** [The table of the three ways](#ways) says what that means after a crash.

**The health check and `backup-manifest` need no main key.** They use only settings that are not encrypted.

### 2.3 What happens at the start

```mermaid
flowchart TD
    accTitle: The start of the server or the worker
    accDescr: myctx reads the config and warns about sensitive values in plain text. With an encrypted part, it waits until somebody sends the right main key, opens the encrypted part and forgets the main key. Then it connects to the database and compares the ID of the database key. It runs only if both are the same.
    A["Read config.toml.<br/>Warn about secrets in plain text"] --> B{"Encrypted?"}
    B -- "no" --> K["Wait for<br/>the database"]
    B -- "yes" --> T["Wait for the key<br/>at unlock_listen"]
    T -- "right key" --> O["Open the config,<br/>forget the main key"]
    T -- "wrong key" --> T
    O --> K
    K --> I{"Same key ID?"}
    I -- "yes, or there<br/>is no key at all" --> R["Run"]
    I -- "no" --> X["Stop and<br/>say why"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef stop fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class T,O key
    class X stop
    class R data
```

A key is right if it opens the encrypted part, and the list in it fits the settings. [Below](#key-id) is how the key ID works.

### 2.4 Who brings the key

```mermaid
sequenceDiagram
    accTitle: How the main key comes to myctx
    accDescr: Once, a person saves the public half of the transport key on the other machine. systemd or Docker starts myctx. It waits and listens at unlock_listen. A person or another machine asks for the status over SSH, encrypts the main key for the transport key and sends it with a POST request. myctx opens the config, forgets the key and answers. The same process then starts and runs. It keeps the address, where it now only says that it runs. After a restart a new process waits again.
    participant B as systemd, Docker
    participant M as myctx
    participant O as Person or<br/>other machine
    Note over M,O: Once: save the public half<br/>of the transport key
    B->>M: Start
    Note over M: Waiting for the key
    O->>M: GET /status
    M-->>O: Waiting
    O->>M: POST /unlock, main key,<br/>encrypted for the transport key
    M->>M: Open it and the config,<br/>forget the main key
    M-->>O: Accepted, or why not
    Note over M: Running.<br/>Still the same process
    O->>M: GET /status
    M-->>O: Running
    B->>M: Restart
    Note over M: Waiting for the key again
```

<a name="transport"></a>

**The main key is encrypted on its way, so that only myctx can open it.** For that, myctx has a small key pair, the transport key. It works like the host key of SSH:

```sh
# Once, on the server: show the public half
sudo -u myctx myctx transport-key                     # with Docker: docker compose exec myctx myctx transport-key

# Save it on the other machine as server.pub. Then, at each start:
age -a -R server.pub main.key | ssh server curl -sS --data-binary @- http://127.0.0.1:8091/unlock
```

- **myctx makes the transport key at its first start,** in `/var/lib/myctx/transport.key`. Only the user of myctx can read it. It is a post-quantum age key, like the main key. A server and a worker with the same folder use the same one.
- **Another program at the port gets only a text that it cannot open.** So nobody has to check first who has the port, and it does not matter if myctx stops just then. This is the same by hand, in Docker and on macOS.
- **myctx takes the main key only in this form.** It refuses one that is not encrypted, or is encrypted for another server.
- **The transport key does not belong into a backup.** `backup-manifest` leaves it out. After a restore, myctx makes a new one.
- **If the transport key is lost, myctx makes a new one** and refuses what is encrypted for the old one. Then a person first finds out why, and saves the new public half.
- **myctx has a user of its own.** Another program of the same user can read the transport key.

**Also:**

- **The SSH login of another machine can do only this:** ask for the status and send the key. So it cannot read `config.toml` or reach the database.
- **myctx keeps the address as long as it runs.** After the key, it only answers `GET /status` and refuses `/unlock`.
- **"Accepted" means that the config is open.** If myctx really runs, `/readyz` at the normal address says it, as today.
- **A request has a time limit and a small size,** and requests from web pages are refused. The log never has the key.
- **The other machine gives no key to a server that was away for too long,** until a person agrees. Somebody may have taken it.

<a name="program"></a>

**The other machine can also check the program, if a person wants that.** systemd knows which process is myctx, and Linux shows which program this process was started from. A small script on the server prints its hash:

```sh
# /usr/local/sbin/myctx-program on the server. It runs as root, because nobody else may look
pid=$(systemctl show -p MainPID --value myctx)
sha256sum < "/proc/$pid/exe"
```

The other machine compares it before it sends the key:

```sh
# Once for each version, from the release and not from the server
sha256sum < myctx > myctx.sha256

# At each start. If the hash is another one, nothing is sent
ssh server sudo /usr/local/sbin/myctx-program | cmp - myctx.sha256 &&
  age -a -R server.pub main.key | ssh server curl -sS --data-binary @- http://127.0.0.1:8091/unlock
```

- **It finds a wrong or changed program,** also if the file on the disk is the right one again.
- **It costs something:** the other machine needs the new hash before each update, or myctx stays locked. Its login also needs the right to run this script as root.
- **With Docker,** the other machine compares the ID of the image in place of the hash.
- **It does not replace the transport key,** because myctx can stop between the check and the sending.

**What is checked, and what stays open:**

| Question | What answers it | What it does not stop |
| --- | --- | --- |
| Is it my server? | The SSH host key, and the address that the other machine connects to | Somebody who has the disk and also takes over the address |
| Was it in other hands? | The time that it was away | Somebody who is fast |
| Can only myctx open what I send? | The transport key | Root, another program of the same user, or somebody with the disk |
| Is it the program that I installed? | The hash, if a person wants it | Root, who can also change the answer, and a debugger of the same user |

<a name="tpm"></a>

**Nothing on the server itself can stop root.** Root can change each answer, and can read the keys from the memory of myctx later. Only a chip that root does not control can show what was started:

- **A TPM can hold the transport key,** and give it out only if the machine started the same system as before. If somebody changed it, nobody can open what the other machine sends. This also helps against a stolen disk.
- **The TPM must see the whole system, also the program files.** Many systems measure only the kernel. Then a changed myctx is not noticed.
- **It does not help against somebody who becomes root later,** while the right system runs.

The TPM is not part of this decision. It can come later without a new way to send the key, because `transport_key_file` can name a file that systemd got from the TPM.

### 2.5 The states

| State | When | `/healthz` | `/readyz` | Everything else |
| --- | --- | --- | --- | --- |
| Waiting for the key | Encrypted config, after each start | 200 | 503, `waiting_for_key` | 503 |
| Running with an encrypted config | After the right key | As today | As today | Works |
| Running with a plain config | Always | As today | As today | Works |

A waiting myctx counts as running for systemd and Docker, so they do not restart it. The worker has only its own address. `GET /status` there says if it waits or runs, and no answer means that it is stopped. With `myctx serve --with-worker`, there is one process and one key.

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
- **A file with the key, which a script brings and myctx deletes.** A folder that is only in memory, such as `/run`, is not on every system. On a disk, a deleted key can often be read again.
- **Check who has the port, and send the key as it is.** Linux shows the user of each port. But another program can take the port between the check and the sending, macOS and Docker need another check, and a person with `curl` checks nothing.
- **HTTP over a Unix socket.** Then no other program can take the place of myctx. But it needs a folder with the right owner, and in containers one more command, because our image has no `curl`. With the transport key, it does not matter who has the port.
- **A port below 1024.** On Linux, only root or a service with an extra right can take it. The transport key does not need that right.
- **Only the hash of the program.** It does not say who gets the key, and needs root and a new value for each update. So it is [an extra check](#program).
- **myctx gets the key itself from a key service, as in large clouds.** Then it needs no address. But a person has to run such a service, and myctx needs a login for it on its disk. This can come later as another way.
- **The public address takes the key.** Then the reverse proxy sees the key, and whoever takes over the domain can collect it.
- **myctx stops without the key.** Then nobody can tell a missing key from a broken start, and systemd or Docker start it again and again.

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

<a name="proof"></a>

- **Sensitive records are off until a person proves that they can recover them.** They run one command with their copy of the main key, or with their copy of the database key if the config is plain. It opens the config, compares the ID and turns them on. This checks more than today. A database that already has such records keeps them on.
- **If the main key leaks together with a copy of the config,** all in the list has to change, and each encrypted store needs a new files key.
- **Another program on the same machine can take the port while myctx is off.** It gets nothing that it can open, but myctx cannot start until it is gone. If it keeps the text, it can send it again after a restart, and myctx starts without the other machine. If its owner later gets the disk too, they can open the main key. So after such a case, a person deletes `transport.key` and saves the new public half. Then the old text is worthless.
- **Without the other machine, myctx stays down after a restart** until a person brings the main key. Also after a crash.
- **The daily clean-up and updates need a key or the login of the owner too.** 0019 refused to let the worker clean up, so this needs a decision of its own.
- **The key keeper and the page for the restore key,** which 0019 proposes, wait for a new proposal.

## 6. Building it

1. The encrypted part, with `--main-key-file`. myctx has to accept the rights that systemd gives its key files.
2. Waiting at `unlock_listen`, the transport key and the command that shows its public half. Tests cover a key that is not encrypted, one for another server, a server and a worker that make the transport key at the same time, and a backup without it.
3. The database key, which is the data key of today. [Below](#move) is how it moves.
4. The store keys, which is step 5 of 0024. Each store seals its files key again, without the old main key and the restore key. A `legacy-read-only` store cannot do that. It keeps its old key until `myctx migrate-blobs` has moved its files.
5. The clean-up and updates, after their own decision.
6. The guide, with the other machine, the check of the program, containers, restoring, swap and the TPM. The page about backups says that the main key is not in them.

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

A prototype ran with a real database and a second machine, also after `kill -9` and with a separate worker. It opens an encrypted part with names, has the keys of today, and waits for the key in a file, not over HTTP. The `age` and `curl` commands and the hash of a running program were tried without myctx. Not tried: the HTTP address and the transport key in myctx, myctx in containers, a real reboot, a TPM, an S3 store, and Railway, where each new deployment would need the key.
