# Keep the settings and secrets of the server in one file

**Accepted.** [Building it](#building) says what is there already.

## 1. Context

The settings of the server are in `config.toml`, but its secrets are not. Each one has a variable, and most have a second one with `_FILE` that names a file. So:

- One model for embeddings needs up to four variables beside the table `[embeddings]`, and a second model needs four more with other names.
- Compose mounts each secret as a file of its own, and each file needs the right owner and mode.
- The code carries paths and the names of variables around, only to read a token later and to name it in an error.
- Nobody can protect all secrets at once, because they are in many places.

## 2. Decision

**`config.toml` has all settings of the server, also the secrets, first as plain text.** Each secret is next to what it belongs to: the token of a model in the table of that model.

- **A secret has only one place.** If an old variable is still set, the server does not start and says where the value belongs now.
- **The server does not start if the file has a secret and everybody on the machine can use the file.** A group may read it.
- **The settings come from one place too.** That is the file that `MYCTX_CONFIG` names, or else `/etc/myctx/config.toml`. Some platforms, such as Railway, cannot give a container a file. For them the whole text can be in `MYCTX_CONFIG_TOML`. If both variables are set, the server does not start.
- **An error does not show a secret that is in its own field,** also if somebody forgot the quotes. If a secret is in the field of another setting, such as `dimensions`, the error can show it. The same is so for a token of embeddings or an S3 key that is a number of about 20 digits or more without quotes.
- **What belongs to a person stays in the database.** People connect their mailboxes and other accounts while the server runs, and the logins are encrypted there. `[connectors]` has only the rules for the whole server.
- **The main key stays outside.** The backup has `config.toml` and the database, and the main key opens what is encrypted in that database.
- **The database owner has its own login.** Keep owner credentials and setup passwords outside the server settings. [0026](0026-clean-up-in-the-worker.md#database-addresses) defines one process override for either login, `MYCTX_DATABASE_URL` or `MYCTX_DATABASE_URL_FILE`.

**The next step is an encrypted part in this file,** which [0025](0025-key-from-outside.md) decides. Then the key for the database is in that part too. One file with everything in it is what makes that simple.

## 3. Alternatives

- **Encrypt first, in a second file only for secrets.** Then a model has its address in one file and its token in another one, and both must fit together.
- **Keep the variables beside the file.** Then nobody knows which value counts.

## 4. Consequences

- Until the file is encrypted, whoever reads it or a backup of it has the secrets in it. Before, a backup of `config.toml` had none. So backups must be encrypted, as the guide already says.
- Commands of the database owner that need a setting with a secret beside it get the file from the administrator.

<a name="building"></a>

## 5. Building it

Each step is a pull request of its own:

1. The providers of embeddings and their tokens. This is built.
2. The secrets of sign-in providers and of token introspection. This is built.
3. The keys of S3 stores. This is built.
4. The address of the database. This is built.
5. The private keys of encrypted file stores. **Open:** in plain text, a backup would have them next to the files that they open. So this step waits for the encrypted part of [0025](0025-key-from-outside.md).
