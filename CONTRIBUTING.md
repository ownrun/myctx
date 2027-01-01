# Contributing to myctx

This page leads a change from the idea to `main`, for people and coding agents alike. The commands are in [Build and test](docs/build-and-test.md).

**Always:**

- **This repository is public.** Never put real data about people or their systems, live `myctx` records, passwords or keys into files, commit messages, issues or pull requests. Use the people of the [demo](demo/stories.sql) or `alice` and `bob`, with `example.com` and `*.example`. If a commit has such data, rewrite the branch before you push, because a later commit does not remove it.
- **You are responsible** for all that is submitted in your name, also if an AI agent made it. Understand it, and submit only what you may contribute under the [license](LICENSE).
- **If a rule or a [decision](docs/decisions/) is in your way,** say so. Do not work around it.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md), and [report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<a name="propose-a-design"></a>

## 1. Agree on the change

- **A routine fix** can go straight to a pull request.
- **A change of the structure, the schema, sign-in or MCP compatibility** starts with an issue or a draft pull request. Describe the problem, the alternatives, their trade-offs and open questions. What lasts becomes a numbered [decision](docs/decisions/), which is accepted at the merge. If it replaces another one, link both.
- **An issue** follows the [template](.github/ISSUE_TEMPLATE.md), which `gh issue create` does not show when you pass a body. Make sure that a bug is real. Ask the person what only they know, and do not guess.

<a name="layout"></a>

## 2. Find the place

All our crates belong in `crates/`, each in a folder with its name. Some still have to move there ([#390](https://github.com/ownrun/myctx/issues/390)).

- **Each crate answers one question.** It is the first line of its `lib.rs` or `main.rs`, and what the crate never knows comes next. [Decision 0021](docs/decisions/0021-crate-layering.md) explains the layers, says who changes which tables, and has [examples](docs/decisions/0021-crate-layering.md#3-where-does-it-go).
- **A crate uses only crates in the layers below its own,** and may skip layers. [Decision 0021](docs/decisions/0021-crate-layering.md#21-seven-layers) has the layers, and the few arrows that still go to a crate in the same layer. Add no new one. `myctx-web-server` and `myctx-mcp` use only the workflows, the topics of `myctx-database`, its `Caller` and its error, and the types that the browser shares, never the file stores or the keys. No transaction leaves `myctx-database`.
- **To change a crate,** find the one whose question fits.
- **To add a crate,** you need a new question, or another connector, and it must pass the [test for a crate](#rules-for-the-structure). Otherwise it is a module. If it needs the database, the file stores or the settings, add it to the lists in [`deny.toml`](deny.toml) and say why in the pull request. If the crate promises to use neither network nor files, also add a symbolic link `clippy.toml` in its folder to [`no-network-or-files.clippy.toml`](no-network-or-files.clippy.toml).
- **The top of `lib.rs` explains the crate to somebody who sees it for the first time.** It starts with the question and what the crate never knows. Then come, if there are any: words that need an explanation, what the caller must do itself, and what the crate promises, such as never showing a key. Keep it to a few lines: what a single item does stays at that item. [`myctx-age-keys`](crates/myctx-age-keys/src/lib.rs) is an example.
- **A topic has [the same name](docs/decisions/0021-crate-layering.md#25-one-name-for-a-topic-everywhere) in every crate.** A page with several topics has the name that a person sees.
- **Write a crate without I/O and logs, unless it needs them.** I/O is the network, files and the database. Let the caller read and write, and give the crate the values. Return an error with its cause, and let the caller log it. If the crate needs one of them, the top of its `lib.rs` says which and why, and one that logs is in the list for `tracing` in `deny.toml`. `myctx-net-guard`, for example, connects, but does not log.

Everything else is in the folder that its name says, such as `docs/`, `demo/` and `self-hosting/`. Only SQL needs a second look: change access rules in `crates/myctx-schema/sql/rules/`, and tables and data with a new file in `crates/myctx-schema/sql/migrations/`. `crates/myctx-schema/sql/tables/` shows the tables as they are now, so change it together with a migration.

<a name="rules"></a>

## 3. Rules for one area

Before you write, read those that your change touches, and **the top of `lib.rs` in each crate that you change**. It has the rules for only that crate. CI checks some of the rules, and its message says what to do.

### Rules for Rust

- **Our tools refuse** `unsafe`, `unwrap` and `expect` outside tests, `#[allow(...)]`, a `for` or `while` loop that does not `.await`, and the macros in [`dylint.toml`](dylint.toml) without their full path. Use iterators or streams, and fix the cause of a warning.
- **An error has a type** that implements `std::error::Error`, or is `anyhow` where the application only adds context. It is never a `String`, `&str` or `()`. Keep the cause as its `source`, and match variants, not text. Log an error that you cannot return.
- **A text or number with a rule is a [`nutype`](https://docs.rs/nutype),** not a struct of your own. `sanitize` brings it into one form, `validate` refuses the rest with a typed error, and `derive` has only what is used. Different cases are an enum. The type owns its text, and functions borrow it, such as `&Host`. `HostName` and `Port` in `myctx-net-guard` are short examples.
- **What belongs to a type is a function of that type:** how to make it, read it, check it or turn it into something else, such as `SessionToken::generate()` and `SessionToken::from_cookie()`. Look there first and use what exists. If something is missing, add it there and not at the place that needs it.
- **A secret has a type of its own:** a `nutype` around a type of [`myctx-secret`](crates/myctx-secret/src/lib.rs), such as `SessionToken` in `myctx-identity`. Wrap it where it is made or comes in, and call `expose()` only where it is used. If you give a key to another crate, such as a cipher or a parser, use `expose_to()`, and keep everything with the key in it inside of its closure. It then tries to wipe the copies that this leaves on the stack. If it has a form of its own, such as a prefix, its constructor is private, so that nothing else can become one. A struct holds such types and derives `Debug`. No type borrows a secret, and `Zeroizing` is only for a value inside a function. For a key type of another crate, such as `age`, use a `nutype` around that type and write its `Debug` yourself. Older code still has others: change those in the types that you touch.
- **A test with a step that can fail** returns `anyhow::Result<()>` and uses `?` for each one. Unit tests are at the end of the file that they test. If they are much longer than its code, they go to `<module>/tests.rs`, still for that one module. Do not start a `tests.rs` for several modules.
- **Tests of a whole crate** go to its `tests/` folder: those that use only its public interface, and cover several modules or need helpers that themselves use the crate.
- **An import names the full path** from `crate::`, so that it says where something is and stays right when the file moves. `super::` is only for `use super::*` in the tests of that module. Older code still has others: change those in the files that you touch.
- **No Cargo features** in our crates, not even for tests. Helpers for tests go to a crate for tests, such as `myctx-test-basics`.
- **A crate from others** comes from crates.io, and its license fits Apache-2.0. Copyleft-only ones do not.

<a name="rules-for-the-structure"></a>

### Rules for moving and splitting code

- **Start with the callers, not with the files.** Follow a few real operations from the person or the command down to the disk, the database or the network. Note what each step decides and what it has to know. A border belongs where that changes. If you only sort the files by topic, the same tangle is in more places.
- **First join what is written twice, then move it.** Look for a calculation, a loop or an order of steps that exists more than once. The rules for encrypted records were in six places, and no new crate would have changed that.
- **The test for a crate:** What does it do, in one sentence with a verb? Can it be used and tested without the crates beside it? If it is a tool below the services, could another program use it as it is? `myctx-pinned-dir` passes. A list such as "backends" does not, and neither does "what only owners may call".
- **Share only what is really the same.** If a common interface hides a difference, or has a part that only one side can do, keep both sides and share the pieces. A folder takes a stream of any length, but S3 wants it in parts, so one `write` for both would be wrong.
- **Two similar things can differ for a reason.** Find it before you make them the same, also in the history. Otherwise you may remove what one of them needs.
- **Try a new interface with its real callers before you propose it.** In a copy, let them compile and run the tests that exist. Say what you did not try.
- **What is saved keeps its bytes.** A test opens examples that the old code wrote, and does not build them with the code that you change. Never make them again in the same pull request. After a rename, read each text that changed: a script once also renamed a text that is part of the check of every store key.
- **A move only moves.** What the code does changes in another commit, or better in another pull request. Then a reviewer can compare the lines.

### Rules for access

- **PostgreSQL decides who may see or do what.** The application only passes on the answer. A check in the application alone is not enough. Test allowed and denied access.
- **Whose rights apply?** A function of `myctx-database` for a person takes a `Caller` and opens the transaction with the rights of that person or assistant. Clippy refuses to create a `Caller`, and the few places that do it have an exception with the reason.
- **Finding a record is not reading it.** Look at each answer: does it show a text to somebody who may only find the record?
- **Sensitive texts and logins reach PostgreSQL only encrypted.**
- **Only the rules for the trash delete a record or a version for good.**

Read what [permissions](docs/permissions.md) and the [decisions](docs/decisions/) say about your topic first.

### Rules for SQL

- **Access rules are not in migrations,** because a migration cannot use them ([decision 0013](docs/decisions/0013-sql-layout.md)). These are functions, policies, triggers, views and grants. Change their tests with them.
- **A migration can be undone.** A test runs it up, down and up again. If data cannot be restored, the test expects that the way down fails with `ERRCODE = '0A000'`. Never change a merged migration. A pull request adds one at most, unless it says why it needs more. While it is open, edit that one.
- **A text column with a rule has a type with a name,** not a `CHECK` of its own. The Rust type with the same name accepts the same values, so change both together. A list stays `text[]`. Add no column to [`unnamed-columns.txt`](crates/myctx-schema/unnamed-columns.txt), which has the old ones without such a type.
- **Locks have [one order](docs/decisions/0018-locking.md#order-of-locks).** Nobody waits for a network while holding one.

### Rules for routes and tools

- **They only translate:** the input into a call of one function of a service, and its result into an answer. A tool may call two services only if nothing has to happen together. They open no transaction, contain no SQL and do not decide who may do what.
- **Look at the ones next to yours first.** Use the same names, fields, limits and errors. See whether one of them can do it already.
- **Think of both the console and assistants.** Decide for each new action how both do it and who confirms it.
- **Nothing that others call disappears silently.** The old name is refused, and the answer says what to use now.

### Rules for docs

- **Explain each fact in one place.** Search the [guides](docs/README.md) for it first, and link to it. Do not repeat what changes often, such as counts, defaults, and lists of crates, commands or SQL objects.
- **Three guides follow the code.** Update [permissions](docs/permissions.md) with each change of a policy, grant, scope or MCP tool. Add a row to [actions](docs/actions.md) for each new console route or MCP action. Update [Assistant tools](docs/tools.md) with each change of an MCP tool.
- **Steps for one release** go to the [changelog](CHANGELOG.md), not to a guide.
- **Describe what stays.** Name a crate, not the folder where it is today, and do not describe what we are about to remove.
- **Write short and simple sentences** that are exactly true. No em-dashes, smart quotes, arrows or emoji, also not in code.
- **Keep the anchor** when you change a heading.

<a name="review-the-change"></a>

## 4. Review the change

Go through these questions in this order, with your whole diff and the code that calls it. Use them to review the changes of others, too.

**Look first for what can go.** Add code only for a case that can happen today, and name who runs into it.

**A finding needs a case that can happen with our code and our settings.** Try to refute it before you report it or fix it. A disk or a provider that you thought of yourself is not a case.

**A question about your change is a finding.** If somebody asks what a thing is or why it is there, see whether it can go or be clearer before you explain it.

### Is it needed?

- **What is lost without it?** Ask this for each type, field, variant, function, option and public item. That something uses it is not enough, because the user may not need it either. Imagine it removed, or written directly where it is used. If nobody misses anything and no rule or decision requires it, remove it. But an answer that nobody uses can also mean that a caller forgot something: whether a deleted file was there at all is now in the log.
- **Does it say something twice?** Examples are an error with a value that the caller has just passed in, a type around another one that adds neither a rule nor a meaning, a function that only prints such a value, and two variants that every caller treats the same.
- **Does it exist already?** Look in our code, the standard library and the crates that we build anyway, before you add a crate or write your own. Use the type of a library as it is.
- **Does a protection stop something that can happen,** without an easy way around it? If not, and no rule or decision requires it, remove it, and say so in the pull request.
- **What did the change leave behind?** Look for what only the old code needed.

### Is it clear?

- **Does the name say what you get or which rule applies,** and no more than the code does? `refuse_private` says its rule. `check_addresses` did not, and `safe`, `handle` or `process` say nothing. Prefer the positive form: `is_public_ip`. Use several words if they make it clear. Name the whole result and not one step of it, and do not take a name that a library in the same crate has. A file is named after its topic, not `types` or `stream`.
- **Does the type say what it is?** An ID, a unit, a closed choice, and a name or handle that routes or protects something each have a type of their own. Two meanings get two types, even if their rule is the same. An alias is not a type of its own. Text without a rule that is only shown stays a `String`.
- **Is a number with a meaning written once?** Two types with the same limit use one constant. If others calculate with it, offer the result as a function next to it. If another system sets the limits, they are one value that the caller can change.
- **Does it only go down?** Run `cargo tree -p <crate> --depth 1 -e normal` for each crate whose `Cargo.toml` changed, and look up each of our crates in the [layers](docs/decisions/0021-crate-layering.md#21-seven-layers). If one is above, or in the same layer without an arrow there, the code is in the wrong crate: move what both need down, or let a crate above both connect them. A new name in a list of `deny.toml` is no way around it.
- **Does a crate know what is above it?** This also counts without a dependency: a name, a text, a table or an error that belongs to a layer above. For example, `myctx-database` never knows the file stores, so an error of a store is in `TransferError` of `myctx-transfers`.
- **Is it in the right file?** A helper with one user is private and next to that user, not `pub(crate)` in a file of helpers. Only something with a topic and tests of its own gets its own file. If a second module needs it, move it to the module whose topic it is. A module does not import a helper from another one only because it was written there first.
- **Does a re-export hide that something is in the wrong file?** `pub use` in `lib.rs` names what other crates may use, and `pub(crate) use` can offer the parts of one topic in one place, as `ui` does in the console. But if it only passes on what another module needs, or two modules next to each other import from each other, move what both need to a module of its own.
- **Are similar things done the same way?** Read the whole module or small crate, not only your diff. Two similar types have similar names, checks and texts of errors, and one thing has one word.
- **Is it as private as possible?** Use `pub(crate)` only if another module needs it, and `pub` only if another crate does.
- **Are the comments and guides about this code still true?** They also say what it does not cover.

### Can somebody use it wrongly?

- **Must a caller remember a step?** Then one function does both. For example, `myctx-net-guard` checks a host and connects.
- **Must somebody who changes the code remember a step?** Then a test fails if they forget it. An example is a number to raise when a rule changes.
- **Did a move make something public?** What only one module could call is now open to every crate that uses it, also without the check that came before. Let a type show that the check is done, such as `VerifiedKey`.
- **Is text read twice?** Turn it into its type once, where it comes in. The check and the use then get the same value. For a key, whoever starts the program reads the file and checks it, and everything below gets the opened key, not the text or the path.
- **Is a wrong value refused early?** Refuse it when somebody saves it, not when it is used. Check it with the code that uses it later, not with a copy of its rules: the copy accepts what then fails. A wrong setting stops the start. Never drop or ignore it.
- **Does a stricter rule meet old values?** Refuse a value where somebody enters it. What is already saved must still open, or a migration corrects it. An ID from another system stays as that system wrote it.
- **Can a default break its own rule?** Then it must not compile, or a test must fail.
- **How long can it wait?** The caller sets a time limit or gets a default. It covers the whole call, not each step inside.
- **How does the time grow with the input?** Try a very long one if it comes from others. Code that reads the rest of a line again for each character is fast in every short test.

### What if something goes wrong?

- **What is left if it stops here?** Ask this at each `.await` between two steps that belong together. Somebody can stop or kill the server, close the page, or lose the connection. The next try must work, and nothing may say that something still runs when it does not.
- **What can change meanwhile?** Between looking and saving, somebody can edit, delete or hide the record, or another worker can take the job. Check it again in the transaction that saves the result.
- **What does one that always fails do to the others?** A broken file or account must not hold them up, come first again and again, or fill the log.

### What does the reader see?

- **Does the error say what this reader can do?** Who uses the server cannot change its settings, so the text says to ask the administrator.
- **Does an error about a limit say what is allowed and what was entered?** For example: `must be between 1m and 24h, not 30s`. This holds for settings too, because whoever reads the log did not enter the value just now. Write a value as the reader would: `7d` and not `168h`, `more than 0` and not `at least 1ns`. The limit of an integer type is not a rule, so do not show it as one.
- **Can the error show a secret?** Name the setting, the line or the entry. Show a value only if it cannot be a secret in the wrong place. The same goes for the causes of the error, because a library can quote its input.
- **Can a log line show a secret?** Not if the secret has [a type of its own](#rules-for-rust). A type that still holds a plain one never derives `Debug`. Write its `Debug` and its `Display` yourself, without the secret, also if nothing prints it yet: the next person who needs one would derive it. It can instead have neither of them, with a comment that says so. Then code that logs it does not compile.
- **Does something stop working?** The changelog says what, and what to do instead.

### Is it proven?

- **Does the new test fail without the change?** Try it. For a range, test the first and last value and the neighbours that exist. For a performance fix, count requests, database operations or tasks, because times depend on the machine.
- **Does a test fail if you break the new code?** For code with many cases, run [`cargo mutants`](https://mutants.rs) on the functions that you changed. What no test notices needs a test, or can go.
- **Which rule lost its test?** If you remove or change a test, find what it checked, and where that is checked now.
- **Does a test depend on the machine in another way?** For example, compare the text of an error with `{error:#}`. `{error:?}` also has a backtrace if `RUST_BACKTRACE` is set, as in CI.
- **Where else is the same mistake?** Search for it, and fix it everywhere or say where it stays.
- **What does the fix itself change?** Review it like new code.

<a name="build-and-test"></a>
<a name="send-the-change"></a>

## 5. Open a pull request

1. **Bring your branch up to date** with the newest `main`. If another open pull request changes the same files, try a merge with it. Git does not notice a text that the other change made wrong, so search for old names and numbers again.
2. **Answer the [questions](#review-the-change)** and fix what you find.
3. **Run the [checks](docs/build-and-test.md#checks)** that match your change on the final commit.
4. **Keep it to one topic.** If the behavior changes, include tests and updated guides.
5. **Say in the text** what changed and why, what did not change, what you found and left, how you checked it, and which checks you did not run. It becomes the commit message, so it must be as true as the code. For each "always", "never" and "at once", also in the changelog and in comments, find the code that makes it so.

Maintainers squash-merge it when its review is finished and the job "All checks passed" succeeds. They also publish the [releases](.github/release/README.md).
