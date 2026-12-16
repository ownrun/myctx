# RFC 0005: Linking records across sharing boundaries

- **RFC:** 0005
- **Status:** Implemented (documents existing behavior)
- **Date:** 2026-12-15
- **Related:** [Circle and record permissions](0002-circles-and-item-ownership.md), [MCP tool surface](0004-mcp-tool-surface.md)

## 1. Decision

A link describes how two records relate. It grants no access. PostgreSQL checks the reader's access to both records before returning the link, even when the reader owns one of them.

Consider a CSV export project. The Billing circle can read the project and a ticket, EXP-42. The ticket author also keeps a private customer email that explains the problem. Linking the email lets the author find the original report without copying customer details into a shared ticket.

The [project example](../architecture.md#project-records-and-ticket-links) compares the two views. Showing even a placeholder for the hidden link would disclose that another record exists. Gilbert can see how the tickets relate to the project. He cannot tell from the links that Harvey has a private email. Someone who can read only the project sees no incoming ticket links.

## 2. Direction and permissions

Read `EXP-42 -> part_of -> CSV export` as a sentence. EXP-42 is part of CSV export. The ticket is the source (`from_id`) and the project is the target (`to_id`). A single stored link appears as outgoing on the ticket and incoming on the project.

| Operation | Source | Target |
| --- | --- | --- |
| See the link and its note | Read | Read |
| Create the link, edit its note, or unlink | Write | Read |

These are minimum permissions. A colleague who can edit the ticket and only read the project can associate the ticket with it. Reversing the arrow would require write access to the project. Anyone who can read both endpoints can see the link note. Keep private details out of notes on links between shared records.

## 3. Changes and history

The source, target, and normalized relation identify the link. Self-links are invalid. Use `manage_item_links` with a reason for each change.

- `link` creates the link or replaces its note. Omitting the note clears an existing note. Saving the same trimmed note adds no audit event.
- `unlink` removes the relationship and leaves both records intact. To change direction or relation, remove the old link and create the new one.

Archiving a record keeps its links. The console blocks adding a link from an archived source. Existing links can still identify an archived record to an authorized reader.

Link changes have their own audit events and do not advance either record's version. A reader needs current access to both records to see an event. Each record's history cutoff also applies. Sharing the customer email later may reveal the current link without revealing the original link event.

For an existing link, these checks determine what the reader sees.

```mermaid
flowchart LR
    both{"Can read both records?"} -->|No| hidden["Link and event hidden"]
    both -->|Yes| cutoff{"Event within both histories?"}
    cutoff -->|Yes| all["Link and event visible"]
    cutoff -->|No| limited["Only the link visible"]
```

## 4. Verification

The [link migration](../../migrations/20261213000009_item_links.up.sql) defines the constraints and row policies. The [user identity migration](../../migrations/20261214000003_sql_users_and_admin.up.sql) carries both endpoint checks into audit visibility.

Run the [SQL link suite](../../tests/06_item_links.sql) and the [PostgreSQL MCP tests](../../crates/lifecontext-e2e/tests/e2e_pg18.rs) using the [contributor guide](../../CONTRIBUTING.md#postgresql). Verify both directions of a private link, the audit events visible to each reader, and the difference between editing the source and editing the target.
