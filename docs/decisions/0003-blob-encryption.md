# Share application-level encryption across blob stores

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Consequences](#3-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

A backup operator or storage provider can hold a complete copy of the
attachments. Relying on disk or bucket encryption alone leaves anyone with
storage read access able to recover plaintext. Separate formats for local
and remote stores would also require separate recovery tools.

<a name="decision"></a>

## 2. Decision

Use a common authenticated, streaming format for encrypted stores. Give each
blob a fresh data key and wrap that key under a store generation. Protect
generation keys for the authorized recipients and pin their commitments in
trusted configuration outside the store.

Publish immutable blobs before committing their database references. Accept
the possibility of unreferenced objects to avoid requiring a distributed
transaction between PostgreSQL and storage.

<a name="consequences"></a>

## 3. Consequences

Routine recipient changes can rewrap the generation keys without rewriting
the payloads. A compromised key can expose previous copies and requires a
different [recovery procedure](../operations.md#respond-to-a-key-compromise).
Recovery depends on retaining matching configuration and keys. Publication
order permits [consistent backups](../operations.md#back-up-the-instance)
and requires coordination with garbage collection.
