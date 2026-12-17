# Share application-level encryption across blob stores

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

Disk or bucket encryption alone exposes attachments to anyone with storage access. Per-store formats multiply recovery tools.

<a name="decision"></a>

## 2. Decision

Encrypted stores share `LCB2`, an authenticated streaming format. Fresh per-blob data keys are wrapped under store generation keys, sealed to recipients by hybrid post-quantum `age` envelopes. Trusted configuration outside the store pins generation-key commitments.

Immutable blobs are published before their database references commit, accepting unreferenced objects over a distributed transaction.

<a name="alternatives-considered"></a>

## 3. Alternatives considered

- **Provider SSE or disk encryption only:** covers lost media, not backups or leaked credentials.
- **Client-side encryption:** blocks server-side indexing, range reads, and verification unless every client holds keys.
- **Per-blob `age` encryption:** rotation would re-encrypt every attachment.

<a name="consequences"></a>

## 4. Consequences

Recipient changes rewrap generation keys, not payloads. Key compromise can expose earlier copies and requires [generation rotation](../operations/storage.md#respond-to-a-key-compromise). Recovery needs matching configuration and keys. Publication order permits [consistent DB-first backups](../operations/backup-and-restore.md#back-up-the-instance) but requires garbage-collection coordination.
