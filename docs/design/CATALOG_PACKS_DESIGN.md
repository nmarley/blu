# Catalog packs and local working store

**Status:** Normative contract, locked 2026-12-29 by the Architectural Review
Council (operator confirmed all defaults: Bucket 1 items 3 and 4, Splits 1A,
2A, 3A, 4A). The wire format and the local-store schema are irreversible in
practice, so neither changes without a new Council gate.

**Scope:** the catalog: immutable delta packs under `indexes/`, the
primary-facts record model, HLC ordering and merge rules, LIST discovery,
size-tiered compaction, two-phase garbage collection, the unified local
`redb` store, the `blu serve` outbox, checkpointed writers, and
mnemonic-only recovery.

**Companions:** [`BLOB_V4_FORMAT.md`](BLOB_V4_FORMAT.md) locks the blob side.
[`LEGACY_V2_V3_RESTORE.md`](LEGACY_V2_V3_RESTORE.md) covers pre-v4 recovery.
[`ENVELOPE_ENCRYPTION_DESIGN.md`](ENVELOPE_ENCRYPTION_DESIGN.md) remains the
canonical key-hierarchy reference.

## 1. Greenfield cutover

Catalog packs replace every monolithic index file:

| Replaced file | Current type |
| --- | --- |
| `indexes/index.dat` | `PlainIndex` |
| `indexes/blob_index.dat` | `BlobIndex` |
| `indexes/tags.dat` | `TagIndex` |

Under greenfield rules the old readers, writers, merge functions, and the
`EncryptedSerializable` index path are deleted. The catalog is packs, and the
local `redb` store is a materialized view of them.

Backend objects:

- Catalog packs live under `indexes/` as `StorageClass=STANDARD` with tag
  `blu-role=catalog`. They MUST never enter an Intelligent-Tiering archive
  tier, because `open`, `pull`, and `doctor` must stay instant.
- Key material stays under `keys/` with the same class and tag.
- Blobs stay under `blobs/`; see [`BLOB_V4_FORMAT.md`](BLOB_V4_FORMAT.md).

## 2. Why the catalog changed

The old `PlainIndex` conflated file identity with the chunk recipe:
a `FileRef` keyed by `content_hash` also carried `chunkmetas`, and
`merge_plain_index` (`src/index_merge.rs`) treated two different chunkings of
identical bytes as corruption:

```
file hash <h> has conflicting chunkmetas across indexes
```

Two peers with different chunk sizes, or one peer after a chunking-profile
change, could not both publish the same file. The same conflation forced whole
catalog rewrites on every push, made deletes racy (see the R1
delete-resurrection bug in `merge_blob_index`), and made resumable writes
impossible.

v4 splits the two facts:

- **What the bytes are:** `content_hash` plus `total_size`, chunk-independent.
- **How those bytes were cut:** an ordered `Vec<ChunkRef>`, addressed by its
  own `manifest_id`.

Peers that chunk the same file differently now publish the same
`content_hash` and two different, non-conflicting manifests.

## 3. Primary facts only

The wire carries primary facts, never derived state. Reverse maps
(`chunk_hash -> locations`, `tag -> paths`) are recomputed locally on ingest.

Normative record types follow. Writers encode deterministically: shortest
integer encoding, definite lengths, and the field order given here. Readers do
not require canonical re-encoding of a whole pack (section 4.5), but the
`manifest_id` preimage in section 3.3 is canonical because it is hashed.

### 3.1 `Hlc`

```
Hlc {
    timestamp_ms: u64,
    seq: u32,
    device_id: [u8; 16],
}
```

CBOR encoding is a 3-element array `[timestamp_ms, seq, device_id]`, with
`device_id` as a 16-byte `bstr`.

Total order: compare `timestamp_ms`, then `seq`, then `device_id` bytewise.
That is a strict total order across every pair of HLCs, so any set of facts has
exactly one winner.

`device_id` is a random UUID generated once per `.blu/` checkout when its local
store is created, and stored in the `meta` table. It is not secret and is not
derived from the identity. A fresh machine gets a fresh `device_id`; that is
correct, because it is a writer identity, not a vault identity.

Local write (send):

```
l = max(now_ms, last.timestamp_ms)
c = if l == last.timestamp_ms { last.seq + 1 } else { 0 }
hlc = Hlc { timestamp_ms: l, seq: c, device_id }
last = hlc
```

Remote ingest (receive), with `(l, c)` local and `(l_m, c_m)` remote:

| Relation | New local state |
| --- | --- |
| `l_m > l` | `(l_m, c_m + 1)` |
| `l_m == l` and `c_m >= c` | `(l, c_m + 1)` |
| `l_m == l` and `c_m < c` | `(l, c)` unchanged |
| `l_m < l` | `(l, c)` unchanged |

This is the standard HLC receive rule: every subsequent local fact sorts above
every remote fact the device has already observed. On `seq` overflow
(`u32::MAX`) the writer MUST advance `timestamp_ms` by one and reset `seq` to
zero rather than wrap. Wall clock skew only costs ordering precision, never
correctness, because ties break on `(seq, device_id)`.

### 3.2 `BlobRecord`

```
BlobRecord {
    blob_id: Hash,          // Blake3-256 multihash of the encrypted blob object
    kek_version: u16,
    wrapped_dek: Vec<u8>,   // 60 bytes: nonce (12) || ciphertext (32) || tag (16)
    segment_size: u32,      // 65_536
    segment_count: u32,     // ladder value
    chunks: Vec<BlobChunkEntry>,
    created_hlc: Hlc,
}

BlobChunkEntry {
    chunk_hash: Hash,
    payload_offset: u32,
    stored_len: u32,
    raw_len: u32,
    codec: u8,
}
```

`BlobChunkEntry` is field-for-field the blob's `TocEntry`. The record is the
ToC plus the geometry plus the wrapped DEK, so a reader that has the catalog can
compute a segment range and decrypt it without ever fetching the blob header at
byte 0. That mirror is the entire reason for storing `kek_version`,
`wrapped_dek`, `segment_size`, and `segment_count` here; the header keeps its
own copy for bare-bucket recovery.

`blob_id` is the multihash of the encrypted object, so the record is
content-addressed and its backend path is derived, not stored separately.

Merge: at most one `BlobRecord` per `blob_id`. If two records ever claim the
same `blob_id`, the record with the lower `created_hlc` wins, then the lower
`kek_version`. With a fresh random DEK per blob, identical ciphertext is not
producible, so this rule exists only to make the merge total and deterministic.

### 3.3 `FileManifest`

```
FileManifest {
    manifest_id: Hash,
    content_hash: Hash,
    total_size: u64,
    chunks: Vec<ChunkRef>,
}

ChunkRef {
    chunk_hash: Hash,
    raw_len: u32,
}
```

`manifest_id` is the Blake3-256 multihash of a canonical CBOR preimage: a
3-element array

```
[content_hash, total_size, chunks]
```

where `content_hash` is a `bstr`, `total_size` an unsigned integer, and
`chunks` an array of 2-element arrays `[chunk_hash, raw_len]`, in file order.
The preimage contains exactly those three items and nothing else, so any
implementation can recompute it from the stored fields and MUST reject a
manifest whose recomputed id disagrees.

`total_size` MUST equal the sum of `raw_len` over `chunks`.
`chunks` MUST be non-empty for a non-empty file and empty for an empty file.

Two peers chunking identical bytes differently produce the same `content_hash`
and two different `manifest_id`s. Both manifests are valid, both are retained,
and neither is a conflict. A `PutPath` op decides which one a path currently
uses.

### 3.4 `CatalogOp`

Ops are path-keyed facts. CBOR encoding is a 2-element array
`[variant_tag, body]`, where body is an array with the fields in the order
below.

| Tag | Variant | Body |
| --- | --- | --- |
| 1 | `PutPath` | `[path, manifest_id, content_hash, size, hlc]` |
| 2 | `DeletePath` | `[path, hlc]` |
| 3 | `SetTag` | `[path, tag, present, hlc]` |
| 4 | `RetireBlob` | `[blob_id, hlc, retired_at_ms]` |
| 5 | `PurgeBlob` | `[blob_id, hlc]` |

`path` is a text string: the vault-relative path with `/` separators. Writers
encode it with `to_string_lossy`, and readers MUST reject an empty path, an
absolute path, or a path containing a `.` or `..` component.

`tag` is a text string already sanitized by `sanitize_tag`
(`src/tag.rs`): lowercase, whitespace trimmed, internal spaces replaced by
`-`. Writers MUST store the sanitized form so peers converge without
re-sanitizing. Readers MUST reject a tag that is empty, longer than 128 bytes,
or containing a control character.

`SetTag` with `present = false` is the removal form. One op type covers add and
remove, so tag state is a single last-write-wins cell rather than a set with
separate add and remove logs. The CLI's hash-prefix tag targeting resolves to
live paths before it emits ops, so the wire never sees a hash-keyed tag.

`RetireBlob` is the only way a blob becomes a deletion candidate, and
`PurgeBlob` records that its backend object is gone.

### 3.5 Merge rules

Merging is per key and monotone. Any set of packs, replayed in any order, with
any duplicates, produces byte-identical materialized state.

| Key | Rule |
| --- | --- |
| path (`PutPath` / `DeletePath`) | highest `hlc` wins; `DeletePath` wins on its own `hlc` and leaves a tombstone |
| (path, tag) (`SetTag`) | highest `hlc` wins, including `present = false` |
| blob (`BlobRecord`) | one per `blob_id`; lower `created_hlc`, then lower `kek_version` |
| manifest (`FileManifest`) | one per `manifest_id`; content-derived, so duplicates are identical |
| retired (`RetireBlob`) | **earliest** `retired_at_ms` wins (minimum), so the grace clock never starts later than first observed |
| purged (`PurgeBlob`) | terminal; once present, the `blob_id` stays purged |

`PurgeBlob` beating every other fact for the same `blob_id` is safe because
`blob_id` is a hash of ciphertext that includes a fresh random DEK: the same
id cannot be regenerated, so a purge can never be undone by a later write.

Derived materialization:

- **Live path:** the winning fact for a path is a `PutPath`.
- **Live chunk set:** the union of `chunks` over every live path's manifest.
- **Chunk locations:** for each live `chunk_hash`, every `BlobChunkEntry` in a
  `BlobRecord` that is neither retired nor purged.
- **Deterministic location preference:** a reader picks the first entry sorted
  by highest `created_hlc`, then lowest `blob_id` bytes. Newest-first keeps
  reads on the freshly written, hot blob when a chunk exists in several.
- **Multiple locations are supported.** One `chunk_hash` MAY live in any
  number of non-retired blobs. Dedup never rewrites a blob, so duplication is
  expected after rewrites, and reads just need a deterministic choice.
- **Tags:** `tag_reverse` contains only `(tag, path)` pairs whose winning
  `SetTag` has `present = true`.

Test obligation: a property test ingests a fixed op set in many shuffled
orders, with duplicated packs, and asserts identical materialized state.

## 4. Pack wire format

### 4.1 Backend naming

```
indexes/t<NNN>-<pack_id_hex>.pack
```

- `NNN` is the tier as three zero-padded decimal digits (`t000` through
  `t255`). Zero padding is REQUIRED: without it, `t10` sorts before `t9` and a
  single `LIST` cannot order tiers.
- `pack_id_hex` is the lowercase hex of the full `pack_id` multihash bytes (68
  characters for Blake3-256), so the name is self-verifying.
- `pack_id = blake3_multihash(encrypted_pack_bytes)`, over the complete object
  as stored, from the `BLUI` magic through the AEAD tag.

The tier prefix means one `LIST indexes/` is enough to sort highest-tier packs
first and skip superseded tier-0 deltas without downloading them.

### 4.2 Envelope

All integers little-endian. Header size is `12 + N`; with `N = 60` that is 72
bytes.

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| `0..4` | 4 | Magic `"BLUI"` | `0x424C5549` |
| `4..6` | 2 | `format_version` | `4` (`LE u16`) |
| `6..8` | 2 | `kek_version` | KEK version wrapping this pack's DEK |
| `8..12` | 4 | `wrapped_dek_len` = `N` | `60` |
| `12..12+N` | `N` | `wrapped_dek` | `nonce` (12), `ciphertext` (32), `tag` (16) |
| `12+N..` | rest | AEAD box | `nonce` (12), `ciphertext`, `tag` (16) |

- Cipher: ChaCha20-Poly1305, fresh random 256-bit DEK per pack, random 12-byte
  nonce stored inline (one AEAD box per pack, so a random nonce is safe).
- AAD is exactly 6 bytes: `magic(4) || format_version_le(2)`.
- `kek_version`, `wrapped_dek_len`, and `wrapped_dek` are deliberately outside
  the AAD, which is what preserves header-only KEK rotation: re-wrap the DEK,
  rewrite the header, and the payload tag still verifies.
- The magic and version in the AAD stop a pack body from being accepted under
  a different format or a later schema.

### 4.3 Plaintext padding ladder

The AEAD plaintext is

```
compressed_len (LE u32) || zstd(cbor(CatalogPack)) || 0x00 padding
```

and its total length `P` is exactly a power of two, at least 4 KiB:

```
4 KiB, 8 KiB, 16 KiB, 32 KiB, 64 KiB, 128 KiB, 256 KiB, 512 KiB,
1 MiB, 2 MiB, 4 MiB, 8 MiB, 16 MiB
```

Rules:

- `P >= 4 + compressed_len`, and `P` is the smallest ladder value that fits.
- `P <= MAX_PACK_PLAINTEXT_BYTES` (16 MiB). A writer that would exceed it MUST
  split into several packs; it MUST NOT round up past 16 MiB. Compaction obeys
  the same limit, one tier `t + 1` pack per disjoint input group; see section
  5.2.
- Padding bytes are zero and are inside the AEAD, so they are authenticated.
  A reader MUST reject a pack whose padding is not all zero.
- Object size is `12 + N + 12 + P + 16`, which is `40 + N + P` and `100 + P`
  bytes when `N = 60`. The inline AEAD nonce counts: it is part of the box, not
  part of the header. The provider learns only a size class: pack sizes are
  uniform in powers of two rather than proportional to the number of ops, which
  keeps `LIST` output and object sizes from leaking catalog activity volume.

### 4.4 `CatalogPack`

CBOR map with exactly these keys, in this declaration order:

```
CatalogPack {
    schema_version: u16,        // 1
    tier: u8,
    created_hlc: Hlc,
    covered_ids: Vec<Hash>,
    blobs: Vec<BlobRecord>,
    manifests: Vec<FileManifest>,
    ops: Vec<CatalogOp>,
}
```

Tier 0 is a delta written by a normal writer (`backup`, `serve`, `rm`,
`rewrite_blobs`). Tier `n + 1` is produced only by compaction.

`covered_ids` lists every pack id this pack supersedes, transitively. A fresh
peer that ingests this pack can skip all of them.

Writer ordering, for reproducible bytes and reviewable diffs:

- `covered_ids` ascending by pack id bytes,
- `blobs` ascending by `blob_id`,
- `manifests` ascending by `manifest_id`,
- `ops` ascending by `(hlc, variant_tag, primary_key_bytes)`, where
  `primary_key_bytes` is `path` for the path and tag ops (then `tag` for
  `SetTag`) and the `blob_id` bytes for `RetireBlob` and `PurgeBlob`.

The `ops` order compares keys that every variant actually has: blob ops carry
no `path`, so sorting on path alone would be undefined for them.

### 4.5 Decode validation

A reader MUST reject a pack when any of these fail:

1. Object name parses as `t<NNN>-<hex>.pack` and `multihash(stored_bytes)`
   equals `<hex>` decoded. This is the only integrity check that runs before
   decryption.
2. `format_version == 4`, magic is `BLUI`.
3. `N <= 4096`, and object size equals `12 + N + 12 + P + 16` with `P` a
   power of two in `[4096, 16 MiB]`.
4. AEAD decrypt succeeds with the AAD above.
5. `compressed_len + 4 <= P`, and every byte of `[4 + compressed_len, P)` is
   `0x00`.
6. Decompressed size is at most `MAX_PACK_DECOMPRESSED_BYTES` (64 MiB). The
   zstd decoder runs with that output bound, never unbounded.
7. CBOR decodes with no trailing bytes, `schema_version == 1`, and the decoded
   value's field validation below holds. Canonical re-encoding is **not**
   required here: the AEAD tag and `pack_id` already authenticate the exact
   pack bytes, so demanding byte-identical re-encoding would only add a
   fragile encoder-version dependency. Canonical CBOR remains required for the
   `manifest_id` preimage in section 3.3, which is hashed and therefore needs a
   single reproducible encoding.
8. `tier` matches the tier in the object name.
9. Every `FileManifest`'s recomputed `manifest_id` equals the stored one.
10. Every `BlobRecord` has `segment_size == 65_536`, a `segment_count` in the
    ladder, a `wrapped_dek` of length 60, and `BlobChunkEntry` values that
    satisfy every `BlobToc` validation invariant in
    [`BLOB_V4_FORMAT.md`](BLOB_V4_FORMAT.md) section 7.2.
11. Every `Hash` in `covered_ids` is a 34-byte Blake3-256 multihash.

Packs never contain plaintext file bytes, plaintext names of unindexed local
files, or key material beyond a wrapped DEK.

## 5. Discovery and compaction

### 5.1 `LIST` discovery

Sync is:

1. `LIST indexes/`. Ignore keys that do not match the pack naming pattern,
   logging them once per run.
2. Sort discovered packs by `tier DESC`, then `pack_id` ascending.
3. Skip any `pack_id` already in `ingested_packs` or `covered_packs`.
4. Fetch and ingest the remainder, bounded by the shared `Transport`
   concurrency budget (`src/storage/transport.rs`, default 3, `--jobs`
   override).
5. For each ingested pack, record `pack_id` in `ingested_packs` and every id in
   its `covered_ids` in `covered_packs`.

Each pack commits to the local store in its own transaction, so an interrupted
sync resumes at the next un-ingested pack. Because ingest applies the merge
rules, order within a run only affects latency, not the result.

The `covered_packs` skip is what keeps a long-lived vault cheap: a fresh
`blu open` on a compacted vault fetches the top-tier packs and never touches
the thousands of tier-0 deltas they superseded.

### 5.2 Compaction

Trigger: a tier `t` has at least `COMPACTION_TIER_THRESHOLD` (8) uncovered
packs. "Uncovered" means the pack's id appears in no higher-tier pack's
`covered_ids`.

Protocol:

1. Select the uncovered packs at tiers `<= t`.
2. Materialize their merged state.
3. Retain the winning LWW op for every path and every `(path, tag)` key,
   including live `DeletePath` tombstones. Tombstones are never dropped by
   compaction in v4; tombstone pruning is a separate, council-gated change.
4. Deduplicate `BlobRecord`s by `blob_id` and `FileManifest`s by
   `manifest_id`.
5. Prune records that are finished: whenever a blob has a `PurgeBlob` fact, the
   object is already physically gone (including after `blu gc --immediate`), so
   drop its `BlobRecord` and `RetireBlob` immediately. The `retired_at_ms` age
   does not matter here and MUST NOT be consulted; `PurgeBlob` is the terminal
   marker and is retained.
6. Partition the input packs into disjoint groups such that each group's merged
   pack fits `MAX_PACK_PLAINTEXT_BYTES` (16 MiB). Build one tier `t + 1` pack
   per group, whose `covered_ids` contains only that group's input pack ids plus
   each of those inputs' own `covered_ids`, transitively closed. Each output
   pack therefore supersedes exactly the objects it replaces, and no pack ever
   exceeds 16 MiB at any vault scale.
7. For each output pack: upload, then verify by `HEAD` on the exact object name
   plus a size match.
8. Only after a pack is verified, delete that pack's covered lower-tier objects
   from `indexes/`.

Grouping proves itself: if the merged compressed size of the selected inputs
fits in one pack, the partition is a single group and the outcome is one tier
`t + 1` pack. Density only forces multiple output packs when the inputs really
exceed the cap.

Crash safety at each step:

- Crash before upload: nothing changed.
- Crash after upload, before delete: the new pack exists and the old ones do
  too. Ingestion is idempotent and `covered_packs` skips the olds, so the state
  is correct and the next compaction pass deletes them.
- Crash mid-delete: some olds remain. Same reasoning; deletion resumes.
- Crash between two output groups: each group is independently upload-then-
  delete, so every completed group is consistent and the unfinished one simply
  reruns.

Compaction is single-writer-safe without a lease because the deletion order is
"upload and verify first, delete second". Two peers compacting concurrently
produce two tier `t + 1` packs with overlapping `covered_ids`; both are valid,
both are ingested, and the merge rules make the overlap harmless.

### 5.3 Reader 404 resilience

A peer can lose a race: it lists a tier-0 delta, and compaction deletes that
delta before the fetch.

On a 404 during a pack fetch, the reader MUST:

1. re-`LIST indexes/` once, and
2. drop any pack no longer present, ingest the still-present superseding
   higher-tier pack, and continue.

One retry per sync pass. A second 404 for the same pack is an error. This is
safe because a deleted pack is always covered by a higher-tier pack that
predates the deletion.

## 6. Two-phase garbage collection

### 6.1 Hard rule

Normal operations NEVER delete backend blobs. `blu rm`, `blu serve DELETE` and
object overwrite, `blu defrag-blobs`, and `rewrite_blobs` all leave every
object under `blobs/` in place. They only publish catalog facts:

| Operation | Emits |
| --- | --- |
| `blu rm` | `DeletePath` for each removed path, `RetireBlob` for blobs whose last reference went away |
| `blu serve` DELETE | `DeletePath`, `RetireBlob` |
| `blu serve` overwrite | `PutPath` for the new manifest, `RetireBlob` for a replaced blob |
| `rewrite_blobs` / `defrag-blobs` | `BlobRecord` for each new blob, `RetireBlob` for each old one |
| `blu backup` | `BlobRecord`, `FileManifest`, `PutPath`, `RetireBlob` for replaced blobs |

This removes the class of bug where a delete lands while a peer's merge is
still in flight (the R1 delete-resurrection regression) and it makes every
normal write append-only.

### 6.2 Phase 1: mark

`RetireBlob` is emitted with `retired_at_ms = now_ms`, the marking device's
wall clock, at the moment the writer observes that no live path references any
chunk that only this blob holds.

`blu gc` also marks, in dry-run or execute mode:

- live blobs with no live chunk references (for example after an interrupted
  rewrite),
- unindexed backend orphans discovered by `LIST blobs/`: objects with no
  `BlobRecord`. Their grace clock starts at the object's `last_modified`, since
  no `RetireBlob` fact exists yet; the gc run emits one.

Dedup rule: a new write MUST NOT deduplicate against a chunk whose only
location is a retired blob. The chunk is re-sealed into a fresh live blob
instead. Without this rule, a peer could keep a deleted blob alive forever in
the "live" set.

### 6.3 Phase 2: sweep

`blu gc` is the only command that deletes blobs.

| Flag | Behavior |
| --- | --- |
| default | dry run: report every candidate, its size, its age, and its blocking reason |
| `--execute` | actually delete |
| `--grace-days 14` | default grace window |
| `--immediate` | explicit solo-operator override, equivalent to `--grace-days 0` |

A candidate blob is deletable only when all four preconditions hold:

1. **Fresh view.** A `pull` completed in this same run without discovery
   errors, so the local live set is not stale.
2. **Age.** `now_ms - retired_at_ms >= grace_days * 86_400_000`, where
   `retired_at_ms` is the minimum across all `RetireBlob` facts for the blob,
   or the object's `last_modified` for an orphan.
3. **Full reachability recomputation.** Recompute the live chunk set from every
   live `PutPath` through its `FileManifest`, from scratch, ignoring
   incremental caches.
   The location set for a live chunk MUST be evaluated across **all currently
   non-purged `BlobRecord`s**, which includes retired-but-not-yet-purged blobs.
   It MUST NOT be evaluated from the non-retired `chunk_locations` table
   alone, because that table exists for read preference, not for survival: a
   chunk whose only remaining copy sits in another retired blob is still
   recoverable until that blob is purged.
   The blob is deletable only if no live chunk's surviving location set is
   exactly this blob; a chunk with another surviving location is still
   readable, and a chunk with no other location blocks the delete.
4. **Delete, then record.** `DELETE` the backend object (treating 404 as
   success), then emit `PurgeBlob` and push that delta.

Two retired blobs holding the only surviving copies of one live chunk must
never both be swept in a single run. The sweep therefore applies step 3
sequentially: deleting a candidate immediately removes it from the surviving
non-purged set that the next candidate is tested against. Candidate A is
deletable only if B still holds the chunk; once A is gone, B is no longer
deletable, and the next run repeats the test from a fresh pull. Evaluating all
candidates against one stale snapshot would delete both and lose the chunk.

Step 4's order is deliberate: deleting first means the catalog never claims a
blob is present when it is gone. If the push fails after the delete, the next
gc run re-checks, finds the object missing, and emits `PurgeBlob` then.

`retired_at_ms` is a wall clock from the marking device, so a badly skewed
clock can shorten the effective window. That is acceptable for a solo-operator
household with NTP-synced machines, and precondition 3 still blocks deleting
any blob that a live catalog fact references. The invariant that survives clock
skew is the important one: the sweep can only ever remove a blob that no live
`PutPath` chain needs. A monotonic counter instead of a wall clock is deferred
and would be a council-gated change.

### 6.4 Offline-peer safety

The grace window is a correctness bound, not a comfort margin.

- **Peer offline less than the grace window.** It returns, pulls the
  `RetireBlob` facts, and stops deduplicating against the retired blobs. Its
  later writes re-seal chunks that the retired blobs hold, so the sweep cannot
  orphan them.
- **Peer offline at least the grace window.** Writes it made while offline may
  reference chunks whose only location the sweep removed. This is detected, not
  silently corrupted: a restore of an affected path fails with a distinct
  missing-chunk error naming the blob, and the peer re-seals that chunk from
  local plaintext. The peer still holds the files, so no data is lost, only
  re-uploaded.

The rule that makes this argument hold is "never dedup against a retired
blob" plus "recompute reachability from scratch before every delete". A peer
that has synced can only reference live blobs, and a peer that has not synced
fails loudly instead of reading garbage.

## 7. Local working store

### 7.1 One type, two files

`CatalogStore` lives in `src/catalog/store.rs` and backs two separate `redb`
files:

| File | Owner | Purpose |
| --- | --- | --- |
| `.blu/catalog.redb` | CLI | pull, backup, restore, rm, gc, doctor |
| `.blu/serve.redb` | `blu serve` | HTTP handler state, outbox replay |

The files are separate on purpose: `redb` allows one process to open a database
for writing, so a CLI process and a serving daemon must not share one file.
They share the code, not the file.

- Mode `0600` on create and on open. Opening MUST verify the mode and fail
  closed if it is looser, rather than silently continuing.
- Cache size is capped at `CATALOG_CACHE_BYTES` (64 MiB default, configurable
  up to 128 MiB) with `redb`'s `set_cache_size`. This overrides `redb`'s 1 GiB
  default, which alone would exceed the 512 MiB RSS budget.
- Paths in the local store are plaintext, and the store relies on OS
  full-disk encryption. The operator confirmed this on 2026-12-29. Only
  backend objects are encrypted.

### 7.2 Tables

| Table | Key | Value | Notes |
| --- | --- | --- | --- |
| `meta` | `&str` | bytes | `schema_version`, `device_id`, local HLC state |
| `ingested_packs` | pack id (`Hash`) | `u64` ingested at ms | idempotent ingest |
| `covered_packs` | pack id (`Hash`) | unit | ids skipped because a higher tier covers them |
| `blobs` | `blob_id` | `BlobRecord` | mirrors the `BLUB` v4 header |
| `chunk_locations` | `chunk_hash` | `Vec<ChunkLocation>` | derived; `(blob_id, payload_offset, stored_len, raw_len, codec)` |
| `manifests` | `manifest_id` | `FileManifest` | content-addressed |
| `paths` | path | `PathState` | `(manifest_id, content_hash, size, hlc, deleted)` |
| `tags` | `(path, tag)` | `TagState` | `(present, hlc)` |
| `tag_reverse` | `(tag, path)` | unit | derived; present tags only |
| `retired_blobs` | `blob_id` | `(retired_at_ms, hlc)` | phase-1 marks |
| `purged_blobs` | `blob_id` | `hlc` | phase-2 confirmations |
| `local_stat_cache` | path | `(mtime_ns, size, content_hash, manifest_id, scanned_hlc)` | local-only scan skip |

`chunk_locations` and `tag_reverse` are local derived indexes over primary
facts. They are never serialized to a pack.

`local_stat_cache` replaces merging `origin/incremental-index-skip` (`af52212`)
standalone. The mtime/size stat-skip is ported onto this table instead of being
carried as a separate branch: if a path's `(mtime_ns, size)` still matches a
recorded scan, `blu backup` skips reading the file at all.

### 7.3 Rebuildable view

The local store is a materialized view. Nothing in it is authoritative.

Deleting `.blu/catalog.redb` and running `blu pull` reconstructs the entire
catalog from `indexes/` packs. The only things that do not survive are locally
regenerable: `device_id` and the HLC state (a new `device_id` is generated,
which is correct for a fresh checkout), and `local_stat_cache` (repopulated
lazily, costing one extra full file scan).

`blu doctor` MUST be able to assert this: a rebuild test deletes the store,
pulls, and compares the materialized state to a snapshot taken before deletion.

## 8. Durable local encrypted outbox

### 8.1 Why

`blu serve` must never acknowledge a write it could lose. Buffering the delta
in memory and flushing later is exactly the failure `PLAN-archival-hardening`
tried to patch with the `.blu/serve.dirty` sidecar WAL. The outbox supersedes
that sidecar: instead of a marker that says "you may have unsaved state", the
outbox holds the actual sealed objects that still need uploading.

### 8.2 Layout and contents

- Directory `.blu/outbox/`, mode `0700`.
- Files mode `0600`.
- Subdirectories `blobs/` and `packs/`.
- Contents are only encrypted `BLUB` v4 blobs and encrypted `BLUI` v4 packs.
  Zero plaintext, zero plaintext paths, zero plaintext sizes.

### 8.3 Commit protocol before HTTP 200

1. Seal the blob or blobs into `.blu/outbox/blobs/<blob_id_hex>`.
2. Build and seal the tier-0 delta pack into
   `.blu/outbox/packs/t000-<pack_id_hex>.pack`, containing the matching
   `BlobRecord`, `FileManifest`, and `PutPath` / `DeletePath` / `RetireBlob`
   ops.
3. For each file: write to a `.tmp` sibling, `fsync` the file, `rename` into
   place, `fsync` the parent directory.
4. Apply the pack's facts to `.blu/serve.redb` in one write transaction and
   commit it.
5. Return HTTP 200.

Every acknowledged write is therefore durable in two places: the local store
(so immediate reads work) and the outbox (so the remote will get it).
`kill -9` anywhere after step 5 loses nothing acknowledged.

### 8.4 Read-after-write

While a pack referencing a blob is still pending in `outbox/packs/`, the
`serve` blob reader checks `.blu/outbox/blobs/` before the backend. A GET that
arrives microseconds after a PUT reads the sealed local copy, not a 404.

### 8.5 Background flusher

- Runs through the shared `Transport` (`src/storage/transport.rs`), so it
  inherits jittered retry with `max_attempts`, `retry_base_delay`, and
  `retry_max_delay` from `TransportConfig`.
- ALWAYS uploads the blobs a pack references before the pack itself. A
  catalog fact that names a blob which is not yet on the backend would let a
  peer fail a restore against a healthy vault.
- After the pack upload is verified, unlink the outbox pack, then its blobs,
  then `fsync` the directories.
- Flush order across pending packs does not matter for correctness: packs are
  commutative facts, so any order converges. Only blobs-before-pack matters.

### 8.6 Startup crash recovery

1. Delete every `*.tmp` file under `.blu/outbox/` (a partial write that never
   reached its rename).
2. Replay every sealed pack in `outbox/packs/` into `.blu/serve.redb`. Replay
   is idempotent because ingest is transactional and merge is monotone.
3. Resume uploading pending blobs, then packs, before the health endpoint
   reports ready. The daemon MAY serve reads from the local store and outbox
   during this window, but must not claim readiness.

## 9. Checkpointed writers

### 9.1 `blu backup`

Tier-0 delta packs make backup resumable:

1. Seal blobs as usual.
2. Every `BACKUP_CHECKPOINT_BLOBS` (16) sealed blobs, publish one tier-0 delta
   pack containing the new `BlobRecord`s, `FileManifest`s, and `PutPath` ops,
   and record the `local_stat_cache` update for each fully written file locally
   in `.blu/catalog.redb`. The stat cache is local-only and NEVER appears inside
   a pack: it is machine-specific scan state, not a catalog fact.
3. Push the pack, then continue.

A rerun after an abort:

- skips files whose `(mtime_ns, size)` still matches `local_stat_cache`,
- re-chunks the rest with FastCDC (local reads only, no network),
- skips chunks already live in `chunk_locations`,
- uploads only genuinely new blobs.

So an aborted backup loses at most the checkpoint window's worth of sealing
work, and never re-uploads a completed checkpoint.

### 9.2 `rewrite_blobs` and `defrag-blobs`

Process blobs in bounded batches (`REWRITE_BATCH_BLOBS` = 4):

1. Read live chunks of the batch's blobs through the v4 reader.
2. Seal new blobs with the same chunks.
3. Publish one tier-0 delta pack with the new `BlobRecord`s and a `RetireBlob`
   for each old blob.
4. Drop the batch, take the next.

Old blobs are never deleted inline. They become deletion candidates and wait
for the grace-period sweep. That bounds RSS to a batch, keeps the vault
readable throughout, and removes the write-before-delete window entirely.

## 10. Mnemonic-only recovery

### 10.1 Standard recovery

```
blu identity recover            # BIP39 mnemonic, plus 25th word if set
blu open --type s3 --bucket <b> --dir <vault>
```

`open` pulls `keys/`, then `LIST indexes/`, then ingests packs into a fresh
`.blu/catalog.redb`. No server-side state, no coordination service, and no
catalog object other than `indexes/` is required.

### 10.2 Bare-bucket salvage

When `indexes/` is lost but `blobs/` survives:

1. `LIST blobs/`.
2. For each object, read the header and recover the payload tail ToC as
   specified in [`BLOB_V4_FORMAT.md`](BLOB_V4_FORMAT.md) section 7.3.
3. Decrypt and decompress every chunk payload the ToC lists.

Paths and manifests do not survive this path, because they lived only in the
catalog. The result is per-blob plaintext: the concatenated chunk payloads of
each blob, one recovered file per blob, which the operator can re-scan into a
fresh vault. Section 7.3 is why the format pays for a header copy of the
wrapped DEK and an in-payload ToC: without them, bare-bucket salvage would be
impossible, and the mnemonic alone could not recover any bytes.

## 11. Module boundaries

Stage 5a starts with a pure move, no behavior change, into `src/catalog/`:

| File | Owns |
| --- | --- |
| `mod.rs` | public surface: `CatalogStore` handle, ingest, materialized queries |
| `types.rs` | `Hlc`, `BlobRecord`, `BlobChunkEntry`, `FileManifest`, `ChunkRef`, `CatalogOp`, merge rules |
| `pack.rs` | pack naming, envelope, padding ladder, encode, decode, validation |
| `store.rs` | `redb` tables, transactions, mode and cache enforcement, rebuild |
| `sync.rs` | `LIST` discovery, ingest order, `covered_packs`, 404 re-list |
| `gc.rs` | mark, sweep, reachability recomputation, grace window |
| `outbox.rs` | outbox write, replay, flush ordering, retry |

Constraints:

- `types.rs` holds no I/O and no `redb` dependency, so merge rules are unit
  testable as pure functions.
- `store.rs` is the only module that opens a `redb` database.
- `sync.rs` and `gc.rs` own no blob decryption; they call `src/blob/`.
- `outbox.rs` writes only sealed bytes; it must not be able to construct
  plaintext blobs or plaintext packs.

### 11.1 Mandatory mid-stage Council checkpoint

An Architectural Review Council checkpoint runs after Stage 5b lands (catalog
packs, the local working store, and the crash, concurrency, and
mnemonic-recovery tests) and before Stage 5c begins.

Reason: 5b is where the catalog model first meets real crash and concurrency
behavior. A drift check there is cheaper than discovering at Stage 6 that the
merge rules or the outbox ordering were subtly wrong. The checkpoint is
mandatory, not advisory-only, and it gates 5c.

## 12. Constants summary

| Constant | Value | Notes |
| --- | --- | --- |
| `PACK_FORMAT_VERSION` | `4` | `BLUI` envelope |
| `PACK_SCHEMA_VERSION` | `1` | `CatalogPack` CBOR schema |
| `MIN_PACK_PLAINTEXT_BYTES` | `4_096` | bottom of the padding ladder |
| `MAX_PACK_PLAINTEXT_BYTES` | `16_777_216` | top of the ladder |
| `MAX_PACK_DECOMPRESSED_BYTES` | `67_108_864` | zstd output bound |
| `COMPACTION_TIER_THRESHOLD` | `8` | uncovered packs per tier |
| `GC_DEFAULT_GRACE_DAYS` | `14` | sweep default |
| `CATALOG_CACHE_BYTES` | `67_108_864` | `redb` cache, 64 MiB |
| `BACKUP_CHECKPOINT_BLOBS` | `16` | sealed blobs per delta pack |
| `REWRITE_BATCH_BLOBS` | `4` | rewrite batch size |
| `OUTBOX_DIR_MODE` | `0o700` | `.blu/outbox/` |
| `OUTBOX_FILE_MODE` | `0o600` | outbox files |
| `CATALOG_STORE_MODE` | `0o600` | `catalog.redb`, `serve.redb` |

## 13. Acceptance

- Two peers chunk one file differently, both push, and both converge with one
  `content_hash`, two manifests, and no conflict error.
- Packs ingested in any shuffled order, with duplicates, produce identical
  materialized state.
- A fresh `blu open` against a compacted vault downloads only the top-tier
  packs, confirmed by counting requests.
- Killing a compaction between upload and delete leaves a vault that pulls
  cleanly, and the next pass finishes the delete.
- A 404 on a delta mid-sync triggers exactly one re-`LIST` and a successful
  ingest of the superseding pack.
- `blu rm` deletes no backend object; `blu gc` in dry-run deletes nothing;
  `blu gc --execute` deletes only blobs that pass all four preconditions.
- `kill -9` immediately after a `serve` PUT 200 loses zero acknowledged writes,
  and the next start drains the outbox.
- Deleting `.blu/catalog.redb` and pulling reproduces the full materialized
  state, including tags and tombstones.
- A vault recovered from mnemonic plus `keys/` plus `indexes/` restores every
  live path, and a bare `blobs/` bucket recovers per-blob plaintext via the
  tail ToC.

## References

- [`BLOB_V4_FORMAT.md`](BLOB_V4_FORMAT.md): blob geometry, ToC, header.
- [`LEGACY_V2_V3_RESTORE.md`](LEGACY_V2_V3_RESTORE.md): pre-v4 recovery.
- [`ENVELOPE_ENCRYPTION_DESIGN.md`](ENVELOPE_ENCRYPTION_DESIGN.md): key
  hierarchy and DEK wrapping.
- [`S3_COLD_STORAGE_DESIGN.md`](S3_COLD_STORAGE_DESIGN.md): catalog stays hot.
- [`../reviews/2026-12-29-council.md`](../reviews/2026-12-29-council.md): the
  gate that locked this contract.
- `src/index_merge.rs`: the merge functions and the `PlainIndex` conflation
  this design replaces.
- `src/serve/redb_store.rs`, `src/serve/index_sync.rs`: current store shape.
- `src/storage/transport.rs`: shared retry and concurrency budget.
- `src/cli/backup.rs`, `src/blob.rs`: current writer shape.
- `docs/plans/active/PLAN-archival-hardening.md`: superseded sidecar WAL and
  64 MiB blob pin.
- `origin/incremental-index-skip` (`af52212`): stat-skip source, not merged
  standalone.
