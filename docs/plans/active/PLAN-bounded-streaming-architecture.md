# PLAN: Bounded streaming architecture for low RAM and slow links

## Context

A 30,000-foot architecture review of blu 0.8.2 plus the merged
`restore-fetch-resilience` branch (`ca748f5`) found one pattern repeating
at every layer: read, write, maintenance, transport, and catalog code all
pull "everything into RAM" and run as a single all-or-nothing operation.
The failure modes below are the concrete cost of that pattern.

### Restore loads the whole selection before it writes

`blu restore` (`src/cli/restore.rs`) prefetches every selected blob,
decrypts it, and stores the plaintext in an unbounded
`HashMap<Hash, Vec<u8>>` before it writes byte one. Memory is O(selection)
rather than O(concurrency). A kill mid-write leaves sparse partial files
that a rerun skips because of the `restore_path.exists()` check.

### `EncBlobReader` re-fetches v3 prefixes

`EncBlobReader::get_bytes` (`src/blob.rs`) issues a range fetch starting
at byte 0 of the v3 blob on every deeper chunk miss. Reading one 64 MiB
incompressible v3 blob sequentially transfers about 4.1 GiB across 256
requests, an O(n^2) amplification. Because of that,
`docs/design/RESTORE_MEMORY_BRIEF.md` must not be implemented as written:
reusing the reader as-is would trade a memory problem for a bandwidth
problem on exactly the slow links this work targets.

### `blu serve` breaks catalog correctness

`src/serve/server.rs` and `src/serve/redb_store.rs`:

- `fetch_range_bytes` buffers full open-ended `Range` requests in RAM.
- `RedbStore::dump_to_indexes` drops `file_times` and `deleted_files`,
  which erases delete tombstones.
- `flush_indexes` calls `push_indexes` without the merge guard the CLI
  path uses.
- `populate_from_indexes` upserts without clearing stale rows.

### Maintenance deletes before it persists

`rewrite_blobs` (`src/blob.rs`, used by `defrag-blobs` and `rm --scrub`)
collects every live chunk in RAM, then deletes the old blobs before the
caller writes and pushes `blob_index`. A crash inside that window is a
data-loss window. `blu rm` (`src/cli/rm.rs`) has the same shape: it
deletes dead blobs before it persists and pushes indexes.

`blu backup` writes `blob_index` once at the very end. Each sealed blob
uses a fresh DEK, so an abort discards all progress, re-uploads the same
plaintext under new hashes, and orphans every previously uploaded
ciphertext.

### Local writes and mirror are unsafe

`backend mirror` (`src/cli/backend_cmd.rs`) re-hashes downloaded blobs
without comparing against the source path, so a corrupt copy can pass.
`Local::write_data` and `write_to_path` (`src/storage/local.rs`) and
`write_index!` (`src/config.rs`) write in place with no temp plus rename.

### Transport covers only two call sites

`src/retry.rs` covers exactly two call sites (`restore` GET and `serve`
index pull) and applies no jitter. HEAD storms hit `restore`, `serve`, and
the serial `doctor` path. Concurrency is hardcoded to values between 8 and
16 across five files.

### The catalog is monolithic

Three monolithic CBOR files load whole into RAM, are cloned three times
during merge (`src/index_merge.rs`), and upload whole on every push.

### Relationship to existing branches and plans

- `docs/design/RESTORE_MEMORY_BRIEF.md` is superseded by Stage 2.
- `docs/reviews/2026-12-29-council.md` holds the Stage 4a gate and the
  Council-locked Stage 5 re-sequencing. Stages 5a through 5d below follow
  that record.
- `docs/plans/active/PLAN-archival-hardening.md` loses five of its six
  workstreams to Stage 4 and to Stage 5. The 64 MiB blob capacity pin, the
  4 MiB FastCDC maximum chunk size, the `.blu/serve.dirty` sidecar WAL, and
  the standalone `docs/design/MULTI_DEVICE_GC_DESIGN.md` are retired in
  favor of the locked v4 contracts. FastCDC is sequenced into Stage 5a,
  while S3 Cargo feature gating and the `serve/server.rs` split are
  sequenced into Stage 5d. Only its docs refresh and CI drift guard
  workstream stays independent.
- `docs/plans/active/PLAN-backup-ux-cleanup.md` UX items sequence into
  Stage 5d, on the new seams. The `-vv` AWS key-ID log leak is pulled
  forward into Stage 3.
- `origin/incremental-index-skip` (`af52212`) must not merge standalone.
  Its local mtime/size stat-skip is ported onto `CatalogStore`'s
  `local_stat_cache` table as specified in
  `docs/design/CATALOG_PACKS_DESIGN.md`.

## Goals

- Steady-state memory stays bounded (under 512 MiB RSS) for bulk CLI
  workflows, independent of vault size or selection size.
- Every storage operation survives high-latency, bandwidth-constrained,
  and intermittent links without losing multi-hour progress.
- Data-loss windows and silent catalog corruption are eliminated in
  `rewrite_blobs`, `rm`, local writes, `mirror`, and `blu serve`.
- Irreversible blob-framing and catalog-format changes pass the 3-seat
  Architectural Review Council before implementation.

## Non-goals

- Changing the cryptographic key hierarchy (PQ hybrid UK -> KEK -> DEK ->
  ChaCha20-Poly1305) or the `blu agent` daemon protocol.
- Breaking S3 Intelligent-Tiering cold storage semantics: blobs stay at
  least 128 KiB and eligible, and stay separate from hot catalog and keys.
- Adding a server-side coordination database or breaking mnemonic-only
  recovery from dumb object storage.
- Landing FastCDC, S3 Cargo feature gating, or the `serve/server.rs` module
  split ahead of the format and catalog locks. FastCDC ships with `BLUB` v4
  in Stage 5a; S3 gating and the `serve/server.rs` split ship in Stage 5d.
- Preserving v2/v3 blob read support, monolithic `BLUI` v2 index support,
  or `--upgrade-format` migrators. Pre-v4 vaults restore through a legacy
  binary per `docs/design/LEGACY_V2_V3_RESTORE.md`.

## Design notes

Stage 1 is write-before-delete. `rewrite_blobs` and `rm` persist and push
indexes first, then delete. Local backend objects and index files write to
a temp path and rename. `mirror` verifies the downloaded blob hash against
the source before it commits the copy. In `blu serve`, the redb store
gains tombstone and last-write-wins tables that carry `file_times` and
`deleted_files`, populate clears tables before it loads, flush goes
through the same merge guard as the CLI with a redb resync after, and
`Range` responses stream instead of buffering the remainder.

Stage 2 is a bounded streaming read engine. Restore works in blob groups
instead of a whole-selection map: each group streams into a `.part` file,
is verified, renamed atomically, and dropped, and files already complete
are skipped before any fetch. The `EncBlobReader` v3 path keeps a prefix
buffer so sequential access never re-reads from byte 0, which removes the
amplification and makes the reader safe to reuse.

Stage 3 is shared transport resilience in `src/storage/`: jittered retry,
explicit timeouts, and one configurable concurrency budget covering GET,
PUT, HEAD, thaw, doctor, and catalog I/O, defaulting to a conservative 2
to 4 with a `--jobs` override. HEAD storms go away via single-pass
restore classification, a bounded or sampled doctor blob-presence check,
and a targeted, cached serve preflight. Per-blob sealing stops copying the
plaintext twice, and `-vv` no longer enables AWS SDK debug output that
logs access key IDs.

Stage 4 is a council-gated greenfield lock, recorded in
`docs/reviews/2026-12-29-council.md`, over two coupled contracts.
`docs/design/BLOB_V4_FORMAT.md` locks `BLUB` v4: a 16 MiB stored payload
target with a 1/2/4/8/16 MiB tail ladder, 64 KiB AEAD segments with 512 KiB
aligned `serve` read windows, a per-chunk `raw`/`zstd` codec tag that leaves
the zstd level and the incompressible-skip threshold as writer policy, no
plaintext `plaintext_len` in the header, an encrypted payload-tail `BlobToc`,
a catalog-mirrored wrapped DEK, FastCDC at 128 KiB / 512 KiB / 2 MiB, a
raised `thaw --status` bare cap of 20,000, and a greenfield drop of v2/v3
reads and `--upgrade-format`.
`docs/design/CATALOG_PACKS_DESIGN.md` locks the catalog: immutable
primary-facts `BLUI` v4 delta packs under `indexes/` with LIST discovery, a
power-of-2 padding ladder, size-tiered compaction via `covered_ids`,
path-keyed HLC ops that decouple `FileManifest` from `content_hash`, 2-phase
14-day grace-period GC (`RetireBlob` and `PurgeBlob`, with `--immediate` as
a solo override), separate local `redb` files (`.blu/catalog.redb` and
`.blu/serve.redb`, mode `0600`, 64 MiB capped cache, plaintext local paths
relying on OS full-disk encryption) sharing one `CatalogStore`, and a durable
local encrypted `.blu/outbox/` for `blu serve`. Both are irreversible locks,
so nothing is implemented before the gate.

Stage 5 lands the locked contracts in four substages. `5a` is the pure module
move plus `BLUB` v4 and FastCDC, so the format lands before any v4 vault
exists. `5b` is the immutable catalog packs, the shared `CatalogStore`, the
`serve` outbox, and the crash, concurrency, and mnemonic-recovery evidence,
and it ends at a mandatory mid-stage Council checkpoint. `5c` is the
resumable writer and streaming maintenance surface, built only on a proven
catalog. `5d` is the deferred structural work: the `serve/server.rs` split,
S3 Cargo feature gating, and the remaining UX items on the new seams.

## Stages

Stage 1: Data-safety and catalog correctness fixes
  1a: Persist and push indexes before deleting old or dead blobs in
      `rewrite_blobs`, `defrag-blobs`, and `rm`
  1b: Atomic local writes (`temp` plus `rename`) for local backend objects
      and index files, plus source-hash verification in `backend mirror`
  1c: Fix `blu serve` catalog correctness (`file_times` and
      `deleted_files` in `redb`, clear tables on populate, merge-guarded
      flush, streaming `Range` responses)

Stage 2: Bounded-memory streaming restore and `EncBlobReader` fix
  2a: Fix `EncBlobReader` v3 prefix reads so sequential access never
      re-fetches from byte 0
  2b: Replace `restore` whole-selection `HashMap` prefetch with
      blob-grouped streaming to `.part` files, verify, atomic rename, drop
      blob, and pre-fetch skip of completed files
  2c: Byte-level restore progress and verification under 512 MiB RSS with
      kill-and-resume at 50 percent

Stage 3: Unified slow-link transport layer
  3a: Move jittered retry, timeouts, and a single configurable concurrency
      budget (default 2 to 4, `--jobs` override) into the shared storage
      layer across GET, PUT, HEAD, thaw, doctor, and catalog I/O
  3b: Eliminate HEAD storms (single-pass restore classification,
      bounded/sampled `doctor` blob presence check, targeted/cached
      `serve` preflight)
  3c: Collapse redundant per-blob sealing copies and stop `-vv` from
      enabling AWS SDK debug output that logs access key IDs

Stage 4: Council gate on greenfield format and catalog lock
  4a: Convene the 3-seat read-only Council (`gemini-4-neon`,
      `openai-gpt-63-astra`, `claude-opus-5-6#xhigh`) on blob size and
      per-segment compression framing, and on immutable delta indexes plus
      a shared local `redb` working store
  4b: Lock `docs/design/BLOB_V4_FORMAT.md` and
      `docs/design/CATALOG_PACKS_DESIGN.md`, document the pre-v4 recovery
      path in `docs/design/LEGACY_V2_V3_RESTORE.md`, update this plan, and
      retire or re-scope the superseded `PLAN-archival-hardening` items

Stage 5: Locked v4 contracts for streaming format, catalog, and maintenance
    Prerequisite: the delete-resurrection and deferred-reclaim hotfix, plus
      a green headless smoke and PQ test run, land before 5a
  5a: Pure-move the `src/blob/` and `src/catalog/` module splits first,
      then implement `BLUB` v4 (dropping v2/v3 read support and
      `--upgrade-format`), FastCDC at 128 KiB / 512 KiB / 2 MiB, and the
      raised `thaw --status` bare cap of `20_000`
  5b: Implement immutable `BLUI` v4 catalog packs, the shared
      `CatalogStore` (`.blu/catalog.redb` and `.blu/serve.redb`, mode
      `0600`, 64 MiB capped cache, `local_stat_cache`), the durable
      `.blu/outbox/` for `blu serve`, and the crash, concurrency, and
      mnemonic-recovery tests, then hold the mandatory mid-stage Architectural
      Review Council checkpoint before Stage 5c
  5c: Implement checkpointed resumable `backup`, streaming `rewrite_blobs`
      and `defrag-blobs`, and explicit `blu gc` (dry-run by default, 14-day
      grace window, `--immediate` solo override)
  5d: Split `src/serve/server.rs`, add the optional S3 Cargo feature gate,
      and land the remaining `PLAN-backup-ux-cleanup` UX items on the new
      seams

## Acceptance

Stage 1:

- A crash injected between index push and blob delete in `rewrite_blobs`
  and in `rm` leaves a vault that restores and passes `blu doctor`.
- Killing a local backend write or an index write mid-flight leaves no
  partial target file, only a temp path the next run replaces.
- `backend mirror` rejects a deliberately corrupted destination blob and
  reports the mismatch.
- `blu serve` round-trips a deleted file as a tombstone through
  `dump_to_indexes` and `populate_from_indexes`, and repeated
  populate-then-flush cycles leave no stale rows.
- An open-ended `Range` request on a large blob is served without
  buffering the remainder in RAM.

Stage 2:

- Restoring a series larger than RAM completes with peak RSS under
  512 MiB.
- Reading one 64 MiB incompressible v3 blob sequentially transfers close
  to its ciphertext size instead of the current roughly 4.1 GiB.
- Killing restore at 50 percent and rerunning skips completed files and
  resumes without re-downloading them.
- Chunk hashes, file hashes, dedup, and output paths are unchanged.

Stage 3:

- Retries apply to GET, PUT, HEAD, thaw, doctor, and catalog I/O, and
  jitter is asserted by unit tests.
- Concurrency defaults to the conservative budget and respects `--jobs`.
- Restore issues one classification pass, doctor runs a bounded presence
  check, and serve preflight reuses cached results instead of re-HEADing
  every blob.
- `-vv` output contains no access key IDs.
- A slow-link restore of a multi-blob selection completes with zero failed
  blobs.

Stage 4:

- Three independent read-only council critiques are recorded, with a
  synthesis naming adopted, rejected, and dropped items.
- Any material direction change produces a dated brief in
  `docs/reviews/`.
- Blob framing and catalog format contracts exist in `docs/design/`
  before any code that depends on them lands.

Stage 5a:

- A sealed `BLUB` v4 blob carries exactly the 16 MiB stored payload target or
  the smallest rung of the 1/2/4/8/16 MiB tail ladder, and no other size.
- FastCDC streaming and slice APIs emit byte-identical boundaries for
  identical input, including 4096-byte slices, and prepending one byte to a
  file preserves most downstream chunks.
- A single chunk read fetches exactly the segments its `stored_len` spans, so
  a random chunk read is O(1) in blob size rather than a prefix scan.
- Deleting the catalog and reading a blob's header plus tail segment recovers
  its full ToC and every chunk from a bare bucket.
- A pre-v4 blob is refused outright, with no partial read.

Stage 5b:

- A catalog push over a slow link transfers O(delta) rather than the whole
  catalog.
- Packs ingested in any shuffled order, and with duplicates, produce
  identical materialized state.
- Two peers that chunk identical content differently converge with one
  `content_hash`, two manifests, and no conflict.
- `kill -9` immediately after a `serve` PUT returns 200 loses zero
  acknowledged writes, and the next start drains `.blu/outbox/`.
- Deleting `.blu/catalog.redb` and pulling rebuilds identical materialized
  state from `indexes/`.
- The mandatory mid-stage Council checkpoint after 5b passes before 5c
  begins.

Stage 5c:

- An interrupted `backup` resumes from a checkpoint without re-uploading
  already sealed blobs.
- `defrag-blobs` streams a large vault below the 512 MiB RSS bound.
- Normal `rm`, `serve DELETE`, and `rewrite_blobs` delete zero backend blobs.
- `blu gc` defaults to dry-run, respects the 14-day grace window, and
  recomputes full reachability before it deletes anything.

Stage 5d:

- No `src/serve/*.rs` file exceeds roughly 1.5k LOC after the split.
- `cargo build --no-default-features` succeeds without the AWS SDK, and a
  local-only vault flow passes on that build.
- The `PLAN-backup-ux-cleanup` acceptance checks stay green on the new
  seams.

## References

- `src/cli/restore.rs` (`restore`, `prefetch_blobs`, `get_cached_bytes`,
  `COLD_CLASSIFY_CONCURRENCY`, the `restore_path.exists()` check)
- `src/blob.rs` (`EncBlobReader::get_bytes`, `BLOB_CACHE_CAPACITY`,
  `rewrite_blobs`)
- `src/cli/rm.rs`, `src/cli/backend_cmd.rs`
- `src/storage/local.rs` (`write_data`, `write_to_path`),
  `src/storage/s3.rs`
- `src/config.rs` (`write_index!`)
- `src/retry.rs`, `src/serve/index_sync.rs`
- `src/serve/server.rs` (`fetch_range_bytes`, `flush_indexes`)
- `src/serve/redb_store.rs` (`dump_to_indexes`, `populate_from_indexes`)
- `src/index_merge.rs`
- `docs/design/RESTORE_MEMORY_BRIEF.md` (superseded by Stage 2)
- `docs/design/BLOB_V4_FORMAT.md`, `docs/design/CATALOG_PACKS_DESIGN.md`,
  `docs/design/LEGACY_V2_V3_RESTORE.md`
- `docs/reviews/2026-12-29-council.md`
- `docs/design/BLU_SERVE_DESIGN.md`,
  `docs/design/ENVELOPE_ENCRYPTION_DESIGN.md`
- `docs/plans/active/PLAN-restore-fetch-resilience.md`
- `docs/plans/active/PLAN-archival-hardening.md`
- `docs/plans/active/PLAN-backup-ux-cleanup.md`
- `origin/incremental-index-skip` (`af52212`)
- `AGENTS.md` (Architectural Review Council protocol and seats)
