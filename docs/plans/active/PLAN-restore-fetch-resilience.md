# PLAN: Restore fetch resilience on slow links

## Context

On 2026-12-20, restoring a 14-blob, 840 MB catalog file from the media
vault (`blackcarrot.de` / `bludata/media`, us-west-2) on a
high-latency link failed repeatedly:

- `blu restore --path '…'` failed 14 of 14 blobs, then 6 of 14, with
  `S3 error: streaming error: minimum throughput was specified at 1
  B/s, but throughput of 0 B/s was observed`
- A follow-up `blu thaw --status` failed 9 of 14 HEADs with `HTTP
  connect timeout occurred after 3.1s`
- Single-blob and 2-blob restores from the same vault succeeded
- Sequential `aws s3api get-object` calls fetched all 938 MiB of
  ciphertext without error

Link measurements at the time: TCP connect about 0.3s, TLS about 1.4s,
first byte about 1.9s. All 14 blobs were hot (INTELLIGENT_TIERING, no
archive status), so cold storage and credentials are not involved.

Two AWS SDK defaults interact badly with 16-way parallel prefetch on
this link:

- Connect timeout defaults to 3.1s. TLS handshakes on 16 simultaneous
  connections can exceed it.
- Stalled-stream protection cancels a download stream that moves less
  than 1 B/s for 5s. Bandwidth-starved streams trip it while other
  connections make progress.

The restore path has no per-blob retry, so one stalled blob aborts the
whole prefetch and discards every blob already fetched. The workaround
used at the time was to download the encrypted blobs with the AWS CLI
and restore through a temporary local backend. That is not a fix.

## Goals

- S3 restores survive high-latency and bandwidth-constrained links
  without manual workarounds.
- Bounded download concurrency, tuned SDK timeouts, and per-blob
  retries with backoff.
- Retries are visible in restore output.
- Fast links behave as before, apart from fewer simultaneous requests.

## Non-goals

- Multipart or ranged-resume downloads, or adopting the S3 Transfer
  Manager.
- Adaptive concurrency or bandwidth probing.
- Disabling stalled-stream protection.
- Changing blob packing, encryption, or catalog formats.
- New CLI flags or config keys for concurrency.
- Reworking thaw, doctor, or serve beyond inheriting the tuned client
  configuration.

## Design notes

### S3 client tuning

`AmazonS3::new` (`src/storage/s3.rs:52`) builds the SDK config with
`aws_config::defaults(BehaviorVersion::latest())`. Add explicit
overrides there:

- connect timeout: 15s (SDK default 3.1s)
- read timeout: 60s (idle between body frames, not total transfer time)
- stalled-stream grace period: 30s (SDK default 5s, threshold stays
  1 B/s)
- keep stalled-stream protection enabled and keep the behavior version

Use the `ConfigLoader` overrides `timeout_config` and
`stalled_stream_protection`, or the equivalent `aws_sdk_s3::config`
builder methods. Extract two small pure functions (`s3_timeout_config`,
`s3_stall_config`) so unit tests can assert the values through their
getters. These settings apply to every S3 call, so thaw, doctor, and
serve inherit the same protection.

Rationale: retrying a whole 64 MiB blob is pointless if the retry
immediately hits a 3.1s handshake limit, and a 5s stall window is too
tight when 8 or more streams share a slow pipe.

### Prefetch concurrency

`prefetch_blobs` (`src/cli/restore.rs:386`) is called with a hardcoded
16 (`src/cli/restore.rs:159`). Replace it with
`PREFETCH_CONCURRENCY: usize = 8`, matching the upload cap
(`DEFAULT_MAX_INFLIGHT_UPLOADS`) and thaw concurrency. Peak download
memory drops from up to 16 x 64 MiB to 8 x 64 MiB. Also lower
`COLD_CLASSIFY_CONCURRENCY` from 16 to 8 so the initial HEAD burst does
not recreate the handshake stampede.

Sixteen was chosen for throughput, but on a slow link it self-throttles
into failures. Eight still saturates a 20 to 30 Mbps link.

### Per-blob retry

Promote `retry_with_backoff` from `src/serve/index_sync.rs:38` into a
shared crate module (`src/retry.rs`) instead of duplicating the loop.
Keep its tests and make the log line caller-neutral.

Use it in the prefetch worker with:

- `PREFETCH_MAX_ATTEMPTS = 3`
- `PREFETCH_BACKOFF_BASE = 1s` (1s, then 2s)
- retry only `BluError::S3Error`; fail fast on `ObjectArchived`, local
  IO, or decrypt errors, which will not heal
- hold the semaphore permit across attempts so in-flight work stays
  bounded

The SDK already retries transient errors internally (3 attempts), so
this is a second, blob-level layer that also covers stalled streams the
SDK gives up on. A retry re-reads the whole blob. Partial data is
dropped before the backoff, so memory does not accumulate.

### Progress

Add `PrefetchEvent::Retrying { blob_path, attempt, max_attempts }`.
The consumer prints it with `pb.suspend` like failures, without
advancing the bar, for example:
`retrying blobs/6/694/… (attempt 2/3)`.

Failure semantics stay all-or-nothing: after the final attempt the blob
emits `Failed`, prefetch returns `StorageError`, and no files are
written.

## Stages

Stage 1: S3 client timeouts and stall grace
  1a: Add the three constants and pure config builders in
      `src/storage/s3.rs`; use them in `AmazonS3::new`
  1b: Unit tests assert connect 15s, read 60s, grace 30s, protection
      enabled

Stage 2: Shared retry helper
  2a: Move `retry_with_backoff` and its tests to `src/retry.rs`; wire
      `src/lib.rs` and `src/serve/index_sync.rs`
  2b: Make the warn text caller-neutral

Stage 3: Prefetch hardening
  3a: Add `PREFETCH_CONCURRENCY = 8` and pass it from `restore`
  3b: Lower `COLD_CLASSIFY_CONCURRENCY` to 8
  3c: Wrap blob reads in `retry_with_backoff` with the S3-only predicate
  3d: Add the `Retrying` event and its progress message
  3e: Unit tests for the retry predicate; keep existing retry tests

Stage 4: Verify and document
  4a: `cargo test`, `cargo clippy`, `cargo fmt --check`
  4b: On the affected link, restore a catalog file with at least 12
      blobs into a scratch `--to` directory with the default S3 backend
  4c: Repeat a local-backend restore and a single-blob S3 restore to
      confirm no regressions
  4d: CHANGELOG entry under Unreleased / Fixed

## Acceptance

- A 14-blob restore from S3 completes with zero failed blobs on the
  link that reproduced the bug, with no manual blob download.
- No `connect timeout occurred after 3.1s` or `minimum throughput … 0
  B/s` aborts on that path.
- Retry output appears only when a blob actually retries.
- Peak in-flight downloads are 8, and peak restore download memory is
  about 512 MiB.
- Local-backend and fast-link restores are unchanged; test suite,
  clippy, and fmt are green.

## References

- `src/cli/restore.rs` (`prefetch_blobs`, `PrefetchEvent`,
  `COLD_CLASSIFY_CONCURRENCY`)
- `src/storage/s3.rs` (`AmazonS3::new`, `read_data`, `read_range`)
- `src/serve/index_sync.rs` (`retry_with_backoff` and tests)
- `docs/plans/archived/PLAN-s3-upload-backpressure.md` (upload-side
  concurrency cap)
- aws-sdk-rust issues 1146 and 1202 (minimum-throughput false
  positives)
- `aws_config::ConfigLoader::timeout_config` and
  `stalled_stream_protection` docs
