# Restore memory brief

**Status:** Draft for follow-up design. Not implemented.
**Scope:** `blu restore`, `src/cli/restore.rs`.
**HEAD:** `587a1c4` (2026-12-20).

## Summary

`blu restore` downloads and decrypts every blob for the whole selection
before it writes the first file. Peak memory is the plaintext size of the
selection. That is fine for a few files and unworkable for `--all` or a
multi-TB vault.

## What it does today

1. `restore()` resolves the selected files to a blob set.
2. `prefetch_blobs()` fetches up to 8 blobs at a time, decrypts and
   decompresses each one, and stores every result in a
   `HashMap<Hash, Vec<u8>>`.
3. Only after that map is complete does `restore()` create files, write
   chunks, and verify hashes.
4. Progress is a TTY-only bar keyed to blob count, with byte totals in
   its message.

The concurrency cap and retries shipped on this branch bound in-flight
downloads, not the result cache.

## Why it will not hold up

- Memory is O(selection), not O(concurrency). A 3.7 GB season holds
  about 3.7 GB of plaintext; a 10.8 GB series holds about 10.8 GB;
  `--all` on a larger vault exceeds RAM.
- It is all-or-nothing. One blob that fails after retries aborts the
  run and discards every successful download. A retry starts over.
- No destination file exists until prefetch completes, so there is no
  partial result and no early playback.
- A process killed during the write phase can leave a partial file that
  the next run refuses to overwrite because of the `restore_path.exists()`
  check.
- `EncBlobReader` already provides a lazy, bounded LRU cache for this
  exact pipeline. Restore keeps a second, unbounded implementation.

## What to change

1. **Reuse `EncBlobReader`.** Replace `prefetch_blobs` and
   `get_cached_bytes` with the existing reader. It already handles v2
   whole blobs, v3 segmented range reads, decrypt, decompress, and a
   10-blob LRU with a worst case near 640 MiB.
2. **Write incrementally.** For each file, create a `.part` file, write
   chunks as the reader yields them, verify the file hash, then rename.
   Peak memory becomes the cache budget plus one chunk.
3. **Make retries cheap.** Leave completed files in place and skip them
   on rerun. Remove or resume `.part` files deliberately.
4. **Report bytes, not just blobs.** Log progress in bytes and per file
   so a piped run is observable.

## Acceptance

- Restore the 10.8 GB series with peak RSS under 1 GB.
- Kill at 50 percent and rerun without re-downloading completed work.
- `blu restore --all` completes on a vault larger than RAM.
- Chunk and file hash verification, dedup, and output paths are
  unchanged.

## Non-goals

- No encryption, catalog, or blob-format changes.
- No new remote service or state store.
- No change to backup behavior.

## References

- `src/cli/restore.rs` (`restore`, `prefetch_blobs`, `get_cached_bytes`)
- `src/blob.rs` (`EncBlobReader`, `BLOB_CACHE_CAPACITY`)
- `docs/design/BLU_SERVE_DESIGN.md` section 4 (serve read path)
