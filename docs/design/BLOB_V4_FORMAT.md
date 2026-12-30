# BLUB v4 blob format

**Status:** Normative contract, locked 2026-12-29 by the Architectural Review
Council (operator confirmed all defaults). Nothing in this document changes
without a new Council gate, because the on-disk format is irreversible.

**Scope:** the encrypted blob object (`BLUB` version 4): chunking profile,
per-chunk compression framing, segment geometry, header wire layout, AEAD
construction, payload layout, tail table of contents, and the read algorithm.

**Companions:** [`CATALOG_PACKS_DESIGN.md`](CATALOG_PACKS_DESIGN.md) locks the
catalog side. [`LEGACY_V2_V3_RESTORE.md`](LEGACY_V2_V3_RESTORE.md) covers
reading a pre-v4 vault with an old binary.
[`ENVELOPE_ENCRYPTION_DESIGN.md`](ENVELOPE_ENCRYPTION_DESIGN.md) remains the
canonical reference for the key hierarchy.

## 1. Greenfield cutover

`BLUB` v4 is the only blob format `blu` reads or writes once Stage 5a lands.

- v2 blob read support is deleted.
- v3 blob read support is deleted.
- `defrag-blobs --upgrade-format` and every other format migrator is deleted.
- A v4 binary pointed at a pre-v4 vault MUST refuse to read the vault's blobs
  and MUST NOT attempt a partial read. The documented answer is the legacy
  binary in [`LEGACY_V2_V3_RESTORE.md`](LEGACY_V2_V3_RESTORE.md).

The key hierarchy does not change:

```
User Key (PQ hybrid: ML-KEM-768 + X25519, from BIP39 mnemonic)
  -> wraps KEK (age, one per vault version)
    -> wraps DEK (ChaCha20-Poly1305, one fresh DEK per blob)
      -> encrypts payload segments (ChaCha20-Poly1305)
```

Only the UK to KEK layer is asymmetric. A v4 blob's header keeps the same
`magic / format_version / kek_version / wrapped_dek_len / wrapped_dek` prefix
shape as v2 and v3, so the existing DEK wrapping helpers
(`src/keys/dek.rs`) keep working unchanged.

## 2. FastCDC chunking profile

There is exactly one chunking profile in v4, shared by every write path:

| Path | Current entry point |
| --- | --- |
| `blu backup` (file streaming) | `Chunkerator` (`src/block/chunkerator.rs`) |
| `blu serve` PUT / multipart complete (in-memory slice) | `chunk_bytes` (`src/block/chunkerator.rs`) |
| any future import | same profile, no exception |

The profile is a single shared constant set, not a per-command parameter:

| Constant | Value | Bytes |
| --- | --- | --- |
| `MIN_CHUNK_SIZE` | 128 KiB | `131_072` |
| `AVG_CHUNK_SIZE` | 512 KiB | `524_288` |
| `MAX_CHUNK_SIZE` | 2 MiB | `2_097_152` |

`AVG_CHUNK_SIZE` is `2^19`, so the average-point mask is 19 bits wide.

### 2.1 Algorithm requirements

- The cut-point function is FastCDC (v2020 form): a rolling gear hash over a
  64-bit Gear table, a mask test, and the minimum and maximum size clamps.
- Use the pure-Rust `fastcdc` crate rather than a hand-rolled gear table.
  `src/block/fastcdc.rs` wraps the crate's `v2020` streaming and slice APIs
  with `Normalization::Level1`, at the profile sizes above. One crate, one gear
  table, two entry points, so boundaries are identical by construction instead
  of by reimplementation.
- Normalized chunking is part of the profile, not an implementation detail,
  because normalization changes where boundaries land. v4 uses normalization
  level 1: a `19 + 1 = 20` bit mask before the average point and a
  `19 - 1 = 18` bit mask after it.
- The crate version and its gear table are pinned in `Cargo.toml` and
  `Cargo.lock`. A crate upgrade that changes boundary bytes for identical input
  is a chunking-profile change and MUST come with a document update and a fresh
  dedup population. It is not a wire-format bump: `chunk_hash` is computed over
  plaintext bytes, so old and new profiles coexist safely, they just do not
  deduplicate against each other.
- The streaming file API and the in-memory slice API MUST emit byte-identical
  boundaries for identical input. Neither may look at file position, read
  size, buffer capacity, or slice length when it decides a cut point. A test
  that chunks a fixture three ways (whole slice, 4096-byte slices, streaming
  reader) MUST produce the same chunk hash sequence.
- An empty input produces zero chunks.

### 2.2 Hashing

- `chunk_hash` is the Blake3-256 multihash of the **uncompressed** chunk
  plaintext bytes (`hash::multihash(chunk)`), encoded as a 34-byte multihash
  (1-byte code `0x1e`, 1-byte length `0x20`, 32-byte digest).
- `file_hash` (the catalog's `content_hash`) is the streaming Blake3-256
  multihash over the **raw file bytes**, and is independent of chunking. Two
  peers that chunk the same bytes differently produce the same `file_hash`.
- `blob_id` is the Blake3-256 multihash of the complete encrypted blob object
  as stored on the backend, including header, tags, and padding, which keeps
  the backend path content-addressed and self-verifying.

## 3. Per-chunk compression framing

Chunks are compressed independently. There is no per-blob compression stream,
no cross-chunk dictionary, and no shared context.

Every stored chunk payload is exactly `stored_len` bytes in the payload stream.
There is no inline codec byte: the codec lives only in the ToC entry
(`TocEntry.codec`), so the payload can never disagree with the metadata and a
reader never has to strip a prefix before dispatching.

| `codec` | Name | Payload bytes | Rule |
| --- | --- | --- | --- |
| `0x00` | `raw` | the chunk's plaintext bytes, unchanged | `stored_len == raw_len` is REQUIRED |
| `0x01` | `zstd` | one complete, independent zstd frame | the frame MUST decompress to exactly `raw_len` bytes |
| other | reserved | n/a | readers MUST reject the blob's ToC entry |

An empty payload is not valid for either codec: `raw_len` and `stored_len` are
both strictly positive for every stored chunk.

### 3.1 What is deliberately not locked

These are writer policy, not wire format:

- the zstd compression level,
- the incompressible-chunk skip threshold (the heuristic that decides whether
  to emit `raw` instead of `zstd`).

Writers may tune both freely at any time, and two writers may use different
levels for the same input. Readers dispatch strictly on `TocEntry.codec` and
never infer a level or a skip rule.

### 3.2 Reader safety

A `zstd` frame is untrusted input. Before returning plaintext a reader:

1. rejects `raw_len == 0` or `raw_len > MAX_CHUNK_SIZE` (2 MiB),
2. decodes with a bounded output window of exactly `raw_len` bytes, and fails
   if the frame wants to emit more, produces fewer bytes than `raw_len`, or
   leaves unconsumed trailing bytes in the frame,
3. verifies `multihash(plaintext) == chunk_hash` before returning the bytes.

The `chunk_hash` check is the integrity gate for decompression output. The
AEAD already protects the ciphertext, so this check exists to catch a
mismatched ToC (wrong offsets, wrong `raw_len`, wrong codec) rather than a
network attacker.

## 4. Blob geometry

| Constant | Value |
| --- | --- |
| `SEGMENT_SIZE` (`S`) | 64 KiB (`65_536` bytes of plaintext per segment) |
| `TAG_SIZE` | 16 bytes (Poly1305) |
| on-disk segment | `65_552` bytes (`S + 16`) |
| full blob stored payload | exactly 16 MiB (`16_777_216` = `256 * S`) |
| full blob segment count | `256` |
| maximum chunks per blob | `16_384` (`MAX_CHUNKS_PER_BLOB`) |
| maximum ToC length | 1 MiB (`1_048_576`, `MAX_TOC_BYTES`) |

v4 writers MUST write `S = 65_536`. v4 readers MUST reject any other segment
size, and MUST reject a segment count outside the ladder in section 4.1.

### 4.1 Tail padding ladder

A blob that fills the payload budget is written as a full 16 MiB payload. Any
other sealed blob (a flush, or a tail at end of input) is zero-padded, inside
the AEAD plaintext, to the smallest rung that accommodates
`data_bytes + encoded_toc_len + 8`.

| Rung | Payload bytes | Segments `K` | On-disk bytes with `N = 60` |
| --- | --- | --- | --- |
| 1 MiB | `1_048_576` | 16 | `1_048_912` |
| 2 MiB | `2_097_152` | 32 | `2_097_744` |
| 4 MiB | `4_194_304` | 64 | `4_195_408` |
| 8 MiB | `8_388_608` | 128 | `8_390_736` |
| 16 MiB | `16_777_216` | 256 | `16_781_392` |

How much chunk data a rung holds is not a fixed number: it is
`payload - toc_len - 8`, and `toc_len` depends on how many chunks the blob
carries. A normal 2 MiB rung blob holding a few dozen 512 KiB chunks has a ToC
of about 2 KiB. A dense blob holding thousands of tiny chunks has a much bigger
ToC and correspondingly less room for payload, which is what the packing rule
in section 4.2 controls.

- The 1 MiB minimum rung is roughly eight times S3 Intelligent-Tiering's
  128 KiB minimum eligible object size, so every v4 blob is fully eligible for
  access-tier cooling (see [`S3_COLD_STORAGE_DESIGN.md`](S3_COLD_STORAGE_DESIGN.md)).
  No v4 object can be too small to tier.
- The rung is chosen once, at seal time, and recorded as `K`. A sealed blob is
  never resized or re-padded.
- Padding is written before encryption, so it is authenticated ciphertext like
  any other payload byte and carries no plaintext length signal beyond `K`.

### 4.2 Packing budget rule

While packing chunks into a blob buffer, the writer tracks a running ToC size
budget, `toc_budget_bytes`: a conservative per-entry upper bound that is
replaced with the real CBOR length whenever the writer encodes the ToC. A
chunk is admitted only when all three tests hold after the chunk is added:

```
data_bytes_after + toc_budget_after + 8 <= BLOB_TARGET_BYTES
toc_budget_after <= MAX_TOC_BYTES
entries_after    <= MAX_CHUNKS_PER_BLOB
```

`data_bytes` counts stored chunk payload bytes. `BLOB_TARGET_BYTES` is 16 MiB.

When any test fails, the writer seals the blob at the current rung and starts a
new one. This makes "a sealed blob's payload never exceeds 16 MiB" a local packing
invariant rather than a post-hoc check, and it keeps the ToC under 1 MiB so a
decoder can bound its allocation before reading it.

Payload and on-disk size are not the same number. A full rung blob carries
exactly `16_777_216` payload bytes (16 MiB of plaintext, which is what the
packing rule bounds) and occupies `16_781_392` bytes on disk once the `80`-byte
header and the `256` 16-byte Poly1305 tags are counted. The 16 MiB invariant
applies to the payload, never to the object size.

The cap is deliberately generous. `MIN_CHUNK_SIZE` only governs how a file
larger than 128 KiB is split; a vault of thousands of small files (2 KiB
configs, metadata, thumbnails) yields one chunk per file, and those chunks must
be able to pack densely into a 16 MiB blob. A tight cap would force each small
file into its own 1 MiB padded blob, multiplying small-file storage by 4x to
80x for no gain.

The two caps agree, and the budget enforces both. Section 7.1 derives an exact
worst case: 5 bytes of outer `BlobToc` overhead plus 53 bytes per entry, so
`MAX_CHUNKS_PER_BLOB = 16_384` entries encode to `5 + 16_384 * 53 = 868_357`
bytes, comfortably under `MAX_TOC_BYTES = 1_048_576`. The entry cap is therefore
the real density limit, and no legal packing can push `toc_len` past the ToC
bound.

`toc_budget_bytes` must be an upper bound, never a guess that can shrink. A
writer MAY re-encode the ToC at any packing decision to replace the estimate
with the real length.

## 5. Plaintext header wire layout

All integers are little-endian. `N` is the wrapped DEK length.

| Offset | Size | Field | Notes |
| --- | --- | --- | --- |
| `0..4` | 4 | Magic `"BLUB"` | `0x424C5542`, byte order on the wire is `42 4C 55 42` |
| `4..6` | 2 | `format_version` | `4` (`LE u16`) |
| `6..8` | 2 | `kek_version` | KEK version used to wrap this blob's DEK |
| `8..12` | 4 | `wrapped_dek_len` = `N` | `60` for a ChaCha20-Poly1305 wrapped DEK |
| `12..12+N` | `N` | `wrapped_dek` | `nonce` (12), `ciphertext` (32), `tag` (16) |
| `12+N..16+N` | 4 | `segment_size` = `S` | `65_536` |
| `16+N..20+N` | 4 | `segment_count` = `K` | ladder value: `16`, `32`, `64`, `128`, or `256` |
| `20+N..` | `K * (S + 16)` | AEAD segments | each segment is `ciphertext` (S) then `tag` (16) |

Header size is `20 + N` bytes. A full 16 MiB blob with `N = 60` is therefore

```
20 + 60 + 256 * (65_536 + 16) = 16_781_392 bytes
```

### 5.1 No plaintext length field

v3 carried `plaintext_len` (`P`, a `LE u64` at `20+N`): the exact compressed
length before padding, with the first segment starting at `28+N`. v4 removes it.

Reasons:

- `P` leaks the exact compressed size of a blob's payload to the storage
  provider, which is a strong estimate of the payload's compressibility and so
  of its content class, and for a tail blob bounds how many chunks it holds.
- Segment geometry already yields the payload length: `L = K * S`.
- The exact data extent already lives inside the authenticated payload, as the
  tail ToC (`BlobToc`) plus its footer.

v4 readers MUST NOT expect, require, or infer a length field in the header.

### 5.2 Catalog-mirrored wrapped DEK

The header keeps `kek_version` and `wrapped_dek` so a bare bucket (catalog
objects lost or never written) can still be recovered from `blobs/` alone.

Normal reads do not use that header copy. The catalog `BlobRecord` mirrors
`(kek_version, wrapped_dek, segment_size, segment_count)`, so a chunk read
goes straight from catalog metadata to a segment range GET, with no byte-0
header probe and no extra round trip. See
[`CATALOG_PACKS_DESIGN.md`](CATALOG_PACKS_DESIGN.md) section 3.2.

A reader MAY prefer the catalog copy and MUST verify consistency when it
happens to have both: a header whose `kek_version` or `wrapped_dek` disagrees
with the catalog record is a corrupt vault, not a fallback case.

## 6. AEAD construction

### 6.1 Cipher and keys

- ChaCha20-Poly1305, 256-bit key, 96-bit nonce, 128-bit tag.
- One fresh random DEK per blob (`Dek::generate()`), wrapped by the KEK, and
  stored in both the header and the catalog `BlobRecord`.
- The DEK is ephemeral in process: unwrapped for the duration of the read or
  write, then zeroized.

### 6.2 Per-segment nonce

For segment index `i` with `0 <= i < K` (`u64`):

```
nonce(i) = 0x00 0x00 0x00 0x04 || i.to_le_bytes()
```

The first four bytes are the format version, big-endian, in the four reserved
bytes inherited from v3 (where they are zero). Domain separation is free and
removes any chance that a v3 segment nonce and a v4 segment nonce collide even
if a DEK were ever reused across formats. `(DEK, nonce)` uniqueness rests on
the fresh per-blob DEK plus the strictly increasing index.

Stage 5a changes `segment_nonce` in `src/keys/dek.rs` to take the format
version, or adds `segment_nonce_v4`. It MUST NOT silently change the v3 helper
while v3 code still exists in the tree.

### 6.3 Per-segment AAD

Every segment is sealed with an 18-byte associated data value:

```
SegmentAad = format_version_le(2) || segment_size_le(4) || segment_count_le(4) || index_le(8)
```

which binds the segment to its own position, to the blob's geometry, and to the
format. A segment cannot be reordered, replayed into another blob, spliced into
a different index, or paired with a rewritten header (a changed `S` or `K`)
without failing authentication.

`kek_version` is deliberately **not** in the AAD. This matches v3 and preserves
header-only KEK rotation: rotating the KEK re-wraps the DEK and rewrites
`kek_version` and `wrapped_dek`, leaving every segment payload and tag valid.
The wrapped DEK is itself sealed under the KEK, so the pair `(kek_version,
wrapped_dek)` is authenticated by the unwrap: selecting the wrong KEK version,
or tampering with the wrapped bytes, fails authentication at unwrap time. Put
differently, the segment AAD authenticates the geometry, and the KEK
authenticates the key material. Neither needs the other's field.

## 7. Encrypted payload layout

Let `L = K * S` be the decrypted payload length. The payload is exactly `L`
bytes, and it is fully covered by the `K` AEAD segments.

| Payload range | Contents |
| --- | --- |
| `[0 .. data_end)` | concatenated chunk payloads, each `stored_len` bytes |
| `[data_end .. toc_start)` | zero padding (`0x00`), possibly empty |
| `[toc_start .. L - 8)` | CBOR-encoded `BlobToc`, `toc_len` bytes |
| `[L - 8 .. L)` | 8-byte footer: `toc_len` (`LE u32`) then `toc_magic` `"BTOC"` (`0x42544F43`) |

`data_end` is `max(payload_offset + stored_len)` over all ToC entries.
`toc_start` is `L - 8 - toc_len`.

### 7.1 `BlobToc` schema

CBOR, encoded with ciborium, decoded from the payload tail. Both levels use
compact CBOR arrays, not maps, so there are no key bytes on the wire and the
encoding is fixed:

```
BlobToc  = [ version, entries ]                       // 2-element array
version  = 1                                          // u16
TocEntry = [ chunk_hash, payload_offset, stored_len, raw_len, codec ]
                                                      // 5-element array, in this order
```

| Field | CBOR type | Bytes | Meaning |
| --- | --- | --- | --- |
| `version` | unsigned | 1 | `1` |
| `entries` | array | header + `n * entry_len` | the chunk entries |
| `chunk_hash` | `bstr` | 36 | 34-byte Blake3-256 multihash: `0x58 0x22` then 34 digest bytes |
| `payload_offset` | unsigned | 5 | offset of the chunk payload within the decrypted payload |
| `stored_len` | unsigned | 5 | length of the stored chunk payload (raw bytes or one zstd frame) |
| `raw_len` | unsigned | 5 | decompressed plaintext length |
| `codec` | unsigned | 1 | `0x00` raw, `0x01` zstd |

Per-entry worst case is exactly 53 bytes:

```
1  (5-element array header, 0x85)
36 (chunk_hash: 0x58 0x22 + 34 digest bytes)
5  (payload_offset: 1-byte type + 4-byte value)
5  (stored_len: 1-byte type + 4-byte value)
5  (raw_len: 1-byte type + 4-byte value)
1  (codec: a legal value 0x00 or 0x01 fits in the initial byte)
--
53
```

A future codec value of 24 or above would take 2 bytes, which is a format
change, not a silent cost. The three integers are `u32`, so none can grow past
5 bytes.

Outer `BlobToc` overhead is 5 bytes regardless of entry count up to 65,535
entries:

```
1  (2-element array header, 0x82)
1  (version = 1)
3  (entries array header for 16,384 elements: 0x99 + u16 count)
--
5
```

Total worst-case ToC at `MAX_CHUNKS_PER_BLOB = 16_384` is therefore
`5 + 16_384 * 53 = 868_357` bytes, well under `MAX_TOC_BYTES = 1_048_576`.

The chunk payload occupies `[payload_offset .. payload_offset + stored_len)`
with no prefix, suffix, or separator byte. `codec` appears exactly once, here.
That keeps the `raw` rule exact (`stored_len == raw_len`), removes a class of
"inline tag disagrees with metadata" failures, and means a reader can dispatch
on metadata it has already validated.

### 7.2 Validation invariants

A reader MUST reject the blob when any of these fail:

1. `toc.version == 1`.
2. `toc_magic == "BTOC"`.
3. `toc_len <= MAX_TOC_BYTES` (1 MiB) and `toc_len + 8 <= L`.
4. `entries.len() <= MAX_CHUNKS_PER_BLOB` (16_384).
5. Entries are sorted strictly ascending by `payload_offset` and do not
   overlap:
   `entry[i].payload_offset + entry[i].stored_len <= entry[i+1].payload_offset`.
6. `entry[last].payload_offset + entry[last].stored_len <= toc_start`.
7. `codec` is `0x00` or `0x01`.
8. `codec == 0x00` implies `stored_len == raw_len`.
9. `raw_len > 0` and `raw_len <= MAX_CHUNK_SIZE` (2 MiB).
10. `stored_len > 0` and `stored_len <= MAX_CHUNK_SIZE + 4096` (bounded zstd
    frame overhead above the raw length).
11. No duplicate `chunk_hash` within one ToC (writers must not emit duplicates,
    and a duplicate would make offset lookup ambiguous).
12. Every byte of `[data_end .. toc_start)` is `0x00`.

Invariants 5, 6, and 12 make the padding self-checking: the declared data
extent must be exactly the prefix that chunk payloads occupy, so a reader never
has to guess where padding starts.

Invariant 12 is a **full-blob verification** check. It runs when a caller
decodes a whole payload: `blu doctor --full`, an integrity scan, or any
full-blob read. It MUST NOT run on an O(1) random chunk read or on tail-ToC-only
recovery, because those paths deliberately fetch only the segments they need
and never touch the padding gap. Invariants 1 through 11 run on every path,
including tail recovery, since they only need the ToC itself.

### 7.3 Bare-bucket tail ToC recovery

This is the path when no catalog is available, only `blobs/` objects:

1. Range GET the first `min(object_size, 4096)` bytes. Parse the header and
   read `N`, `S`, `K`. Reject `S != 65_536` and `K` outside the ladder.
2. Fetch the final segment `K - 1`: range
   `[header_len + (K-1) * (S+16), header_len + K * (S+16))`.
3. Unwrap the DEK from the header copy, decrypt the segment with index `K-1`
   and the reconstructed AAD.
4. The footer is the last 8 bytes of that segment: `toc_len` then `"BTOC"`.
5. If `toc_len + 8 <= S`, the whole ToC is inside the final segment: slice
   `[S - 8 - toc_len, S - 8)`.
6. Otherwise fetch the preceding segments `ceil((toc_len + 8) / S) - 1` more,
   in one contiguous range ending at the end of segment `K-1`, and slice the
   ToC across them.
7. Decode, validate, then read chunk payloads by the same random-read
   algorithm in section 8.

A degenerate but valid blob holding zero chunks has `toc_len` for an empty
`entries` array, `data_end = 0`, and a fully zero data region. It contains no
plaintext, and a writer SHOULD NOT create one.

## 8. Read algorithm

### 8.1 O(1) random chunk read

Given a `TocEntry` and the blob geometry from the catalog record (or the
header, when recovering):

```
header_len = 20 + N
first_seg  = payload_offset / S
last_seg   = (payload_offset + stored_len - 1) / S
byte_start = header_len + first_seg * (S + 16)
byte_end   = header_len + (last_seg + 1) * (S + 16)
```

The fetch is exactly `[byte_start, byte_end)`: `last_seg - first_seg + 1`
on-disk segments, no prefix scan, no whole-blob GET. With the `stored_len`
bound from section 7.2, a chunk straddles at most
`ceil((S - 1 + stored_len) / S) = 34` segments, and in practice one to five.

A request for a zero-length byte range (an empty selection, or a chunk
reference with no bytes) MUST be answered without any backend fetch. The
segment computation is skipped entirely rather than being handed an empty
range, which would otherwise produce a `last_seg` below `first_seg`.

The reader validates the ToC entry first (`codec`, `raw_len`, `stored_len`,
`raw_len <= MAX_CHUNK_SIZE`), decrypts the segments with their own indices and
AAD, slices out `[payload_offset .. payload_offset + stored_len)`, dispatches on
`entry.codec`, and verifies `chunk_hash` on the plaintext.

### 8.2 `blu serve` read windows

`serve` aligns a chunk fetch to at least 512 KiB windows: 8 contiguous 64 KiB
segments.

```
window_start = (first_seg / 8) * 8
window_end   = min(window_start + 8, K)
```

Consecutive windows are fetched until `last_seg` is covered. A window never
extends past `K`, and the window for the final chunk is clamped to the tail
segment.

Decrypted segments go into a byte-bounded LRU cache (`SEGMENT_CACHE_BYTES`,
64 MiB default, tunable but capped so the daemon stays well under the 512 MiB
RSS budget). The cache is keyed by `(blob_id, segment_index)` and holds
decrypted plaintext segments.

### 8.3 `blu restore` streaming

`restore` groups files by blob, then streams the contiguous segment span each
blob needs, in ascending index order. For a bulk restore that span is usually
the whole blob: `--all`, or a selection that touches most chunks in the blob,
reads segment `0` through `K - 1` in one pass.

For a narrow selection it reads one contiguous span from its first needed
segment to its last, and only splits into further spans when a large
unrequested gap (bigger than one segment) separates needed chunks. Chunks the
selection did not ask for are skipped during file reassembly, not by cutting a
span short.

Either way the unit is a contiguous span of that blob, never a padded read
window chosen to hide access position. Files are written through a `.part`
file that is verified and renamed atomically before the blob's buffers are
dropped. Memory is O(active blobs * span buffer) rather than O(selection),
which is what keeps bulk restore under 512 MiB RSS.

### 8.4 Traffic-analysis tradeoff

Both read widths are visible to the storage provider. An aligned 512 KiB window
GET (`serve`) reveals roughly which region of a 16 MiB blob a chunk lives in,
plus the access pattern under repeated reads. Contiguous span GETs (`restore`)
reveal which runs of a blob were read, and for a bulk restore that is the whole
object: at up to 16 MiB of transfer for a single small chunk.

v4 chooses per use. `serve` is interactive, so it aligns reads to at least
512 KiB windows (section 8.2) and caches decrypted segments. `restore` is bulk,
so it reads a blob's contiguous needed span, which is usually the whole blob
because a restore needs most of it anyway. Neither choice is a security
boundary: the payload is encrypted end to end, padding is authenticated, and
the provider cannot read content in either case. If the operator wants to
reduce the window signal, `serve` can fetch a whole blob, at the cost of
transferring 16 MiB per cold read. Document the choice, do not hide it.

## 9. Operational impacts

- **Content addressing is unchanged.** Blobs stay at
  `blobs/<d[0..1]>/<d[0..3]>/<d[0..5]>/<d>` via `storage::path_for`
  (`src/storage.rs`), where `d` is the lowercase hex of the `blob_id` digest
  (64 characters). The catalog stays under `indexes/` and keys under `keys/`.
- **S3 class and tags are unchanged.** Blobs are
  `StorageClass=INTELLIGENT_TIERING` with tag `blu-role=blob`; catalog and key
  objects are `STANDARD` with tag `blu-role=catalog`. Every rung is far above
  the 128 KiB minimum eligible size.
- **Object count grows about 4x** for the same data, because the stored payload
  target drops from roughly 64 MiB to exactly 16 MiB. Intelligent-Tiering's
  per-object monitoring fee therefore grows about 4x, still small against
  multi-TB storage, and the number of HEADs and GETs per full scan grows the
  same way.
- **`blu thaw --status` bare scan limit rises from `5_000` to `20_000`.**
  `FULL_STATUS_SCAN_LIMIT` in `src/cli/thaw_cmd.rs` is a 4x adjustment for
  64 MiB to 16 MiB blobs. The rule is unchanged: a bare `--status` refuses to
  HEAD more indexed blobs than the limit and asks for `--all --status` or a
  narrowed selection.
- **Tail blobs are smaller than the old minimum.** A single small file now
  costs a 1 MiB object rather than being absorbed into a 64 MiB pack. This is
  the deliberate cost of uniform 16 MiB blobs, cheap streaming reads, and
  bounded rewrite batches.
- **Superseded figures.** The 64 MiB "default pack" example and the 5,000-blob
  bare-status cap in [`S3_COLD_STORAGE_DESIGN.md`](S3_COLD_STORAGE_DESIGN.md)
  are superseded by this contract and by the raised limit above.

## 10. Module boundaries

Stage 5a starts with a pure move, no behavior change, into `src/blob/`:

| File | Owns |
| --- | --- |
| `mod.rs` | public surface: `BlobBuffer`, `EncBlobReader`, `rewrite_blobs`, `repack_blobs`, telemetry events |
| `format.rs` | magic and version constants, header read/write, `BlobToc`, `TocEntry`, codec tags, geometry and ladder constants, exact size math |
| `writer.rs` | packing budget, rung selection, compression dispatch, sealing |
| `reader.rs` | segment window fetch, decrypt, ToC parse and validate, LRU segment cache |
| `rewrite.rs` | batched rewrite and repack, streaming chunk copy |

Nothing in `src/blob/` may open the catalog directly. Blob code takes geometry
and DEK material as values; catalog code (`src/catalog/`) supplies them. That
seam is what lets `serve` and the CLI share one reader.

Constraints:

- `format.rs` MUST expose the on-disk size math (`header_size`, `total_size`,
  `segments_size`) as pure functions so writers can size buffers exactly and
  the packing budget needs no trial allocation.
- `reader.rs` MUST expose the ToC and segment reads independently, so bare
  bucket recovery works with no catalog.
- No module in `src/blob/` may hold a file descriptor, a socket, or a lock
  during an await point that another module also awaits on.

## 11. Constants summary

| Constant | Value | Location after Stage 5a |
| --- | --- | --- |
| `MIN_CHUNK_SIZE` | `131_072` | `src/block/fastcdc.rs` |
| `AVG_CHUNK_SIZE` | `524_288` | `src/block/fastcdc.rs` |
| `MAX_CHUNK_SIZE` | `2_097_152` | `src/block/fastcdc.rs` |
| `SEGMENT_SIZE` | `65_536` | `src/blob/format.rs` |
| `TAG_SIZE` | `16` | `src/keys/dek.rs` |
| `FORMAT_VERSION_V4` | `4` | `src/blob/format.rs` |
| `MAX_CHUNKS_PER_BLOB` | `16_384` | `src/blob/format.rs` |
| `MAX_TOC_BYTES` | `1_048_576` | `src/blob/format.rs` |
| `BLOB_TARGET_BYTES` | `16_777_216` | `src/blob/writer.rs` |
| `SEGMENT_CACHE_BYTES` | `67_108_864` (64 MiB) | `src/blob/reader.rs` |
| `FULL_STATUS_SCAN_LIMIT` | `20_000` | `src/cli/thaw_cmd.rs` |

## 12. Acceptance

- A v4 blob written from a fixture reads back byte-identically through both
  the streaming and the slice chunking APIs.
- A blob whose declared data exceeds the packing budget is impossible to
  produce: the writer seals at 16 MiB, and the on-disk size is always exactly
  one of the five ladder sizes.
- Rerouting a chunk read through a wrong `payload_offset`, `stored_len`,
  `raw_len`, or `codec` fails authentication or the `chunk_hash` check, never
  returns corrupted plaintext.
- A `zstd` frame that decompresses past `raw_len` is rejected without
  allocating more than `raw_len` plus a bounded window.
- Deleting the catalog and reading one blob's header plus tail segment
  recovers its full ToC and every chunk.
- A blob packed from thousands of small-file chunks stays within the 16 MiB
  payload budget, keeps `toc_len` under `MAX_TOC_BYTES`, and recovers through
  the multi-segment tail path in section 7.3 step 6.
- Killing a restore mid-blob leaves only `.part` files, and a rerun resumes.

## References

- [`CATALOG_PACKS_DESIGN.md`](CATALOG_PACKS_DESIGN.md): catalog records that
  mirror this header.
- [`LEGACY_V2_V3_RESTORE.md`](LEGACY_V2_V3_RESTORE.md): pre-v4 recovery.
- [`ENVELOPE_ENCRYPTION_DESIGN.md`](ENVELOPE_ENCRYPTION_DESIGN.md): key
  hierarchy and DEK wrapping.
- [`S3_COLD_STORAGE_DESIGN.md`](S3_COLD_STORAGE_DESIGN.md): tiers, tags, thaw.
- [`2026-12-29-council.md`](../reviews/2026-12-29-council.md): the gate that
  locked this contract.
- `src/keys/dek.rs`: `segment_nonce`, `SegmentAad`, `encrypt_segments_into`.
- `src/v3format.rs`: the format this one replaces.
- `src/storage.rs`: `path_for`, `BLOB_PREFIX`.
