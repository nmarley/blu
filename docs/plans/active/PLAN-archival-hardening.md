# PLAN: Archival hardening pass

## Context

Review of blu 0.8.2 (2026-10-14), looking at the repo top to bottom with an
archival lens. That review surfaced six workstreams. The 2026-12-29
Architectural Review Council (`docs/reviews/2026-12-29-council.md`) retired or
folded five of them into
`docs/plans/active/PLAN-bounded-streaming-architecture.md` and the locked v4
design contracts, because each one depended on the blob framing, the catalog
model, or the `serve` write path that Stage 4 locked. One workstream stays
here.

### Retired or superseded mechanisms

- The 64 MiB blob capacity pin and the 4 MiB FastCDC maximum chunk size are
  superseded by `docs/design/BLOB_V4_FORMAT.md`: a 16 MiB `BLUB` v4 stored
  payload target with a 1/2/4/8/16 MiB tail ladder, and FastCDC at 128 KiB /
  512 KiB / 2 MiB.
- The `.blu/serve.dirty` sidecar WAL is superseded by the durable local
  encrypted `.blu/outbox/` in `docs/design/CATALOG_PACKS_DESIGN.md`.
- The standalone `docs/design/MULTI_DEVICE_GC_DESIGN.md` is superseded by the
  normative 2-phase 14-day grace-period GC contract in
  `docs/design/CATALOG_PACKS_DESIGN.md` section 6.

### Re-homed to `PLAN-bounded-streaming-architecture.md` Stage 5

- Shared FastCDC chunking across `backup` and `serve` uploads: Stage 5a.
- `blu serve` crash-atomic durability through `.blu/outbox/`: Stage 5b.
- Multi-device-safe blob GC through explicit `blu gc`: Stage 5c.
- S3 Cargo feature gating and the `src/serve/server.rs` module split:
  Stage 5d.

### What remains here

Status docs drift: README says "0.7.x", START-HERE says 0.7.0 and was last
updated 2026-07-09, ROADMAP still frames 0.5.x milestones, and the LOC claim
(~25k) is stale against ~33.7k actual. `Cargo.toml` is 0.8.2.

## Goals

- Docs that match reality, plus a CI guard against future drift.

## Non-goals

- Anything re-homed above: chunking, `serve` write durability, blob GC, S3
  feature gating, and the `serve/server.rs` split.
- Changing the encryption pipeline, envelope format, or catalog format.
- redb at-rest encryption, delta sync, or WAL work.
- v2 vs v3 latency benchmarks.
- KEK rotation, multi-user access, and `blob.rs` or `redb_store.rs` splits
  (separate roadmap items).

## Design notes

### Docs refresh and drift guard

- README: status line to the current release line, the config example's
  `blu_version`, and a feature list accuracy pass.
- START-HERE.md: rewrite for the current release, covering LOC, test count,
  the shipped surface (progress UI, S3 backpressure, cold storage and thaw,
  headless automation), and the remaining gaps.
- ROADMAP.md: reframe the pre-release line and mark 0.5.0 as historical.
- `scripts/check-docs.sh`: assert that version markers in README and
  START-HERE match `Cargo.toml`, and wire it into CI next to the existing
  `scripts/check-version.sh` step.

## Stages

Stage 1: Docs refresh and CI drift guard
  1a: README refresh (status, version references, features)
  1b: START-HERE rewrite for the current release
  1c: ROADMAP refresh
  1d: `scripts/check-docs.sh` plus CI wiring

## Acceptance

- README, START-HERE, and ROADMAP reflect the current release, and every
  version marker they carry matches `Cargo.toml`.
- The CI drift check fails on a deliberately stale version marker and passes
  on the refreshed tree.

## References

- `README.md`, `Cargo.toml`
- `docs/project/START-HERE.md`, `docs/project/ROADMAP.md`,
  `docs/project/TODO.md`
- `scripts/check-version.sh`, `.github/workflows/ci.yml`
- `docs/plans/active/PLAN-bounded-streaming-architecture.md` (owns the
  re-homed workstreams)
- `docs/reviews/2026-12-29-council.md`
- `docs/design/BLOB_V4_FORMAT.md`, `docs/design/CATALOG_PACKS_DESIGN.md`
