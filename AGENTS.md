# AGENTS.md

Encrypted, deduplicated file archival CLI written in Rust (single crate, not a workspace).

## Roles and Delegation

This policy governs who may do hands-on work. It controls over conflicting
implementation, staging or commit language in any plan, including
`docs/plans/PLAN-*.md`. Plan activation order and gates stay with the active
plan and design contracts in `docs/design/*.md`, and the existing commit
hygiene and approval rules still apply.

Every coordinator, including any parent session running as coordinator and
every coordinator gear, is a manager only and read-only. It directs and
assigns work, tracks scope, resolves decisions, routes review and requests
verification. It makes no hands-on change through a tool, shell, generated
output or edit, and it never stages, commits or bypasses this policy. There
are no exceptions for a tiny fix, an example, documentation, this file,
formatting, integration, tests, a shared file or type, or a touch-up after
review. It delegates the work and the checks.

Coordination runs in two gears.

- Planning, architectural design, and council chairing: Gemini 4 Neon
  (`venice/gemini-4-neon#high`) is the primary coordinator. It owns
  planning, upfront architectural boundaries such as module seams, trait
  boundaries and lock ordering, dispute adjudication, and chairing the
  Architectural Review Council. Delegated workers build inside those seams
  instead of accumulating a monolith.
- Pre-specced build loops: Gemini Helium (`venice/gemini-helium#medium`) may
  run as the read-only coordinator for routine, pre-specced
  build-review-commit execution loops and scoped bug fixes once boundaries are
  locked. It does not invent architectural boundaries or amend design
  contracts.

Technical disputes stay inside the agent workflow. When
`venice/gemini-helium#medium` coordinates a build session, it must spawn a
fresh read-only `venice/gemini-4-neon#high` subagent for a binding technical
ruling, rather than punting the decision to the operator, whenever any of
these occurs:

1. The implementer and reviewer are deadlocked after one fix round.
2. The work hits an unspecified module seam, trait boundary, lock-order
   question, or schema or contract conflict.
3. A unit fails independent review twice, or attempts to spill outside its
   permitted files or scope.

If a `venice/gemini-helium#medium` build session triggers an automatic
mid-stage Architectural Review Council circuit breaker, it pauses and hands
off to a `venice/gemini-4-neon#high` session to chair the council.

Every assignment names an explicit model. Use
`venice/deepseek-v4-1-flash-1017-ultrafast` for investigation and
implementation, with investigation read-only, and
`venice/deepseek-v4-1-flash-1214` for a fresh independent read-only unit
reviewer. `venice/gemini-helium` never serves as both coordinator and unit
reviewer on the same unit. Never inherit a model or fall back to one silently.

One named implementer owns each atomic diff: every edit, fix and check, and its
eventual staging and commit. A reviewer with no part in the work judges the
complete change, including new paths, against the original acceptance criteria.
It never writes or approves work it took part in. Approval covers the exact
final content, so any later change voids it and returns the diff to independent
review.

After an explicit reviewer pass and the coordinator's release, the same
implementer rechecks the approved diff and live Git state, then commits through
the prescribed commit-tool and the commit workflow with the validated message
unchanged. It returns the verified commit hash, evidence and remaining risks. If
a role or required tool cannot do its part, stop and report to the operator; the
coordinator does not take over.

## Architectural Review Council

Unit review checks whether an atomic diff satisfies its local spec. The
Architectural Review Council audits high-level direction, sequencing, scope,
boundaries, monolith or churn drift, and architectural invariants across
distinct model families, so no single model drives off the rails.

The council has three seats, one per frontier family, all strictly read-only:

- Seat 1, Google: `venice/gemini-4-neon`. Scope discipline, sequencing
  leverage, and anti-overengineering.
- Seat 2, OpenAI: `venice/openai-gpt-63-astra`. Invariants, crash and recovery
  rigor, and adversarial edge-case scrutiny. It stays separated from day-to-day
  management to eliminate self-grading.
- Seat 3, Anthropic: `venice/claude-opus-5-6` for standard gates. Rust systems
  ergonomics, module boundaries, concurrency and abstraction taste. Escalate
  this seat to `venice/claude-opus-5-6#xhigh` for major irreversible
  architecture locks, such as locking a vault, blob, or index format.

The council stays capped at three seats, one per frontier family. Update model
IDs as frontier releases move rather than adding seats. Every seat assignment
names its exact model ID explicitly and never inherits or falls back silently.
If a required seat model is unavailable, stop and report to the operator.

The protocol is blind parallel critique, then synthesis.

- Briefing packet: the coordinator prepares pointers to the branch range since
  the last council, `git log --stat`, changed design contracts and active
  plans, and CI or test outcomes. Seats stay strictly read-only and high-level.
  They do no line-by-line code nitpicking and inspect source structure only
  when a structural signal such as file bloat requires checking module layout.
- Blind parallel execution: launch all three seats simultaneously as fresh,
  independent read-only subagents with identical briefing packets and zero
  visibility into each other's output. No seat anchors another, and Seat 1 is
  not anchored by the ongoing coordinator conversation.
- Critique format: each seat returns roughly one page covering top strengths to
  keep, the top three to five architectural, scope, or sequencing risks with an
  explicit `Recommend: Change X because Y`, and any monolith, coupling, or
  verification-drift signals visible in `git log --stat`.
- Synthesis and decision: the council chair sorts the three blind critiques
  into three buckets for the operator. The chair is always
  `venice/gemini-4-neon#high`, never a lower-tier build-loop coordinator such
  as `venice/gemini-helium`. Unanimous or 2-of-3 high-signal calls default to
  adoption upon operator confirmation. Genuine architectural splits get one
  `(Recommended)` choice from the chair with the tradeoff stated, and the
  operator decides. Dropped low-level or speculative nitpicks are named as
  dropped. The council is advisory, not a voting parliament, and never
  compromises by blending incompatible designs.
- Record and execution: a dated brief in
  `docs/reviews/YYYY-MM-DD-council.md` is recorded only when a council
  materially changes direction, and the coordinator never writes it directly.
  Routine stay-the-course reviews remain in the conversation. The dated brief
  and any operator-approved contract or plan edit then run through the normal
  single-implementer, independent-reviewer, and commit workflow.

Cadence is gate-driven plus circuit breakers, never on a timer.

- Mandatory gate reviews run before irreversible architecture locks designated
  in active plans (`docs/plans/PLAN-*.md`) or design contracts
  (`docs/design/*.md`).
- Automatic mid-stage circuit breakers run mid-stage whenever a single stage
  exceeds roughly 10 commits or 5,000 net changed lines, a single source file
  grows by more than 1,000 lines in one stage, or a stage needs to amend a
  normative design contract mid-flight.

## Commands

```sh
cargo build --release        # binary: target/release/blu
cargo test                   # all tests (inline #[cfg(test)] modules)
cargo test -- --ignored      # include slow scrypt-based tests
cargo clippy                 # lint (see allowed lints below)
cargo fmt -- --check         # format check (max_width = 100)
bash scripts/check-version.sh  # crate version vs latest v* tag
bash scripts/install-local.sh  # cargo install --path . --force (+ macOS codesign)
bash scripts/e2e-passphrase-smoke.sh  # headless e2e (sandboxed XDG + BLU_PASSPHRASE)
```

CI: `.github/workflows/ci.yml` on push/PR (`macos-15`, `ubuntu-24.04`).
No pre-commit hooks or codegen steps.

Optional local pre-push hook (fast shell only, no cargo build). Runs
`scripts/check-version.sh` and rejects `vX.Y.Z` tag pushes when the
tagged commit's `Cargo.toml` version is not `X.Y.Z`:

```sh
git config core.hooksPath .githooks
```

Version rules: `Cargo.toml` package version must be >= latest `v*` tag;
a pushed `vX.Y.Z` tag must match `Cargo.toml` at that commit.

## Greenfield rules

This is a solo-developer project with no external users. Breaking changes are welcome and preferred when they produce a cleaner design. Do not preserve backward compatibility, migration paths, fallback code paths, or deprecation shims unless explicitly asked. When in doubt, delete the old thing.

## Architecture

### DekProvider abstraction (`src/dek_provider.rs`)

`DekProvider` is the key management seam for envelope encryption. It is a concrete enum with two variants:

- **Local**: holds an unwrapped KEK in-process. Used only during `blu init` (vault creation).
- **Agent**: delegates DEK wrapping/unwrapping to the agent daemon over a Unix socket. Key material never leaves the daemon.

All bulk data encryption is local (ChaCha20-Poly1305 with the DEK). `DekProvider` controls only who wraps/unwraps the DEK. Free functions `encrypt_envelope()` and `decrypt_envelope()` handle the full envelope format. The seam is in `src/cli/helpers.rs` (`load_config_and_keys()`).

### Passphrase env seam (`src/cli/passphrase.rs`)

Every passphrase prompt has an env override for headless runs: `BLU_PASSPHRASE` (identity file encryption and agent unlock), `BLU_MNEMONIC_PASSPHRASE` (BIP39 25th word at identity init/recover). Precedence on unlock paths: unlocked agent, empty attempt, env, then TTY prompt; a wrong env value fails rather than prompting. `blu identity init --yes` skips interactive confirmations; `BLU_NO_BIOMETRIC` skips Touch ID keychain setup. Resolvers return `Zeroizing<String>`; passphrases are never logged. Wired in `helpers.rs`, `agent_cmd.rs`, `init.rs`, `open.rs`, `identity_cmd.rs`.

### Key hierarchy (envelope encryption)

```
User Key (PQ hybrid: ML-KEM-768 + X25519, from BIP39 mnemonic)
  -> wraps KEK (one per vault, age asymmetric, rotatable)
    -> wraps DEK (one per blob/index, ChaCha20-Poly1305)
      -> encrypts data (ChaCha20-Poly1305)
```

Only the top layer (UK wraps KEK) uses asymmetric crypto. Everything below is symmetric and already quantum-resistant.

### File format

- Indexes (`BLUI`): v2 envelope, gzip + CBOR (ciborium) + ChaCha20-Poly1305
- New blobs (`BLUB`): v3 segmented AEAD (`src/v3format.rs`); v2 still readable
- Header parsing helpers also in `src/v2format.rs`

### Agent daemon (`src/agent/`)

Started via hidden `blu __agent-daemon` subcommand. Communicates over
`$XDG_RUNTIME_DIR/blu/agent.sock` (falls back to `$XDG_STATE_HOME/blu/`
when runtime dir is unset) using length-prefixed JSON-RPC 2.0. PID file
is `$XDG_STATE_HOME/blu/agent.pid`. The daemon holds decrypted keys in
mlock'd memory and zeroizes on drop.

User-global paths (identity, agent, agent config) are resolved by
`src/user_paths.rs` via XDG Base Directory on all platforms (including
macOS). Defaults: `~/.config/blu`, `~/.local/share/blu`,
`~/.local/state/blu`. Vault-local state remains under project `.blu/`.

### Storage backends (`src/storage/`)

`BackendKind` enum (concrete dispatch, not a trait, because native async fn in traits is not object-safe) with `Local` and `AmazonS3` variants. Blobs are content-addressed by Blake3-256 multihash, stored in a sharded directory tree under `blobs/` (e.g., `blobs/6/63d/63d7f/63d7f0a0...`); catalog material stays in sibling `indexes/` and `keys/` dirs.

## Code layout

- `src/bin/blu.rs` -- CLI entrypoint, clap dispatch, vault discovery (walks parents for `.blu/`)
- `src/cli/` -- one file per subcommand; `clapargs.rs` defines all clap structs
- `src/cli/helpers.rs` -- constructs `DekProvider` (agent or local); key seam
- `src/cli/passphrase.rs` -- env-var passphrase resolvers for headless automation
- `src/dek_provider.rs` -- `DekProvider` enum, `encrypt_envelope`/`decrypt_envelope`
- `src/age.rs` -- passphrase-based encryption for identity files
- `src/keys/` -- KEK, DEK, BIP39 mnemonic, PQ hybrid KEM (mlkem768x25519), HPKE
- `src/agent/` -- daemon lifecycle, Unix socket protocol, biometric (macOS Touch ID), memlock
- `src/block/` -- chunking, block index, file references (deduplication layer)
- `src/blob.rs` -- blob packing (multiple chunks into one encrypted blob)
- `src/ignore.rs` -- `.bluignore` walking (`ignore` crate)
- `src/v2format.rs` -- envelope-encrypted file format (header parsing, read/write)
- `src/v3format.rs` -- v3 segmented AEAD blob format
- `src/serve/` -- `blu serve` local daemon (HTTP server, redb index store, index sync)
- `src/config.rs` -- vault config from `.blu/config.toml`
- `src/user_paths.rs` -- XDG paths for user-global identity/agent state
- `src/storage/` -- `BackendKind` enum, `Local`, `AmazonS3`
- `src/io.rs` -- `EncryptedSerializable` trait (serialize + compress + encrypt for indexes)

## Style and lint

- `max_width = 100` in `.rustfmt.toml`
- `#![warn(missing_docs)]` -- all public items need doc comments
- Allowed clippy lints: `uninlined_format_args`, `needless_lifetimes`, `items_after_test_module`
- Errors use `thiserror` via `BluError` enum in `src/error.rs`; prefer `BluError` variants over ad-hoc strings
- Secret types must derive `Zeroize`/`ZeroizeOnDrop`; never log keys, passphrases, or plaintext

## Testing

- All tests are inline `#[cfg(test)]` modules (no `tests/` integration test directory)
- `src/cli/smoke.rs` -- end-to-end vault pipeline smokes (init/backup/restore/delete/doctor)
- `test/blu_secrets/` -- classic age X25519 fixtures (`AGE-SECRET-KEY-1...` / `age1...`); not PQ; legacy/fixture use only
- `test/blocks/` -- fixture directories for chunking/block tests (t1-t7)
- `test/old/` -- legacy config format fixtures (t0-t6)
- Some tests are `#[ignore]` because scrypt key derivation is slow; run with `cargo test -- --ignored`
- `src/keys/pq_integration_test.rs` -- PQ pipeline tests, compiled only under `#[cfg(test)]`

## Design docs

- `docs/design/ENVELOPE_ENCRYPTION_DESIGN.md` -- canonical KEK/DEK design reference
- `docs/design/BLU_SERVE_DESIGN.md` -- `blu serve` local daemon design (S3-compatible API, redb index, segmented AEAD)
- `docs/project/START-HERE.md` -- living project status
- `docs/project/TODO.md` -- consolidated backlog
- `CHANGELOG.md` -- release notes

## Platform

macOS is the primary target. `security-framework` is a **macOS-only** Cargo dependency (Touch ID / Keychain). Linux falls back to passphrase/mnemonic (no biometric gating).
