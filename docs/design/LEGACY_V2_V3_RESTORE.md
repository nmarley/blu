# Restoring a pre-v4 vault with a legacy binary

**Audience:** the operator.
**Status:** Standing recovery note. Applies once Stage 5a drops v2/v3 read support.
**Decision recorded:** 2026-12-29, at the Stage 4a Council gate.

## Why this note exists

From Stage 5a onward, `blu` reads only `BLUB` v4 blobs with immutable catalog packs.
The v2/v3 blob reader and the monolithic CBOR `BLUI` v2 index reader are deleted under
this project's greenfield rules. Any vault written by an older binary then needs an older
binary to read it.

Nothing about the vault itself changes. Keys, identity, and mnemonic stay the same, so the
legacy binary unlocks the vault with the same passphrase or Touch ID.

## Which binary to use

| Choice | Tag or branch | Commit | Timestamp | Use when |
| --- | --- | --- | --- | --- |
| Stable release | `v0.8.2` | `e5ca06e068685e45753b467f1d68fba8f1b99c02` | `2026-07-25T10:39:35-07:00` (`2026-07-25T17:39:35Z`) | Small or fast restores; a released binary you already trust. |
| Bounded-streaming branch snapshot | `restore-fetch-resilience` | `681a7561861a8c406347d94f1c79e45e7a760325` | `2026-12-30T03:45:04Z` | Large vaults over a slow link, or S3 cold restores. Recommended default. |

The `v0.8.2` commit is `Prepare changelog for v0.8.2 release` and reads v2/v3 blobs plus
monolithic v2 CBOR indexes.

The branch snapshot is `Skip Go age interop tests without PQ support`. It carries Stages
1-3: bounded RSS streaming restore under 512 MiB, the v3 prefix-read fix, unified slow-link
transport retry and timeouts, HEAD-storm elimination, and safe `-vv` logging. On top of
Stages 1-3 it carries the pre-v4 delete-resurrection and deferred-reclaim hotfix
(`73b720d`) and the passphrase unlock work-factor and timeout fix (`f2764e0`). It still
retains full v2/v3 blob and monolithic catalog read support, which is why it is the better
choice for a big restore.

If a later tag or commit lands before Stage 5a removes v2/v3, prefer it and update this
table.

## Build the legacy binary

Use a worktree or a separate clone so the current checkout is untouched.

```sh
git worktree add /tmp/blu-legacy 681a7561861a8c406347d94f1c79e45e7a760325
cd /tmp/blu-legacy
cargo build --release
```

For the stable release instead:

```sh
git worktree add /tmp/blu-legacy v0.8.2
cd /tmp/blu-legacy
cargo build --release
```

The binary lands at `/tmp/blu-legacy/target/release/blu`.

## Which flags work in both binaries

Every flag below parses identically in `v0.8.2` and in `681a756`, checked against
`src/cli/clapargs.rs` at both commits.

| Command | Flags | Notes |
| --- | --- | --- |
| `identity recover` | `--no-passphrase`, `--force` | Needed first on a fresh machine. |
| `open` | `--dir <dir>` (default `.`), `--type` (`local` or `s3`, required), `--path <path>` for local, `--bucket <bucket>` for S3, `--prefix`, `--region`, `--backend-name` (default `default`), `--no-passphrase` | The target directory is the `--dir` flag, not a positional argument. Fails on an existing vault. |
| `pull` | `--force`, `--backend <name>` | Refreshes local indexes from the backend. |
| `list-files` | `--filter <text>` | Substring match on file hash, path, and tags. Not a glob. |
| `doctor` | none | `--full` exists only on `681a756`, so do not use it here. |
| `thaw` | `--all`, `--path`, `--file-hashes`, `--status`, `--wait`, `--standard`, `--days`, `--timeout-hours`, `--backend` | Same flag set in both binaries. |
| `restore` | `--all`, `--path`, `--file-hashes`, `--to <dir>`, `--backend`, `--thaw`, `--wait`, `--standard`, `--timeout-hours` | Same flag set in both binaries. |

Do not use `--jobs` on the commands in this note: it is a global flag on `681a756` only.
`v0.8.2` has no global `--jobs`, though `backend mirror` and `backend diff` each take a
local `--jobs` of their own there.

## Flow A: fresh directory from an S3 bucket

Use this when there is no `.blu/` on disk. `open` creates the vault directory, writes
`.blu/config.toml`, and pulls the KEK store plus indexes. The binary is
`<legacy>/target/release/blu`.

```sh
# 1. A global identity must exist before `open` will work.
#    Recovery asks for the BIP39 mnemonic, plus the mnemonic passphrase if one was set.
<legacy> identity recover

# 2. Create the vault directory and attach it to the bucket.
#    Add --prefix / --region only if the original vault used them.
<legacy> open \
  --type s3 \
  --bucket <bucket> \
  --dir /path/to/recovered-vault

# 3. Work from inside the new vault from here on.
cd /path/to/recovered-vault
```

For a local backend instead of S3, swap in `--type local --path <backend-dir>`.

Both binaries read the same identity files under `$XDG_DATA_HOME/blu`. To keep the legacy
identity apart from the current one, point `XDG_DATA_HOME` at a scratch directory for the
whole session and run `identity recover` there.

`open` refuses to touch a directory that already has `.blu/config.toml`:

```
vault already exists at /path/to/vault/.blu/config.toml (remove it or choose another --dir)
```

## Flow B: existing vault directory

Use this when `.blu/config.toml` is already there. Do not run `open` at all.

```sh
cd /path/to/vault

# 1. Refresh local indexes from the backend when they may be stale.
<legacy> pull

# 2. Read the catalog and confirm the vault is healthy.
<legacy> list-files --filter photos
<legacy> doctor

# 3. For S3 vaults, check whether blobs are cold, then thaw them.
<legacy> thaw --all --status
<legacy> thaw --all --wait

# 4. Restore somewhere safe, never over the originals on the first pass.
<legacy> restore --all --to /path/to/recovered
```

For a narrow restore (or thaw), use `--path 'photos/*.jpg'` or `--file-hashes <prefix>`
instead of `--all`. Those selection flags belong to `restore` and `thaw`; `pull` takes only
`--force` and `--backend`.
Add `--backend <name>` when the vault has more than one storage backend.

Restore to a fresh directory first, compare, then move the recovered files into place by hand.

## Notes

- Do not point a newer `blu` at a pre-v4 vault after Stage 5a. It reads only v4 blobs and
  immutable catalog packs, so it errors out; that refusal is the correct answer and not a
  step to work around.
- The legacy binary writes legacy formats. Keep it in its own directory and do not install
  it over a current `blu`.
- The live S3 vault created before the v4 lock holds convenience-only data. The operator
  confirmed on 2026-12-29 that restoring it with a legacy binary, if ever needed, is
  acceptable.
