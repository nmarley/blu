#![warn(rust_2018_idioms)]
// #![warn(missing_debug_implementations)]
#![warn(missing_docs)]
//
// https://doc.rust-lang.org/rustc/lints/groups.html
#![allow(clippy::uninlined_format_args)]
#![allow(clippy::needless_lifetimes)]
// I don't agree w/this lint from 1.75.0. Specifically I want to be able to
// define module exports at the end of the file, even after a test body
#![allow(clippy::items_after_test_module)]

//! Blu is an encrypted, deduplicated file archival system.
//!
//! > "Not your keys, not your secrets ..."
//!
//! Files are chunked, content-addressed, and stored as opaque encrypted blobs
//! on a local filesystem or Amazon S3. Key hierarchy:
//!
//! - **User key**: post-quantum hybrid (ML-KEM-768 + X25519) from a BIP39
//!   mnemonic, used only to wrap the vault KEK via age
//! - **KEK**: one per vault, wraps per-blob DEKs
//! - **DEK / bulk data**: ChaCha20-Poly1305 (v3 segmented AEAD for new blobs)
//!
//! See the crate README and `docs/design/ENVELOPE_ENCRYPTION_DESIGN.md`.

#[macro_use]
extern crate log;

/// Test-only per-thread allocation accounting.
///
/// Compiled only into unit-test builds, so release and binary builds are
/// completely unaffected. The process-wide allocator is a thin wrapper
/// over [`std::alloc::System`] that bumps a thread-local counter, so
/// tests running in parallel never observe each other's allocations.
#[cfg(test)]
pub(crate) mod alloc_stats {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    /// What a thread allocated inside [`count_allocations`].
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct AllocationStats {
        /// Number of allocation calls, including reallocations.
        pub alloc_count: usize,
        /// Total bytes requested across those calls.
        pub bytes_allocated: usize,
    }

    thread_local! {
        /// Whether this thread is currently counting.
        ///
        /// `const` initialization keeps first access off the heap on
        /// Linux and macOS, so the allocator hook can never recurse into
        /// the allocator it is accounting for.
        static COUNTING: Cell<bool> = const { Cell::new(false) };

        /// Allocations observed while counting.
        static STATS: Cell<AllocationStats> = const {
            Cell::new(AllocationStats {
                alloc_count: 0,
                bytes_allocated: 0,
            })
        };
    }

    /// Record one allocation of `bytes` when this thread is counting.
    fn record(bytes: usize) {
        COUNTING.with(|counting| {
            if counting.get() {
                STATS.with(|stats| {
                    let current = stats.get();
                    stats.set(AllocationStats {
                        alloc_count: current.alloc_count + 1,
                        bytes_allocated: current.bytes_allocated + bytes,
                    });
                });
            }
        });
    }

    /// Ends counting for the thread even if the measured closure panics.
    struct CountingGuard;

    impl Drop for CountingGuard {
        fn drop(&mut self) {
            COUNTING.with(|counting| counting.set(false));
        }
    }

    /// The system allocator, with per-thread accounting in front of it.
    struct CountingAllocator;

    // SAFETY: every method forwards to `System` with the unchanged
    // layout and pointer, and `record` only touches `Cell`s.
    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record(layout.size());
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record(layout.size());
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            record(new_size);
            unsafe { System.realloc(ptr, layout, new_size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static GLOBAL: CountingAllocator = CountingAllocator;

    /// Run `f`, returning its value and the allocations it made on this
    /// thread.
    ///
    /// Nested calls only count at the outermost level, so a helper that
    /// measures its own work cannot double-count.
    pub fn count_allocations<T>(f: impl FnOnce() -> T) -> (T, AllocationStats) {
        if COUNTING.with(|counting| counting.replace(true)) {
            return (f(), AllocationStats::default());
        }

        let guard = CountingGuard;
        STATS.with(|stats| stats.set(AllocationStats::default()));
        let value = f();
        let stats = STATS.with(|stats| stats.get());
        drop(guard);

        (value, stats)
    }

    mod test {
        use super::*;

        #[test]
        fn counts_allocation_inside_the_scope() {
            let (buf, stats) = count_allocations(|| vec![0u8; 4096]);

            assert_eq!(buf.len(), 4096);
            assert!(stats.alloc_count >= 1, "expected an allocation to be seen");
            assert!(
                stats.bytes_allocated >= 4096,
                "expected at least 4096 allocated bytes, got {}",
                stats.bytes_allocated
            );
        }

        #[test]
        fn detects_a_full_buffer_copy() {
            // The measurement must be able to see exactly the kind of
            // whole-buffer copy the sealing path is meant to avoid.
            let source = vec![0u8; 256 * 1024];

            let (copy, stats) = count_allocations(|| source.clone());

            assert_eq!(copy.len(), source.len());
            assert!(
                stats.bytes_allocated >= source.len(),
                "a full-buffer copy must be visible: {} bytes in {} calls",
                stats.bytes_allocated,
                stats.alloc_count
            );
        }

        #[test]
        fn each_scope_starts_from_zero() {
            let (_, first) = count_allocations(|| vec![0u8; 4096]);
            assert!(first.bytes_allocated >= 4096);

            // A leaked counter would show up as a non-zero second scope.
            let (_, second) = count_allocations(|| 1u8);
            assert_eq!(second, AllocationStats::default());
        }

        #[test]
        fn nested_scopes_count_once_in_the_outer_scope() {
            let (_, outer) = count_allocations(|| {
                let (_, inner) = count_allocations(|| vec![0u8; 4096]);
                assert_eq!(
                    inner,
                    AllocationStats::default(),
                    "an inner scope must not reset or double-count the outer one"
                );
                vec![0u8; 4096]
            });

            // Both allocations belong to the outermost scope, counted once.
            assert_eq!(
                outer.alloc_count, 2,
                "the outer scope must count each allocation exactly once"
            );
            assert!(
                outer.bytes_allocated >= 2 * 4096,
                "expected both 4096 byte allocations, got {}",
                outer.bytes_allocated
            );
        }
    }
}

/// passphrase-based encryption for identity files
pub mod age;
/// agent daemon for session management (unlock/lock)
pub mod agent;
/// blob handles storage and retrieval of encrypted files
pub mod blob;
/// block handles block-based indexing
pub mod block;
/// cli is the cli and subcommands
pub mod cli;
/// helper functions for (de+)compression
pub mod compression;
/// configuration file and related methods
pub mod config;
/// envelope key provider for DEK wrap/unwrap
pub mod dek_provider;
/// error types for blu
pub mod error;
/// format contains a format fn for datetime (chrono/serde)
pub mod format;
/// wrapper around Vec<u8> for cryptographic hashes
pub mod hash;
/// filesystem walking with `.bluignore` support
pub mod ignore;
/// union-merge of plain and blob indexes for multi-device sync
pub mod index_merge;
/// serialization + compression + encryption for indexes
pub mod io;
/// key management (generation, loading, storage)
pub mod keys;
/// bounded-memory streaming restore engine (plan, then fetch-write-verify)
pub mod restore;
/// bounded retry with jittered exponential backoff
pub mod retry;
/// search index for filenames
pub mod search;
/// `blu serve` local daemon (HTTP server, redb index store, index sync)
pub mod serve;
/// storage backends and hash to path translation methods
pub mod storage;
/// tag index, probably should rename this
pub mod tag;
/// plan file selection to blob sets and cold-storage thaw needs
pub mod thaw;
/// XDG Base Directory paths for user-global state
pub mod user_paths;
/// v2 file format: envelope encryption with KEK/DEK hierarchy
pub mod v2format;
/// v3 segmented AEAD blob format (fixed-size segments, prefix fetch)
pub mod v3format;
