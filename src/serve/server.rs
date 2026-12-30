//! HTTP server for `blu serve`: a local S3-compatible translation
//! layer that presents decrypted files to any S3 client while the real
//! backend holds only opaque encrypted blobs.
//!
//! Stage 3 added `ListObjectsV2` and `ListBuckets` (read-only listing).
//! Stage 4 adds `GetObject` (with byte-range support), `HeadObject`,
//! and the `EncBlobReader` LRU cache for serving chunk data from
//! decrypted blobs. Internal endpoints live under `/_` prefix
//! (e.g., `/_health`) to avoid collision with S3 bucket names.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use chrono::NaiveDateTime;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::blob::{BlobBuffer, EncBlobReader};
use crate::block::{ChunkMeta, Chunkerator, FileRef};
use crate::catalog::store::RedbStore;
use crate::catalog::sync;
use crate::catalog::BlobIndex;
use crate::cli::helpers::{init_backend, load_config_and_keys, LoadOptions};
use crate::config::Config;
use crate::dek_provider::DekProvider;
use crate::error::BluError;
use crate::hash::{Hash, StreamingHash};
use crate::io::Position;
use crate::serve::preflight::{self, PreflightCache};
use crate::serve::s3xml;
use crate::storage::BackendKind;

/// Default listen address for the serve daemon. Localhost only; the
/// agent daemon is the trust boundary, not the HTTP server.
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:7777";

/// Index flush debounce interval. After each successful write
/// (PutObject or DeleteObject) a debounce timer is scheduled; when it
/// fires, redb state is dumped to the on-disk indexes and pushed to
/// the backend. Replacing the pending timer on each write coalesces
const FLUSH_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(5);

/// How often the stale-upload reaper scans for abandoned multipart
/// uploads.
const MPU_REAPER_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Uploads older than this are considered stale and reaped.
const MPU_STALE_THRESHOLD_SECS: i64 = 3600;

/// In-progress multipart upload. Stored in
/// `ServeState::multipart_uploads` keyed by `upload_id`. Parts are
/// spooled to temp files (one per part); on `CompleteMultipartUpload`
/// the part files are concatenated and run through the file-based
/// PutObject pipeline.
pub(crate) struct MultipartState {
    /// Object key (path) the upload targets.
    path: String,
    /// Spooled part temp files, 0-indexed. S3 part numbers are
    /// 1-indexed; we store parts[N-1] at index N-1. `None` for gaps
    /// where UploadPart has not been called yet. Temp files are
    /// RAII-cleaned when dropped (on abort, reap, or completion).
    parts: Vec<Option<tempfile::NamedTempFile>>,
    /// Creation timestamp, used for staleness reaping.
    created_at: NaiveDateTime,
}

/// State shared across all axum handlers. Stored in an `OnceLock`
/// behind an `Arc`; handlers access it via `OnceLock::get()` which
/// returns `None` until the background index sync completes.
pub struct ServeState {
    /// Local redb index store for path/file/blob/tag lookups.
    redb: Arc<RedbStore>,
    /// S3 bucket name (vault directory basename).
    bucket_name: String,
    /// Index-level `updated_at` timestamp, used as a proxy for
    /// individual object `LastModified` values. The current index
    /// format does not track per-file modification times.
    index_updated_at: NaiveDateTime,
    /// Blob reader for fetching, decrypting, and caching blob data.
    /// Shared across concurrent handlers via `Arc`.
    blob_reader: Arc<EncBlobReader>,
    /// Vault config. Read by the index flush to resolve local index
    /// directory paths and to push encrypted indexes to the backend.
    cfg: Config,
    /// DEK provider. Used by the write path for envelope encryption
    /// of new blobs and by the index flush for encrypting index
    /// updates.
    keys: DekProvider,
    /// Storage backend. Used by the write path for uploading new
    /// blobs and by the index flush to push encrypted indexes.
    backend: BackendKind,
    /// Serializes all write-path mutations so redb state stays
    /// consistent and no two writes overlap. PutObject, DeleteObject,
    /// and the index flush all acquire this lock. Read-path handlers
    /// do not need it; they only read redb and the
    /// `EncBlobReader` cache.
    write_mutex: Mutex<()>,
    /// Debounce handle for the index flush. After each successful
    /// write, [`schedule_flush`] resets this timer; when it fires the
    /// flush task acquires `write_mutex` and dumps redb state to the
    /// on-disk indexes and the backend. Aborted on graceful shutdown
    /// in favor of a final inline flush.
    flush_timer: Mutex<Option<JoinHandle<()>>>,
    /// In-progress multipart uploads keyed by `upload_id`. Separate
    /// from `write_mutex` because part uploads do not touch redb or
    /// the blob pipeline until completion.
    multipart_uploads: Mutex<HashMap<String, MultipartState>>,
    /// Per-blob-path read preflight verdicts. Keeps repeated GETs from
    /// re-probing blob availability on every request.
    preflight_cache: PreflightCache,
}

impl std::fmt::Debug for ServeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeState")
            .field("bucket_name", &self.bucket_name)
            .field("index_updated_at", &self.index_updated_at)
            .finish_non_exhaustive()
    }
}

/// Wait for SIGTERM or SIGINT, then return. Used as the graceful
/// shutdown signal for `axum::serve`. The signal streams are installed
/// by the caller and moved in so installation failures surface as
/// `BluError` rather than a panic.
async fn shutdown_signal(
    mut sigterm: tokio::signal::unix::Signal,
    mut sigint: tokio::signal::unix::Signal,
) {
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM, shutting down"),
        _ = sigint.recv() => info!("received SIGINT, shutting down"),
    }
}

/// Entry point for `blu serve`. Loads the vault config and keys,
/// binds the TCP listener, starts serving HTTP immediately, and runs
/// index sync as a background task. Until sync completes, `/_health`
/// and all S3 endpoints return 503. This gives process supervisors a
/// real readiness signal instead of the port being closed until sync
/// finishes.
pub async fn serve(bind_addr: Option<String>, cache_bytes: Option<usize>) -> Result<(), BluError> {
    let addr_str = bind_addr.as_deref().unwrap_or(DEFAULT_BIND_ADDR);
    let addr: SocketAddr = addr_str
        .parse()
        .map_err(|e| BluError::InvalidConfig(format!("invalid bind address {addr_str}: {e}")))?;

    info!("loading vault config and keys");
    let (cfg, keys) = load_config_and_keys(&LoadOptions::default())?;

    info!("initializing storage backend");
    let backend = init_backend(&cfg, None).await?;

    // Shared readiness slot: None until sync completes, then Some.
    let ready: Arc<OnceLock<ServeState>> = Arc::new(OnceLock::new());

    let app = Router::new()
        .route("/_health", get(health_handler))
        .route("/", get(list_buckets_handler))
        .route("/{bucket}", get(list_objects_handler))
        .route(
            "/{bucket}/{*key}",
            get(get_object_handler)
                .head(head_object_handler)
                .put(put_object_handler)
                .post(multipart_post_handler)
                .delete(delete_object_handler),
        )
        .layer(DefaultBodyLimit::disable())
        .with_state(ready.clone());

    let listener = TcpListener::bind(addr).await?;
    info!("blu serve listening on http://{}", addr);

    // Run index sync in the background so the HTTP server is
    // immediately available for health checks. The ready slot is
    // populated on success; on failure the error is logged and the
    // slot stays empty, leaving the server in a 503 "not ready"
    // state until SIGTERM/SIGINT.
    let sync_ready = ready.clone();
    tokio::spawn(async move {
        info!("syncing indexes from backend into local redb store");
        match sync::sync_from_backend(cfg, keys, backend, cache_bytes).await {
            Ok((cfg, keys, backend, store, index_updated_at, blob_reader)) => {
                let bucket_name = cfg
                    .basedir()
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "blu".to_string());

                let state = ServeState {
                    redb: Arc::new(store),
                    bucket_name,
                    index_updated_at,
                    blob_reader: Arc::new(blob_reader),
                    cfg,
                    keys,
                    backend,
                    write_mutex: Mutex::new(()),
                    flush_timer: Mutex::new(None),
                    multipart_uploads: Mutex::new(HashMap::new()),
                    preflight_cache: PreflightCache::new(),
                };

                // Retry the post-flush delete queue left over from a
                // previous run. The catalog loaded here is the
                // published one: a blob retired by a flushed index is
                // unreferenced and safe to delete, while a blob from a
                // delete that never flushed is still live in the
                // catalog and is only cleared from the queue.
                let synced_blob = state.cfg.load_blob_index_or_default(&state.keys);
                if let Err(e) = drain_pending_deletes(&state, &synced_blob).await {
                    warn!("startup blob delete drain failed: {}", e);
                }

                if sync_ready.set(state).is_err() {
                    warn!("serve state already set, sync result discarded");
                }
                info!("index sync complete, server ready");
            }
            Err(e) => {
                error!("index sync failed, server remains not-ready: {}", e);
            }
        }
    });

    // Start the stale multipart-upload reaper. It periodically scans
    // `multipart_uploads` and reaps uploads older than
    // [`MPU_STALE_THRESHOLD_SECS`], dropping their temp files (RAII).
    let reaper_ready = ready.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(MPU_REAPER_INTERVAL).await;
            let Some(state) = reaper_ready.get() else {
                continue;
            };
            let now = chrono::Utc::now().naive_utc();
            let stale_ids: Vec<String> = state
                .multipart_uploads
                .lock()
                .await
                .iter()
                .filter(|(_, mpu)| (now - mpu.created_at).num_seconds() > MPU_STALE_THRESHOLD_SECS)
                .map(|(id, _)| id.clone())
                .collect();
            if !stale_ids.is_empty() {
                let mut uploads = state.multipart_uploads.lock().await;
                for id in &stale_ids {
                    if uploads.remove(id).is_some() {
                        info!("reaped stale multipart upload {}", id);
                    }
                }
            }
        }
    });

    let sigterm = signal(SignalKind::terminate())?;
    let sigint = signal(SignalKind::interrupt())?;

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(sigterm, sigint))
        .await?;

    // Final best-effort flush so no writes are lost on shutdown.
    // Abort the debounce timer (if any) and run the flush inline.
    if let Some(state) = ready.get() {
        if let Some(handle) = state.flush_timer.lock().await.take() {
            handle.abort();
        }
        match flush_indexes(state).await {
            Ok(()) => info!("final index flush complete"),
            Err(e) => error!("final index flush failed: {}", e),
        }
    }

    info!("blu serve stopped");
    Ok(())
}

/// Health check handler. Returns 503 while the index sync is in
/// progress (the `OnceLock` is empty), and 200 with index stats once
/// the store is loaded and the server is ready to serve traffic.
async fn health_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
) -> impl IntoResponse {
    match state.0.get() {
        Some(s) => {
            let paths = s.redb.path_count().unwrap_or(0);
            let files = s.redb.file_count().unwrap_or(0);
            let chunks = s.redb.blob_count().unwrap_or(0);
            let blocks = s.redb.block_count().unwrap_or(0);
            let tags = s.redb.tag_count().unwrap_or(0);
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/plain")],
                format!(
                    "ok ({} paths, {} files, {} chunks, {} blocks, {} tags)",
                    paths, files, chunks, blocks, tags
                ),
            )
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain")],
            "starting".to_string(),
        ),
    }
}

/// `GET /` -- ListBuckets. Returns a single bucket named after the
/// vault directory. This is what `aws s3 ls` (without a bucket name)
/// calls. Returns 503 if the index sync has not completed yet.
async fn list_buckets_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
) -> impl IntoResponse {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
        }
    };

    let xml = s3xml::list_all_my_buckets(
        &s.bucket_name,
        &s.index_updated_at
            .format("%Y-%m-%dT%H:%M:%S.000Z")
            .to_string(),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml")],
        xml,
    )
}

/// `GET /{bucket}` -- ListObjectsV2 (or ListObjects V1). Dispatches
/// based on the `list-type` query parameter. This is what `aws s3 ls
/// s3://bucket/` calls. Returns 503 if the index sync has not
/// completed yet.
async fn list_objects_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path(bucket): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket);
    }

    let list_type = params.get("list-type").map(String::as_str);
    if list_type != Some("2") {
        return s3xml::error_response(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "ListObjects V1 is not supported; use list-type=2 for ListObjectsV2",
        );
    }

    let prefix = params.get("prefix").cloned().unwrap_or_default();
    let delimiter = params.get("delimiter").cloned();
    let max_keys: usize = params
        .get("max-keys")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let continuation_token = params.get("continuation-token").cloned();
    let start_after = params.get("start-after").cloned();

    // Resolve the cursor: continuation-token takes priority over
    // start-after. If neither is present, listing begins at the prefix.
    let start_after_key: Option<String> = if let Some(token) = continuation_token.as_ref() {
        s3xml::decode_continuation_token(token)
    } else {
        start_after.clone()
    };

    // Fetch one extra row beyond max_keys to determine IsTruncated.
    let fetch_count = max_keys.saturating_add(1);
    let results = match s
        .redb
        .list_paths(&prefix, start_after_key.as_deref(), fetch_count)
    {
        Ok(r) => r,
        Err(e) => {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &e.to_string(),
            );
        }
    };

    let is_truncated = results.len() > max_keys;
    let entries: Vec<(String, crate::hash::Hash)> = if is_truncated {
        results.into_iter().take(max_keys).collect()
    } else {
        results
    };

    // Group by delimiter into Contents and CommonPrefixes.
    let (contents, common_prefixes, next_cursor) =
        s3xml::group_by_delimiter(&entries, &prefix, delimiter.as_deref());

    // Build the next continuation token if truncated.
    let next_continuation_token = if is_truncated {
        next_cursor.map(|c| s3xml::encode_continuation_token(&c))
    } else {
        None
    };

    let xml = s3xml::list_bucket_result(
        &s.bucket_name,
        &prefix,
        delimiter.as_deref(),
        max_keys,
        &continuation_token,
        &start_after,
        params.contains_key("start-after"),
        is_truncated,
        next_continuation_token.as_deref(),
        &contents,
        &common_prefixes,
        &s.index_updated_at,
        &s.redb,
    );

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml")],
        xml,
    )
}

/// Resolve a virtual path to its `FileRef` via the redb index.
///
/// Returns `Ok(Some(fileref, file_hash))` if the path exists, or
/// `Ok(None)` if no file matches. Errors are returned for index
/// corruption or redb failures.
fn resolve_path(
    redb: &RedbStore,
    path: &str,
) -> Result<Option<(FileRef, crate::hash::Hash)>, BluError> {
    let file_hash = match redb.get_file_hash_by_path(path)? {
        Some(h) => h,
        None => return Ok(None),
    };
    let fileref = match redb.get_fileref(&file_hash)? {
        Some(f) => f,
        None => return Ok(None),
    };
    Ok(Some((fileref, file_hash)))
}

/// Run the delete cascade for the given `file_hash` against the redb
/// index.
///
/// Removes the FileRef, its path entries, decrements BlockRef
/// references (removing chunks that become unreferenced from the blob
/// index), and strips the file from any tag_index entries. Blobs that
/// become fully dead are queued rather than deleted here.
///
/// `DeleteObject` calls this directly. The overwrite path
/// (`put_object_full`) calls [`RedbStore::unlink_overwritten_path`]
/// instead, because the path_index entry must survive repointing to
/// the new file_hash.
///
/// No ciphertext is removed from the storage backend here. Blobs that
/// became fully dead are queued in `retired_blobs` /
/// `pending_delete_blobs`, and [`drain_pending_deletes`] removes them
/// after [`flush_indexes`] has published the catalog that no longer
/// references them. Deleting earlier would let a concurrent peer, or an
/// unflushed delete, pull live ciphertext out from under the catalog.
///
/// Caller must already hold `ServeState::write_mutex`. Returns the
/// [`DeleteStats`] produced by [`RedbStore::delete_object_index`].
async fn delete_file_cascade(
    state: &ServeState,
    file_hash: &crate::hash::Hash,
    path: &str,
) -> Result<crate::catalog::store::DeleteStats, BluError> {
    let stats = state.redb.delete_object_index(file_hash, path)?;
    for blob_path in &stats.blobs_dead {
        debug!(
            "retired dead blob {} after deleting {} (deferred until the catalog publish)",
            blob_path.display(),
            path,
        );
    }
    Ok(stats)
}

/// Delete the blobs queued for post-flush deletion.
///
/// Runs only after the catalog that no longer references these blobs has
/// been published, so the decision to delete is made against
/// `merged_blob`, the merged catalog, not the local view:
///
/// - A path that is retired in `merged_blob` and no longer has any
///   `path_index` row is dead everywhere: delete it from the backend.
/// - Any other path is either still live (a peer kept a chunk from it, so
///   the merge un-retired it) or was never published (the daemon died
///   before the flush wrote the retirement). Deleting it would destroy
///   live ciphertext, so only the queue entry is cleared.
///
/// A backend error other than "already gone" leaves the path queued so
/// the next flush retries it. This is best-effort: an orphaned blob is
/// harmless and can be reclaimed by a future defrag pass.
async fn drain_pending_deletes(
    state: &ServeState,
    merged_blob: &BlobIndex,
) -> Result<(), BluError> {
    let pending = state.redb.list_pending_delete_blobs()?;
    if pending.is_empty() {
        return Ok(());
    }

    let mut settled: Vec<std::path::PathBuf> = Vec::new();
    let mut deleted = 0usize;
    for blob_path in &pending {
        let dead = merged_blob.retired_blobs.contains(blob_path)
            && !merged_blob.path_index.contains_key(blob_path);
        if !dead {
            // Still live in the published catalog, or never published:
            // drop the queue entry without touching the ciphertext.
            settled.push(blob_path.clone());
            continue;
        }

        match state.backend.delete(blob_path).await {
            Ok(()) => {
                state.preflight_cache.invalidate(blob_path);
                settled.push(blob_path.clone());
                deleted += 1;
            }
            Err(BluError::Io(ref io_err)) if io_err.kind() == std::io::ErrorKind::NotFound => {
                state.preflight_cache.invalidate(blob_path);
                settled.push(blob_path.clone());
            }
            Err(e) => {
                warn!(
                    "failed to delete retired blob {} from backend: {} \
                     (left queued for the next flush)",
                    blob_path.display(),
                    e,
                );
            }
        }
    }

    if !settled.is_empty() {
        state.redb.remove_pending_delete_blobs(&settled)?;
    }
    if deleted > 0 {
        info!("deleted {} retired blob(s) from the backend", deleted);
    }
    Ok(())
}

/// Read one chunk through the windowed `serve` path.
///
/// Looks up the chunk's location and its blob's mirrored header in the
/// catalog, then reads the aligned 512 KiB window that covers it. No byte-0
/// probe is needed: the catalog already carries the geometry and the
/// wrapped DEK.
async fn read_chunk_for_serve(
    redb: &RedbStore,
    blob_reader: &EncBlobReader,
    chunk_hash: &Hash,
) -> Result<Vec<u8>, BluError> {
    let location = redb
        .get_blob_location(chunk_hash)?
        .ok_or_else(|| BluError::BlockNotFound {
            hash: chunk_hash.to_string(),
        })?;
    let blob_path = location.blob_path().clone();
    let header = redb.get_blob_header(&blob_path)?.ok_or_else(|| {
        BluError::DecryptionFailed(format!(
            "blob {} has no catalog header; the catalog is incomplete",
            blob_path.display()
        ))
    })?;
    let entry = location.to_toc_entry(chunk_hash.clone());
    blob_reader
        .read_chunk_windowed(&blob_path, &header, &entry)
        .await
}

/// Build a streaming response body for a full-file GET.
///
/// This is the serve read path: path -> FileRef -> chunks ->
/// `read_chunk_for_serve`. The `EncBlobReader` segment cache makes
/// sequential reads efficient (chunks from the same blob share windows).
///
/// A background task fetches chunk data one at a time from the storage
/// backend and sends each through a bounded mpsc channel; the channel's
/// receiver is wrapped as a stream and consumed by `StreamBody`.
///
/// This keeps peak memory bounded by the chunk size (plus the
/// `EncBlobReader` LRU cache) instead of buffering the entire file
/// into a single `Vec<u8>` before responding. If the client
/// disconnects early, the sender is dropped and the background task
/// stops fetching.
fn streaming_file_body(
    fileref: FileRef,
    redb: Arc<RedbStore>,
    blob_reader: Arc<EncBlobReader>,
) -> tokio_stream::wrappers::ReceiverStream<Result<Bytes, BluError>> {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        for chunkmeta in &fileref.chunkmetas {
            match read_chunk_for_serve(&redb, &blob_reader, &chunkmeta.hash).await {
                Ok(chunk) => {
                    if tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Fetch only the byte range `[start, end)` (0-indexed, end exclusive)
/// from a file, without ever materializing the whole file or the whole
/// range.
///
/// The background task walks `fileref.chunkmetas` tracking cumulative
/// offsets, skips chunks that end at or before `start`, stops once a
/// chunk starts at or after `end`, and fetches only the overlapping
/// chunks. Each fetched chunk is sliced to its overlapping window and
/// sent through the same bounded channel pattern as
/// [`streaming_file_body`], so peak memory is one chunk plus the
/// `EncBlobReader` cache. If the client disconnects, the receiver drops
/// and the task stops fetching.
fn streaming_range_body(
    fileref: FileRef,
    redb: Arc<RedbStore>,
    blob_reader: Arc<EncBlobReader>,
    start: u64,
    end: u64,
) -> tokio_stream::wrappers::ReceiverStream<Result<Bytes, BluError>> {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        let mut offset: u64 = 0;
        for chunkmeta in &fileref.chunkmetas {
            let chunk_start = offset;
            let chunk_end = offset + chunkmeta.size as u64;
            offset = chunk_end;

            // Skip chunks entirely before the requested range.
            if chunk_end <= start {
                continue;
            }
            // Stop once we're past the requested range.
            if chunk_start >= end {
                break;
            }

            match read_chunk_for_serve(&redb, &blob_reader, &chunkmeta.hash).await {
                Ok(chunk) => {
                    let slice_start = start.saturating_sub(chunk_start) as usize;
                    let slice_end =
                        end.saturating_sub(chunk_start).min(chunk.len() as u64) as usize;
                    if slice_start >= slice_end {
                        continue;
                    }
                    let window = Bytes::from(chunk).slice(slice_start..slice_end);
                    if tx.send(Ok(window)).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Parsed byte range from an HTTP `Range` header.
struct ByteRange {
    /// Inclusive start offset (0-indexed).
    start: u64,
    /// Exclusive end offset (0-indexed, i.e., one past the last byte).
    end: u64,
}

/// Parse an HTTP `Range: bytes=...` header.
///
/// Supports three forms:
/// - `bytes=start-end` (inclusive end)
/// - `bytes=start-` (to end of file)
/// - `bytes=-suffix` (last N bytes)
///
/// Returns `Ok(None)` if no Range header is present. Returns `Err` if
/// the header is present but malformed.
fn parse_range_header(headers: &HeaderMap, total_size: u64) -> Result<Option<ByteRange>, String> {
    let raw = match headers.get(header::RANGE) {
        Some(v) => v
            .to_str()
            .map_err(|e| format!("invalid Range header: {}", e))?,
        None => return Ok(None),
    };

    let rest = raw
        .strip_prefix("bytes=")
        .ok_or_else(|| "Range header must start with 'bytes='".to_string())?;

    let (start_s, end_s) = rest
        .split_once('-')
        .ok_or_else(|| "Range header missing '-' separator".to_string())?;

    if start_s.is_empty() {
        // Suffix range: bytes=-N (last N bytes)
        let suffix: u64 = end_s
            .parse()
            .map_err(|_| "invalid suffix length in Range header".to_string())?;
        if suffix == 0 {
            return Err("suffix range of 0 bytes is unsatisfiable".to_string());
        }
        let start = total_size.saturating_sub(suffix);
        return Ok(Some(ByteRange {
            start,
            end: total_size,
        }));
    }

    let start: u64 = start_s
        .parse()
        .map_err(|_| "invalid start offset in Range header".to_string())?;

    if end_s.is_empty() {
        // Open-ended range: bytes=start-
        if start >= total_size {
            return Err("range start beyond file size".to_string());
        }
        return Ok(Some(ByteRange {
            start,
            end: total_size,
        }));
    }

    // Closed range: bytes=start-end (end is inclusive in HTTP)
    let end_inclusive: u64 = end_s
        .parse()
        .map_err(|_| "invalid end offset in Range header".to_string())?;
    if start > end_inclusive {
        return Err("range start is greater than end".to_string());
    }
    let end = end_inclusive + 1; // Convert to exclusive
    if start >= total_size {
        return Err("range start beyond file size".to_string());
    }
    // Clamp end to file size (S3 allows end >= file size, returns up to EOF)
    let end = end.min(total_size);

    Ok(Some(ByteRange { start, end }))
}

/// Format a `NaiveDateTime` as an RFC 7231 IMF-fixdate HTTP-date,
/// the format required for HTTP headers like `Last-Modified`:
/// `Wed, 21 Oct 2015 07:28:00 GMT`. The index timestamp is stored in
/// UTC, so the `GMT` suffix is correct.
fn http_date(dt: NaiveDateTime) -> String {
    dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// `HEAD /{bucket}/{*key}` -- HeadObject. Returns metadata headers
/// (Content-Length, Last-Modified, ETag) with no body. 404 if the
/// key does not exist.
async fn head_object_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path((bucket, key)): Path<(String, String)>,
) -> axum::response::Response {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
            .into_response();
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket)
            .into_response();
    }

    let (fileref, file_hash) = match resolve_path(&s.redb, &key) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchKey", &key).into_response();
        }
        Err(e) => {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &e.to_string(),
            )
            .into_response();
        }
    };

    let total = fileref.total_size();
    let last_modified = http_date(s.index_updated_at);

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, total.to_string().parse().unwrap());
    headers.insert(header::LAST_MODIFIED, last_modified.parse().unwrap());
    headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    headers.insert(
        header::ETAG,
        format!("\"{}\"", file_hash.dbg_short(16)).parse().unwrap(),
    );

    (StatusCode::OK, headers, String::new()).into_response()
}

/// `GET /{bucket}/{*key}` -- GetObject, with optional `Range` support.
/// Returns the full file (200) or a byte range (206 Partial Content).
/// 404 if the key does not exist, 416 if the range is unsatisfiable,
/// 403 InvalidObjectState if a required blob is in an archive tier.
async fn get_object_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> axum::response::Response {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
            .into_response();
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket)
            .into_response();
    }

    let (fileref, file_hash) = match resolve_path(&s.redb, &key) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchKey", &key).into_response();
        }
        Err(e) => {
            return read_error_response(&e).into_response();
        }
    };

    // Fail fast before streaming so clients get a clear S3 error instead
    // of a truncated body when a blob is in Deep Archive Access. Only the
    // blobs this request will read are preflighted, and their verdicts are
    // cached, so a repeat GET costs no HEAD at all.
    let total = fileref.total_size();

    // Parse Range before preflighting so a malformed or unsatisfiable
    // range is a 416 with no backend probes at all.
    let range = match parse_range_header(&headers, total) {
        Ok(r) => r,
        Err(msg) => {
            return s3xml::error_response(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidRange", &msg)
                .into_response();
        }
    };

    // An empty object ignores Range: there is nothing to select and the
    // response carries no bytes, so no blob is fetched either.
    let range = if total == 0 { None } else { range };

    // A zero-length selection has nothing to read. Answer it directly
    // rather than handing an empty range to the read path, which would
    // otherwise compute a `last_seg` below `first_seg`.
    if range.as_ref().is_some_and(|r| r.end <= r.start) {
        let mut response_headers = HeaderMap::new();
        response_headers.insert(header::CONTENT_LENGTH, "0".parse().unwrap());
        response_headers.insert(
            header::LAST_MODIFIED,
            http_date(s.index_updated_at).parse().unwrap(),
        );
        return (
            StatusCode::PARTIAL_CONTENT,
            response_headers,
            axum::body::Body::empty(),
        )
            .into_response();
    }

    let paths = match preflight::unique_blob_paths_for_range(
        &s.redb,
        &fileref,
        range.as_ref().map(|r| (r.start, r.end)),
    ) {
        Ok(paths) => paths,
        Err(e) => {
            return read_error_response(&e).into_response();
        }
    };
    if let Err(e) = s.preflight_cache.ensure_readable(&s.backend, &paths).await {
        return read_error_response(&e).into_response();
    }

    let last_modified = http_date(s.index_updated_at);
    let etag = format!("\"{}\"", file_hash.dbg_short(16));

    match range {
        None => {
            let mut response_headers = HeaderMap::new();
            response_headers.insert(header::CONTENT_LENGTH, total.to_string().parse().unwrap());
            response_headers.insert(
                header::CONTENT_TYPE,
                "application/octet-stream".parse().unwrap(),
            );
            response_headers.insert(header::LAST_MODIFIED, last_modified.parse().unwrap());
            response_headers.insert(header::ETAG, etag.parse().unwrap());

            let body = axum::body::Body::from_stream(streaming_file_body(
                fileref,
                s.redb.clone(),
                s.blob_reader.clone(),
            ));
            (StatusCode::OK, response_headers, body).into_response()
        }

        Some(r) => {
            let range_len = r.end - r.start;
            let content_range = format!("bytes {}-{}/{}", r.start, r.end - 1, total);

            let mut response_headers = HeaderMap::new();
            response_headers.insert(
                header::CONTENT_LENGTH,
                range_len.to_string().parse().unwrap(),
            );
            response_headers.insert(
                header::CONTENT_TYPE,
                "application/octet-stream".parse().unwrap(),
            );
            response_headers.insert(header::LAST_MODIFIED, last_modified.parse().unwrap());
            response_headers.insert(header::ETAG, etag.parse().unwrap());
            response_headers.insert(header::CONTENT_RANGE, content_range.parse().unwrap());

            let body = axum::body::Body::from_stream(streaming_range_body(
                fileref,
                s.redb.clone(),
                s.blob_reader.clone(),
                r.start,
                r.end,
            ));
            (StatusCode::PARTIAL_CONTENT, response_headers, body).into_response()
        }
    }
}

/// Map a read-path [`BluError`] to an S3 XML error response.
///
/// Archived blobs become 403 `InvalidObjectState` (same code real S3
/// uses for Glacier / Intelligent-Tiering archive tiers) with a thaw
/// hint. Other errors stay 500 `InternalError`.
fn read_error_response(
    err: &BluError,
) -> (
    StatusCode,
    [(axum::http::header::HeaderName, &'static str); 1],
    String,
) {
    match err {
        BluError::ObjectArchived {
            path,
            storage_class,
            access_tier,
        } => {
            let mut msg = format!(
                "object is in an archive tier and is not available for download: {}",
                path.display()
            );
            if let Some(sc) = storage_class {
                msg.push_str(&format!(" (class={sc})"));
            }
            if let Some(tier) = access_tier {
                msg.push_str(&format!(" (tier={tier})"));
            }
            msg.push_str(
                "; run `blu thaw` for the vault selection, then retry \
                 (Deep Archive Access is typically multi-hour)",
            );
            s3xml::error_response(StatusCode::FORBIDDEN, "InvalidObjectState", &msg)
        }
        other => s3xml::error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &other.to_string(),
        ),
    }
}

/// `PUT /{bucket}/{*key}` -- PutObject (or UploadPart when the query
/// string contains `partNumber` and `uploadId`). Stores the request
/// body as a new object at the given virtual path, chunking,
/// deduplicating, encrypting, and uploading new chunks to the storage
/// backend, then updating redb index state atomically.
///
/// Returns 200 with an `ETag` header containing the file's multihash
/// in double quotes (the S3 ETag convention). If the path already
/// exists, the old file is cascade-deleted from redb first; the old
/// blob files themselves are reclaimed lazily by the index flush.
/// Returns 503 if the index sync has not completed, 404
/// `NoSuchBucket` if the bucket does not match, 500 `InternalError`
/// on any index or backend failure.
async fn put_object_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path((bucket, key)): Path<(String, String)>,
    params: Query<HashMap<String, String>>,
    body: Body,
) -> axum::response::Response {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
            .into_response();
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket)
            .into_response();
    }

    // Dispatch multipart part upload when the query string carries
    // `partNumber` and `uploadId`.
    if let (Some(part_number), Some(upload_id)) = (params.get("partNumber"), params.get("uploadId"))
    {
        return upload_part(
            state.0.clone(),
            upload_id.clone(),
            part_number.clone(),
            body,
        )
        .await
        .into_response();
    }

    let _guard = s.write_mutex.lock().await;
    let result = spool_and_put(s, &key, body).await;
    match result {
        Ok(file_hash) => {
            let etag = format!("\"{}\"", file_hash.dbg_short(16));
            let mut headers = HeaderMap::new();
            headers.insert(header::ETAG, etag.parse().unwrap());
            schedule_flush(state.0.clone()).await;
            (StatusCode::OK, headers, Body::empty()).into_response()
        }
        Err(e) => s3xml::error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &e.to_string(),
        )
        .into_response(),
    }
}

/// Spool the request body to a temp file (to keep peak memory bounded)
/// and run the full PutObject pipeline from file. The temp file is
/// deleted after the pipeline completes.
async fn spool_and_put(state: &ServeState, key: &str, body: Body) -> Result<Hash, BluError> {
    let temp_path = spool_body_to_temp(body).await?;
    let result = put_object_full_from_file(state, key, &temp_path).await;
    let _ = tokio::fs::remove_file(&temp_path).await;
    result
}

/// Full PutObject pipeline: chunk, dedup, pack, encrypt, upload, and
/// commit the new object from a file on disk, then unlink the old
/// object's reference to this path.
///
/// Ordering (the fix for the non-atomic overwrite data-loss bug):
///
/// 1. Resolve the old file_hash (if any) *before* writing.
/// 2. Run [`put_object_inner_from_file`] to chunk, pack, encrypt,
///    upload, and commit the new FileRef, repointing `path_index[key]`
///    to the new file_hash.
/// 3. Only after the new content commits, unlink the old FileRef. Blobs
///    the old content left dead are queued for
///    [`drain_pending_deletes`], which runs after [`flush_indexes`] has
///    published the catalog.
///
/// If the new content is byte-identical (`old_file_hash ==
/// new_file_hash`) the unlink is skipped: dedup already found the
/// chunks in blob_index, nothing new was uploaded, and the FileRef
/// still legitimately owns this path.
///
/// The caller must already hold `ServeState::write_mutex`.
async fn put_object_full_from_file(
    state: &ServeState,
    key: &str,
    file: &std::path::Path,
) -> Result<Hash, BluError> {
    let old_file_hash = state.redb.get_file_hash_by_path(key)?;
    let new_file_hash = put_object_inner_from_file(state, key, file).await?;
    if let Some(old_file_hash) = old_file_hash {
        if old_file_hash != new_file_hash {
            let stats = state.redb.unlink_overwritten_path(&old_file_hash, key)?;
            for blob_path in &stats.blobs_dead {
                debug!(
                    "retired dead blob {} after overwriting {} (deferred until the catalog publish)",
                    blob_path.display(),
                    key,
                );
            }
        }
    }
    Ok(new_file_hash)
}

/// Spool an HTTP request body to a temp file, keeping peak memory
/// bounded by the stream buffer size (not the body length). Used by
/// the PutObject and UploadPart handlers for large uploads.
///
/// The temp file lives inside a leaked [`tempfile::TempDir`] whose
/// path is returned so the caller can clean it up after chunking.
/// Returns the temp file path (the body is written and flushed).
async fn spool_body_to_temp(body: Body) -> Result<PathBuf, BluError> {
    use tokio_stream::StreamExt as _;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("body");
    let mut file = tokio::fs::File::create(&path).await?;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| BluError::Internal(format!("body stream error: {e}")))?;
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    drop(file);
    std::mem::forget(dir);
    Ok(path)
}

/// Hash one chunk and queue it for packing when no blob already holds it.
///
/// Split out of [`put_object_inner_from_file`] so the receive loop can turn
/// both a checkpoint error and an index or backend error into one failure
/// path that still drains the chunk channel.
async fn ingest_object_chunk(
    state: &ServeState,
    blob_buf: &mut BlobBuffer,
    req_blob_index: &mut BlobIndex,
    hasher: &mut StreamingHash,
    chunkmetas: &mut Vec<ChunkMeta>,
    chunk: &[u8],
) -> Result<(), BluError> {
    hasher.update(chunk);
    let cm = ChunkMeta::new(chunk);
    let needs_blob = state.redb.get_blob_location(&cm.hash)?.is_none();
    chunkmetas.push(cm);
    if needs_blob {
        blob_buf.add_chunk(chunk, req_blob_index).await?;
    }
    Ok(())
}

/// File-based PutObject pipeline: chunk, dedup, pack, encrypt, upload,
/// and commit a new object from a file on disk instead of an
/// in-memory `&[u8]`. Chunk boundaries come from [`Chunkerator`], the
/// same FastCDC profile as every other write path, so a PUT and a
/// `blu backup` of the same bytes produce identical chunks. Hashing and
/// disk reads run on a blocking worker while this task consumes chunks
/// from a small bounded channel, keeping peak memory to a few chunks.
///
/// The caller must already hold `ServeState::write_mutex`.
async fn put_object_inner_from_file(
    state: &ServeState,
    key: &str,
    file: &std::path::Path,
) -> Result<Hash, BluError> {
    let (chunk_tx, mut chunk_rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, BluError>>(4);
    let chunk_path = file.to_path_buf();
    let chunk_task = tokio::task::spawn_blocking(move || {
        let chunker = match Chunkerator::new(&chunk_path) {
            Ok(chunker) => chunker,
            Err(e) => {
                let _ = chunk_tx.blocking_send(Err(e));
                return;
            }
        };
        for chunk in chunker {
            if chunk_tx.blocking_send(chunk).is_err() {
                // Consumer stopped (error or early return): stop reading.
                break;
            }
        }
    });

    let mut hasher = StreamingHash::new();
    let mut chunkmetas: Vec<ChunkMeta> = Vec::new();
    let mut blob_buf = BlobBuffer::new(&state.backend, state.keys.clone());
    let mut req_blob_index = BlobIndex::new();

    let mut failure: Option<BluError> = None;
    while let Some(item) = chunk_rx.recv().await {
        let outcome = match item {
            Ok(chunk) => {
                ingest_object_chunk(
                    state,
                    &mut blob_buf,
                    &mut req_blob_index,
                    &mut hasher,
                    &mut chunkmetas,
                    &chunk,
                )
                .await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            failure = Some(e);
            break;
        }
    }
    // Dropping the receiver unblocks the chunker if it is mid-send.
    drop(chunk_rx);
    chunk_task
        .await
        .map_err(|e| BluError::Internal(format!("chunk reader task failed: {e}")))?;
    if let Some(e) = failure {
        return Err(e);
    }

    blob_buf.finalize(&mut req_blob_index).await?;

    let file_hash = hasher.finalize();
    let mut fileref = FileRef::new(chunkmetas.clone());
    fileref.paths.insert(std::path::PathBuf::from(key));

    let mut new_blob_locations: Vec<(Hash, crate::catalog::BlobBlockLocation)> =
        Vec::with_capacity(req_blob_index.map.len());
    for (chunk_hash, location) in &req_blob_index.map {
        new_blob_locations.push((chunk_hash.clone(), location.clone()));
    }

    // BlockRef positions are the chunk's offset within the *file*, so the
    // delete cascade and any future range logic agree with the FileRef's
    // chunk order.
    let mut blockref_updates: Vec<(Hash, Hash, Position)> = Vec::with_capacity(chunkmetas.len());
    let mut file_offset = 0usize;
    for cm in &chunkmetas {
        if !req_blob_index.map.contains_key(&cm.hash) {
            match state.redb.get_blob_location(&cm.hash)? {
                Some(_) => {}
                None => {
                    return Err(BluError::Internal(format!(
                        "chunk {} has no blob location after put_object_inner_from_file",
                        cm.hash.dbg_short(12)
                    )));
                }
            }
        }
        blockref_updates.push((
            cm.hash.clone(),
            file_hash.clone(),
            Position {
                offset: file_offset,
                size: cm.size,
            },
        ));
        file_offset += cm.size;
    }

    state.redb.put_object(
        &file_hash,
        &fileref,
        key,
        &new_blob_locations,
        &req_blob_index.blob_headers,
        &blockref_updates,
    )?;

    Ok(file_hash)
}

/// `DELETE /{bucket}/{*key}` -- DeleteObject. Removes the object at
/// the given virtual path from the index and deletes any fully-dead
/// blob files from the storage backend.
///
/// Returns 204 No Content on success (the S3 convention for
/// DeleteObject). Returns 404 `NoSuchKey` if the key does not exist,
/// 404 `NoSuchBucket` if the bucket does not match, 503 if the index
/// sync has not completed, 500 `InternalError` on any index or
/// backend failure.
async fn delete_object_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path((bucket, key)): Path<(String, String)>,
    params: Query<HashMap<String, String>>,
) -> axum::response::Response {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
            .into_response();
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket)
            .into_response();
    }

    // Dispatch multipart abort when the query string carries
    // `uploadId`. The plain DeleteObject path holds below.
    if let Some(upload_id) = params.get("uploadId") {
        return abort_multipart(state.0.clone(), upload_id.clone())
            .await
            .into_response();
    }

    // All write-path work happens under the write mutex so redb state
    // stays consistent and no two writes overlap.
    let _guard = s.write_mutex.lock().await;

    // Resolve path -> file_hash. 404 if the path does not exist.
    let file_hash = match s.redb.get_file_hash_by_path(&key) {
        Ok(Some(h)) => h,
        Ok(None) => {
            return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchKey", &key).into_response();
        }
        Err(e) => {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &format!("path lookup failed: {e}"),
            )
            .into_response();
        }
    };

    match delete_file_cascade(s, &file_hash, &key).await {
        Ok(_) => {
            schedule_flush(state.0.clone()).await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => s3xml::error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &e.to_string(),
        )
        .into_response(),
    }
}

/// Dump redb state to the on-disk indexes, publish them, reload the
/// merged result back into redb, then drain the post-flush delete queue.
/// Acquires `write_mutex` so it does not race with in-flight writes.
/// Shared by the debounce task ([`schedule_flush`]) and the
/// graceful-shutdown final flush.
///
/// Reads redb (no write transaction needed), constructs
/// `(PlainIndex, BlobIndex, TagIndex)` via
/// [`RedbStore::dump_to_indexes`], writes each to `cfg.idxdir()`, then
/// calls [`push_indexes_or_fail`](crate::cli::helpers::push_indexes_or_fail)
/// to merge remote indexes and upload the encrypted files.
///
/// The publish step merges concurrent peer changes into the local
/// indexes, so the final reload matters: redb must be rebuilt from the
/// merged indexes while `write_mutex` is still held, otherwise remote
/// additions are visible on the backend but not to this daemon.
///
/// [`drain_pending_deletes`] runs last, against the merged catalog and
/// still under `write_mutex`, so retired ciphertext is only removed
/// after the catalog that no longer references it is published.
async fn flush_indexes(state: &ServeState) -> Result<(), BluError> {
    let _guard = state.write_mutex.lock().await;
    let (plain, blob, tag) = state.redb.dump_to_indexes()?;
    state.cfg.write_plain_index(&plain, &state.keys)?;
    state.cfg.write_blob_index(&blob, &state.keys)?;
    state.cfg.write_tag_index(&tag, &state.keys)?;
    crate::cli::helpers::push_indexes_or_fail(&state.cfg, &state.keys, None, Some(&state.backend))
        .await?;

    // Adopt whatever the merge produced: local writes plus any peer
    // additions, with tombstones applied. Still under `write_mutex`.
    let merged_plain = state.cfg.load_plain_index_or_default(&state.keys);
    let merged_blob = state.cfg.load_blob_index_or_default(&state.keys);
    let merged_tag = state.cfg.load_tag_index_or_default(&state.keys);
    state
        .redb
        .populate_from_indexes(&merged_plain, &merged_blob, &merged_tag)?;

    // The catalog that no longer references the retired blobs is now
    // published, so their ciphertext can go.
    drain_pending_deletes(state, &merged_blob).await?;
    Ok(())
}

/// Schedule a debounced index flush. Aborts any pending flush timer
/// and spawns a new task that sleeps for [`FLUSH_DEBOUNCE`] then runs
/// [`flush_indexes`]. Coalesces bursts of writes into a single flush.
///
/// The caller typically still holds `write_mutex` (the handler's
/// `_guard`); that is fine because this helper only locks
/// `flush_timer`, not `write_mutex`. The spawned task takes
/// `write_mutex` only after it sleeps, by which point the handler has
/// returned and dropped its guard.
async fn schedule_flush(ready: Arc<OnceLock<ServeState>>) {
    // Lock the timer slot, abort any pending flush, and install the
    // new handle. If the OnceLock is still empty (sync not complete)
    // there is nothing to schedule.
    let Some(state) = ready.get() else {
        return;
    };
    let mut guard = state.flush_timer.lock().await;
    if let Some(prev) = guard.take() {
        prev.abort();
    }
    let ready_for_task = ready.clone();
    *guard = Some(tokio::spawn(async move {
        tokio::time::sleep(FLUSH_DEBOUNCE).await;
        let Some(s) = ready_for_task.get() else {
            return;
        };
        match flush_indexes(s).await {
            Ok(()) => info!("debounced index flush complete"),
            Err(e) => warn!("debounced index flush failed: {}", e),
        }
    }));
    drop(guard);
}

/// `POST /{bucket}/{*key}` -- CreateMultipartUpload (when the query
/// string contains `uploads`) or CompleteMultipartUpload (when the
/// query string contains `uploadId`). The single POST handler
/// dispatches on query params, matching S3's routing conventions.
///
/// CreateMultipartUpload generates a random 16-byte hex `upload_id`,
/// stores a fresh `MultipartState` in `ServeState::multipart_uploads`,
/// and returns `InitiateMultipartUploadResult` XML.
///
/// CompleteMultipartUpload acquires `write_mutex`, removes the
/// `MultipartState`, concatenates all parts in order into a single
/// byte vector, and runs the full PutObject pipeline
/// ([`put_object_full`]). Returns `CompleteMultipartUploadResult`
/// XML with the final ETag.
async fn multipart_post_handler(
    state: axum::extract::State<Arc<OnceLock<ServeState>>>,
    Path((bucket, key)): Path<(String, String)>,
    params: Query<HashMap<String, String>>,
) -> axum::response::Response {
    let s = match state.0.get() {
        Some(s) => s,
        None => {
            return s3xml::error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "NotReady",
                "index sync in progress",
            )
            .into_response();
        }
    };

    if bucket != s.bucket_name {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchBucket", &bucket)
            .into_response();
    }

    // CompleteMultipartUpload takes precedence: S3 routes on the
    // presence of `uploadId` first.
    if let Some(upload_id) = params.get("uploadId") {
        return complete_multipart(state.0.clone(), upload_id.clone(), &bucket, &key)
            .await
            .into_response();
    }

    // CreateMultipartUpload: query string contains `uploads`.
    if params.contains_key("uploads") {
        return create_multipart(s, &bucket, &key).await.into_response();
    }

    // No recognized query param: bail with a generic error.
    s3xml::error_response(
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
        "POST without `uploads` or `uploadId` is not supported",
    )
    .into_response()
}

/// CreateMultipartUpload: generate a random `upload_id`, insert a
/// fresh `MultipartState` into the uploads map, and return the S3
/// `InitiateMultipartUploadResult` XML response.
async fn create_multipart(state: &ServeState, bucket: &str, key: &str) -> axum::response::Response {
    let upload_id = generate_upload_id();
    let now = chrono::Utc::now().naive_utc();
    let mpu = MultipartState {
        path: key.to_string(),
        parts: Vec::new(),
        created_at: now,
    };
    state
        .multipart_uploads
        .lock()
        .await
        .insert(upload_id.clone(), mpu);
    let xml = s3xml::initiate_multipart_upload(bucket, key, &upload_id);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml")],
        xml,
    )
        .into_response()
}

/// Generate a random 16-byte hex upload_id (32 ASCII chars).
fn generate_upload_id() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    hex::encode(bytes)
}

/// Spool an HTTP request body to a [`tempfile::NamedTempFile`] and
/// compute the Blake3-256 digest incrementally. RAII cleanup happens when
/// the returned file is dropped. Returns the temp file and the raw
/// digest bytes (used for the part ETag).
async fn spool_part_body(body: Body) -> Result<(tempfile::NamedTempFile, Vec<u8>), BluError> {
    use tokio_stream::StreamExt as _;

    let temp = tempfile::NamedTempFile::new()?;
    let path = temp.path().to_path_buf();
    let mut file = tokio::fs::File::create(&path).await?;
    let mut hasher = StreamingHash::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| BluError::Internal(format!("body stream error: {e}")))?;
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
    }
    file.flush().await?;
    drop(file);
    Ok((temp, hasher.finalize_raw()))
}

/// UploadPart: spool the request body to a temp file and store it in
/// the multipart upload named by `upload_id` at slot `part_number - 1`.
/// Part numbers are 1-indexed in S3; we store 0-indexed. If the
/// upload_id is not found, returns 404 `NoSuchUpload`. On success
/// returns 200 with an `ETag` header containing the hex part hash.
async fn upload_part(
    ready: Arc<OnceLock<ServeState>>,
    upload_id: String,
    part_number: String,
    body: Body,
) -> axum::response::Response {
    let Some(state) = ready.get() else {
        return s3xml::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "NotReady",
            "index sync in progress",
        )
        .into_response();
    };
    let part_idx: usize = match part_number.parse::<usize>() {
        Ok(n) if n >= 1 => n - 1,
        _ => {
            return s3xml::error_response(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "partNumber must be a positive integer",
            )
            .into_response();
        }
    };

    let (part_file, digest) = match spool_part_body(body).await {
        Ok(pair) => pair,
        Err(e) => {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &e.to_string(),
            )
            .into_response();
        }
    };

    let mut uploads = state.multipart_uploads.lock().await;
    let Some(mpu) = uploads.get_mut(&upload_id) else {
        return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchUpload", &upload_id)
            .into_response();
    };
    while mpu.parts.len() <= part_idx {
        mpu.parts.push(None);
    }
    mpu.parts[part_idx] = Some(part_file);
    let etag = format!("\"{}\"", hex::encode(&digest));
    drop(uploads);
    let mut headers = HeaderMap::new();
    headers.insert(header::ETAG, etag.parse().unwrap());
    (StatusCode::OK, headers, Body::empty()).into_response()
}

/// CompleteMultipartUpload: remove the multipart state, concatenate
/// all parts in order, and run the full PutObject pipeline. Requires
/// the `write_mutex`; part uploads have not touched redb yet, so the
/// flush does not race with in-flight UploadPart calls (the state is
/// already removed before we take the lock).
async fn complete_multipart(
    ready: Arc<OnceLock<ServeState>>,
    upload_id: String,
    bucket: &str,
    key: &str,
) -> axum::response::Response {
    let Some(state) = ready.get() else {
        return s3xml::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "NotReady",
            "index sync in progress",
        )
        .into_response();
    };
    // Remove the upload state before taking write_mutex. Parts must
    // already be buffered; no more UploadPart calls can arrive.
    let mpu = {
        let mut uploads = state.multipart_uploads.lock().await;
        match uploads.remove(&upload_id) {
            Some(m) => m,
            None => {
                return s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchUpload", &upload_id)
                    .into_response();
            }
        }
    };
    // The path recorded at CreateMultipartUpload time is the
    // authoritative key; the URL key should match but we trust the
    // original.
    let write_key = mpu.path.clone();
    debug!(
        "completing multipart upload {} for key {} (created at {})",
        upload_id, write_key, mpu.created_at
    );
    // Concatenate part temp files into a single temp file for the
    // file-based PutObject pipeline. Parts are read in order; gaps
    // (None entries) contribute no bytes.
    let combined_dir = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &e.to_string(),
            )
            .into_response();
        }
    };
    let combined_path = combined_dir.path().join("combined");
    {
        let mut combined = match tokio::fs::File::create(&combined_path).await {
            Ok(f) => f,
            Err(e) => {
                return s3xml::error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &e.to_string(),
                )
                .into_response();
            }
        };
        for part in mpu.parts.iter().flatten() {
            let part_path = part.path();
            let mut pf = match tokio::fs::File::open(part_path).await {
                Ok(f) => f,
                Err(e) => {
                    return s3xml::error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalError",
                        &e.to_string(),
                    )
                    .into_response();
                }
            };
            if let Err(e) = tokio::io::copy(&mut pf, &mut combined).await {
                return s3xml::error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    &e.to_string(),
                )
                .into_response();
            }
        }
        if let Err(e) = combined.flush().await {
            return s3xml::error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                &e.to_string(),
            )
            .into_response();
        }
        drop(combined);
    }
    // mpu drops here, cleaning up part temp files (RAII).

    let _guard = state.write_mutex.lock().await;
    match put_object_full_from_file(state, &write_key, &combined_path).await {
        Ok(file_hash) => {
            schedule_flush(ready.clone()).await;
            let etag = format!("\"{}\"", file_hash.dbg_short(16));
            let location = format!("http://{}/{}", bucket, key);
            let xml = s3xml::complete_multipart_upload(&location, bucket, key, &etag);
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/xml")],
                xml,
            )
                .into_response()
        }
        Err(e) => s3xml::error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &e.to_string(),
        )
        .into_response(),
    }
}

/// AbortMultipartUpload: remove the multipart state and return 204.
/// Discards all buffered part data. If the upload_id is not found,
/// returns 404 `NoSuchUpload`.
async fn abort_multipart(
    ready: Arc<OnceLock<ServeState>>,
    upload_id: String,
) -> axum::response::Response {
    let Some(state) = ready.get() else {
        return s3xml::error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "NotReady",
            "index sync in progress",
        )
        .into_response();
    };
    let mut uploads = state.multipart_uploads.lock().await;
    if uploads.remove(&upload_id).is_some() {
        StatusCode::NO_CONTENT.into_response()
    } else {
        s3xml::error_response(StatusCode::NOT_FOUND, "NoSuchUpload", &upload_id).into_response()
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};

    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use chrono::TimeZone;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::blob::EncBlobReader;
    use crate::block::{BlockRef, ChunkMeta, FileRef, PlainIndex};
    use crate::catalog::BlobIndex;
    use crate::dek_provider::DekProvider;
    use crate::hash;
    use crate::hash::Hash;
    use crate::storage::{BackendKind, Local};
    use crate::tag::TagIndex;

    /// Build a test `DekProvider` holding a freshly generated KEK.
    /// Caller is responsible for leaking any tempdir backing the KEK
    /// if it needs to persist; this helper just generates an
    /// in-memory KEK and wraps it in `DekProvider::Local`.
    fn test_keys() -> DekProvider {
        let kek = crate::keys::kek::Kek::generate();
        DekProvider::Local {
            kek,
            kek_version: 0,
        }
    }

    /// Build a test `BackendKind::Local` backed by a leaked tempdir.
    /// The tempdir is leaked so the path survives for the test's
    /// lifetime; the OS cleans up temp files on process exit.
    fn test_backend() -> BackendKind {
        let tmp = tempfile::tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(tmp.path()));
        std::mem::forget(tmp);
        backend
    }

    /// Build a test `EncBlobReader` with a fresh KEK and an empty
    /// local backend. The blob reader is not exercised by read-only
    /// listing tests; it is only needed so `ServeState` is fully
    /// populated.
    fn test_blob_reader() -> EncBlobReader {
        EncBlobReader::new(test_keys(), test_backend())
    }

    fn test_state(paths: &[&str]) -> ServeState {
        let tmp = tempfile::tempdir().unwrap();
        let store = RedbStore::open(&tmp.path().join("test.redb")).unwrap();

        let mut plain = PlainIndex::new_empty();
        let dummy_chunk = ChunkMeta {
            hash: Hash::from("1e20aaaa"),
            size: 4096,
        };

        for (i, path) in paths.iter().enumerate() {
            let fileref = FileRef {
                chunkmetas: vec![dummy_chunk.clone()],
                paths: HashSet::from([PathBuf::from(path)]),
            };
            let file_hash = Hash::from(format!("1e20{:028x}", i).as_str());
            plain.files.insert(file_hash.clone(), fileref);
        }

        store
            .populate_from_indexes(&plain, &BlobIndex::default(), &TagIndex::new())
            .unwrap();

        // Leak the tempdir so the redb file survives for test.
        // The OS cleans up temp files on process exit.
        std::mem::forget(tmp);

        ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(test_blob_reader()),
            cfg: Config::default(),
            keys: test_keys(),
            backend: test_backend(),
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        }
    }

    /// Build a router with a ready (populated) state.
    fn test_router(state: ServeState) -> Router {
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        router_with_state(lock)
    }

    /// Build a router over an existing state slot, so a test can reach
    /// the same `ServeState` after the router has handled requests.
    fn router_with_state(lock: Arc<OnceLock<ServeState>>) -> Router {
        Router::new()
            .route("/_health", get(health_handler))
            .route("/", get(list_buckets_handler))
            .route("/{bucket}", get(list_objects_handler))
            .route(
                "/{bucket}/{*key}",
                get(get_object_handler)
                    .head(head_object_handler)
                    .put(put_object_handler)
                    .post(multipart_post_handler)
                    .delete(delete_object_handler),
            )
            .with_state(lock)
    }

    /// Build a `ServeState` whose `cfg.basedir` is `base` and whose redb
    /// is populated from `plain`, sharing `keys` and `backend`. Used by
    /// the flush tests, which need a local index directory separate from
    /// the backend's.
    fn state_for_flush(
        base: &std::path::Path,
        plain: &PlainIndex,
        keys: &DekProvider,
        backend: &BackendKind,
    ) -> ServeState {
        std::fs::create_dir_all(base.join(".blu")).unwrap();
        let store = RedbStore::open(&base.join(".blu/local.redb")).unwrap();
        store
            .populate_from_indexes(plain, &BlobIndex::new(), &TagIndex::new())
            .unwrap();

        let mut cfg = Config::default();
        cfg.set_basedir(base.to_path_buf());

        ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(EncBlobReader::new(keys.clone(), backend.clone())),
            cfg,
            keys: keys.clone(),
            backend: backend.clone(),
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        }
    }

    /// Decrypt the catalog currently published on `backend`, using a
    /// throwaway local directory so the caller's local indexes are left
    /// alone.
    async fn remote_catalog(
        backend: &BackendKind,
        keys: &DekProvider,
        scratch: std::path::PathBuf,
    ) -> (PlainIndex, BlobIndex, TagIndex) {
        let mut probe = Config::default();
        probe.set_basedir(scratch);
        probe.pull_indexes(backend).await.unwrap();
        (
            probe.load_plain_index_or_default(keys),
            probe.load_blob_index_or_default(keys),
            probe.load_tag_index_or_default(keys),
        )
    }

    /// Publish a catalog to `backend` from a scratch directory, standing
    /// in for a peer device that pushed while this daemon was running.
    async fn seed_remote_catalog(
        base: std::path::PathBuf,
        plain: &PlainIndex,
        keys: &DekProvider,
        backend: &BackendKind,
    ) {
        let mut cfg = Config::default();
        cfg.set_basedir(base);
        cfg.write_plain_index(plain, keys).unwrap();
        cfg.write_blob_index(&BlobIndex::new(), keys).unwrap();
        cfg.write_tag_index(&TagIndex::new(), keys).unwrap();
        cfg.push_indexes(backend).await.unwrap();
    }

    /// Build a router with an empty (not-yet-ready) state slot.
    fn not_ready_router() -> Router {
        let lock: Arc<OnceLock<ServeState>> = Arc::new(OnceLock::new());
        Router::new()
            .route("/_health", get(health_handler))
            .route("/", get(list_buckets_handler))
            .route("/{bucket}", get(list_objects_handler))
            .route(
                "/{bucket}/{*key}",
                get(get_object_handler)
                    .head(head_object_handler)
                    .put(put_object_handler)
                    .post(multipart_post_handler)
                    .delete(delete_object_handler),
            )
            .with_state(lock)
    }

    async fn body_string(body: Body) -> String {
        let bytes = body
            .collect()
            .await
            .expect("failed to read body")
            .to_bytes();
        String::from_utf8(bytes.to_vec()).expect("body is not UTF-8")
    }

    /// Read response body as raw bytes (for binary content tests).
    async fn body_bytes(body: Body) -> Vec<u8> {
        body.collect()
            .await
            .expect("failed to read body")
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn http_date_formats_rfc7231_imf_fixdate() {
        let dt = chrono::Utc
            .timestamp_opt(1718774400, 0)
            .unwrap()
            .naive_utc();
        assert_eq!(http_date(dt), "Wed, 19 Jun 2024 05:20:00 GMT");
    }

    #[test]
    fn http_date_emits_gmt_suffix() {
        let dt = chrono::Utc
            .timestamp_opt(1_600_000_000, 0)
            .unwrap()
            .naive_utc();
        let formatted = http_date(dt);
        assert_eq!(formatted, "Sun, 13 Sep 2020 12:26:40 GMT");
    }

    #[test]
    fn read_error_maps_object_archived_to_403_invalid_object_state() {
        let err = BluError::ObjectArchived {
            path: PathBuf::from("d/dd4/blob"),
            storage_class: Some("INTELLIGENT_TIERING".into()),
            access_tier: Some("DEEP_ARCHIVE_ACCESS".into()),
        };
        let (status, _headers, body) = read_error_response(&err);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("InvalidObjectState"));
        assert!(body.contains("archive tier"));
        assert!(body.contains("blu thaw"));
        assert!(body.contains("d/dd4/blob"));
    }

    #[test]
    fn read_error_maps_other_to_500_internal() {
        let err = BluError::Internal("boom".into());
        let (status, _headers, body) = read_error_response(&err);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.contains("InternalError"));
        assert!(body.contains("boom"));
    }

    /// Build a `ServeState` whose single file is three chunks, each in its
    /// own blob, so a test can tell which blob a preflight touched.
    async fn three_blob_state(path: &str) -> (ServeState, Vec<u8>) {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        let mut blob_idx = BlobIndex::new();
        let mut chunkmetas = Vec::new();
        let mut file_data = Vec::new();
        for i in 0..3u8 {
            let chunk: Vec<u8> = (0..1000u32)
                .map(|n| (n as u8).wrapping_add(i * 37))
                .collect();
            chunkmetas.push(ChunkMeta {
                hash: Hash::from(hash::multihash(&chunk).to_bytes()),
                size: chunk.len(),
            });
            let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
            blob_buf.add_chunk(&chunk, &mut blob_idx).await.unwrap();
            blob_buf.finalize(&mut blob_idx).await.unwrap();
            file_data.extend_from_slice(&chunk);
        }
        assert_eq!(blob_idx.count_blob_files(), 3);

        let fileref = FileRef {
            chunkmetas,
            paths: HashSet::from([PathBuf::from(path)]),
        };
        let file_hash = Hash::from(hash::multihash(b"three_blob_file").to_bytes());
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash, fileref);

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());
        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg: Config::default(),
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };
        std::mem::forget(tmp);
        (state, file_data)
    }

    /// Metadata probes the state's local backend has served so far.
    fn stat_calls(lock: &Arc<OnceLock<ServeState>>) -> u64 {
        match &lock.get().expect("state ready").backend {
            BackendKind::Local(local) => local.stat_calls(),
            _ => panic!("preflight tests expect a local backend"),
        }
    }

    async fn get_range(app: &Router, range: &str) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/three.bin")
                    .header("Range", range)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn get_full(app: &Router) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/three.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn range_get_preflights_only_blobs_it_reads() {
        let (state, original) = three_blob_state("three.bin").await;
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        // Inside blob 0: one HEAD, and a repeat GET is a cache hit.
        let response = get_range(&app, "bytes=0-99").await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(body_bytes(response.into_body()).await, &original[0..100]);
        assert_eq!(stat_calls(&lock), 1);

        let response = get_range(&app, "bytes=0-99").await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(stat_calls(&lock), 1, "a cached verdict must not re-probe");

        // Inside blob 2: the range never preflights blobs 0 or 1.
        let response = get_range(&app, "bytes=2000-2099").await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            body_bytes(response.into_body()).await,
            &original[2000..2100]
        );
        assert_eq!(stat_calls(&lock), 2);

        // Full GET adds only the middle blob, then is fully cached.
        let response = get_full(&app).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_bytes(response.into_body()).await, original);
        assert_eq!(stat_calls(&lock), 3);

        let response = get_full(&app).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_bytes(response.into_body()).await, original);
        assert_eq!(stat_calls(&lock), 3, "the full GET is fully cached");
    }

    #[tokio::test]
    async fn unsatisfiable_range_is_a_416_without_any_probe() {
        let (state, _) = three_blob_state("three.bin").await;
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        let response = get_range(&app, "bytes=9000-9100").await;
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("InvalidRange"));
        assert_eq!(
            stat_calls(&lock),
            0,
            "range parsing must happen before any preflight"
        );
    }

    /// Build a `ServeState` with real blob data. Writes `file_data`
    /// through `BlobBuffer` (chunking, encrypting, uploading to a
    /// local backend), then populates redb from the resulting
    /// indexes. The file is accessible at `path` in the virtual
    /// namespace.
    ///
    /// Returns the state and the original file data for assertions.
    async fn data_state(path: &str, file_data: &[u8]) -> (ServeState, Vec<u8>) {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        // Write file_data as a single chunk through BlobBuffer.
        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        blob_buf.add_chunk(file_data, &mut blob_idx).await.unwrap();
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        // Build a PlainIndex with a FileRef pointing at the chunk.
        let chunk_hash = crate::hash::multihash(file_data);
        let chunk_hash = Hash::from(chunk_hash.to_bytes());
        let chunk_meta = ChunkMeta {
            hash: chunk_hash.clone(),
            size: file_data.len(),
        };
        let fileref = FileRef {
            chunkmetas: vec![chunk_meta],
            paths: HashSet::from([PathBuf::from(path)]),
        };
        let file_hash = Hash::from(hash::multihash(b"file_hash_placeholder").to_bytes());
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash, fileref);

        // Populate redb from both indexes.
        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        // Build the blob reader with the same keys and backend; the
        // state fields take clones so the write path has its own
        // handles.
        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());

        // Point the local index directory at the tempdir so a flush in
        // a test never writes into the working tree.
        let mut cfg = Config::default();
        cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        // Leak the tempdir so the backend and redb files survive.
        std::mem::forget(tmp);

        (state, file_data.to_vec())
    }

    #[tokio::test]
    async fn list_buckets_returns_xml() {
        let state = test_state(&[]);
        let app = test_router(state);

        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/xml"
        );

        let body = body_string(response.into_body()).await;
        assert!(body.contains("ListAllMyBucketsResult"));
        assert!(body.contains("<Name>testvault</Name>"));
    }

    #[tokio::test]
    async fn list_objects_v2_basic() {
        let state = test_state(&["docs/readme.txt", "docs/api/intro.md", "photos/img.jpg"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("ListBucketResult"));
        assert!(body.contains("<Name>testvault</Name>"));
        assert!(body.contains("<KeyCount>3</KeyCount>"));
        assert!(body.contains("<Key>docs/api/intro.md</Key>"));
        assert!(body.contains("<Key>docs/readme.txt</Key>"));
        assert!(body.contains("<Key>photos/img.jpg</Key>"));
        assert!(body.contains("<IsTruncated>false</IsTruncated>"));
    }

    #[tokio::test]
    async fn list_objects_v2_with_prefix() {
        let state = test_state(&["docs/readme.txt", "docs/api/intro.md", "photos/img.jpg"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2&prefix=docs/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<Prefix>docs/</Prefix>"));
        assert!(body.contains("<KeyCount>2</KeyCount>"));
        assert!(body.contains("<Key>docs/api/intro.md</Key>"));
        assert!(body.contains("<Key>docs/readme.txt</Key>"));
        assert!(!body.contains("photos/img.jpg"));
    }

    #[tokio::test]
    async fn list_objects_v2_with_delimiter() {
        let state = test_state(&[
            "docs/readme.txt",
            "docs/api/intro.md",
            "photos/img.jpg",
            "readme.md",
        ]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2&delimiter=/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<Delimiter>/</Delimiter>"));
        assert!(body.contains("<Key>readme.md</Key>"));
        assert!(body.contains("<CommonPrefixes>"));
        assert!(body.contains("<Prefix>docs/</Prefix>"));
        assert!(body.contains("<Prefix>photos/</Prefix>"));
        assert!(body.contains("<KeyCount>3</KeyCount>"));
    }

    #[tokio::test]
    async fn list_objects_v2_pagination() {
        let state = test_state(&["a.txt", "b.txt", "c.txt"]);
        let app = test_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2&max-keys=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<IsTruncated>true</IsTruncated>"));
        assert!(body.contains("<KeyCount>1</KeyCount>"));
        assert!(body.contains("<Key>a.txt</Key>"));
        assert!(body.contains("<NextContinuationToken>"));

        let token_start =
            body.find("<NextContinuationToken>").unwrap() + "<NextContinuationToken>".len();
        let token_end = body[token_start..]
            .find("</NextContinuationToken>")
            .unwrap()
            + token_start;
        let token = &body[token_start..token_end];

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/testvault?list-type=2&max-keys=1&continuation-token={}",
                        urlencoding(token)
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<Key>b.txt</Key>"));
        assert!(body.contains("<IsTruncated>true</IsTruncated>"));
    }

    #[tokio::test]
    async fn list_objects_v2_empty_prefix_no_match() {
        let state = test_state(&["docs/readme.txt"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2&prefix=nonexistent/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<KeyCount>0</KeyCount>"));
        assert!(body.contains("<IsTruncated>false</IsTruncated>"));
        assert!(!body.contains("<Contents>"));
    }

    #[tokio::test]
    async fn list_objects_wrong_bucket_404() {
        let state = test_state(&["a.txt"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/wrongbucket?list-type=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchBucket"));
    }

    #[tokio::test]
    async fn list_objects_v1_not_implemented() {
        let state = test_state(&["a.txt"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NotImplemented"));
    }

    #[tokio::test]
    async fn list_objects_v2_max_keys_zero() {
        let state = test_state(&["a.txt", "b.txt"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2&max-keys=0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("<KeyCount>0</KeyCount>"));
        assert!(body.contains("<MaxKeys>0</MaxKeys>"));
        assert!(body.contains("<IsTruncated>true</IsTruncated>"));
        assert!(!body.contains("<Contents>"));
    }

    fn urlencoding(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '+' => out.push_str("%2B"),
                '/' => out.push_str("%2F"),
                '=' => out.push_str("%3D"),
                _ => out.push(c),
            }
        }
        out
    }

    #[tokio::test]
    async fn health_returns_503_when_not_ready() {
        let app = not_ready_router();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/_health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_string(response.into_body()).await;
        assert_eq!(body, "starting");
    }

    #[tokio::test]
    async fn list_buckets_returns_503_when_not_ready() {
        let app = not_ready_router();

        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NotReady"));
    }

    #[tokio::test]
    async fn list_objects_returns_503_when_not_ready() {
        let app = not_ready_router();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault?list-type=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NotReady"));
    }

    #[tokio::test]
    async fn health_returns_200_when_ready() {
        let state = test_state(&["a.txt"]);
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/_health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response.into_body()).await;
        assert!(body.starts_with("ok ("));
    }

    #[tokio::test]
    async fn get_object_returns_full_file() {
        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
        let (state, original) = data_state("report.pdf", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/report.pdf")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "1024"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/octet-stream"
        );
        assert!(response.headers().get(header::LAST_MODIFIED).is_some());
        assert!(response.headers().get(header::ETAG).is_some());

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, original);
    }

    #[tokio::test]
    async fn head_object_returns_metadata_no_body() {
        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let (state, _) = data_state("doc.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/testvault/doc.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "512"
        );
        // Last-Modified must be an RFC 7231 HTTP-date, not an
        // ISO-8601 timestamp. The test fixture uses index_updated_at
        // = 2024-06-19 05:20:00 UTC.
        assert_eq!(
            response.headers().get(header::LAST_MODIFIED).unwrap(),
            "Wed, 19 Jun 2024 05:20:00 GMT"
        );
        assert!(response.headers().get(header::ETAG).is_some());

        let body = body_bytes(response.into_body()).await;
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn get_object_with_range_closed() {
        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
        let (state, _) = data_state("data.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/data.bin")
                    .header("Range", "bytes=100-199")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "100"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 100-199/1024"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 100);
        assert_eq!(body, &file_data[100..200]);
    }

    #[tokio::test]
    async fn get_object_with_range_open_ended() {
        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
        let (state, _) = data_state("data.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/data.bin")
                    .header("Range", "bytes=900-")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 900-1023/1024"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 124);
        assert_eq!(body, &file_data[900..]);
    }

    #[tokio::test]
    async fn get_object_with_range_suffix() {
        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();
        let (state, _) = data_state("data.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/data.bin")
                    .header("Range", "bytes=-50")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 974-1023/1024"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 50);
        assert_eq!(body, &file_data[974..]);
    }

    /// Deterministic low-compressibility bytes, so a blob's chunk data spans
    /// several 64 KiB payload segments.
    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed | 1;
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// End-to-end serve range read over a multi-segment v4 blob. Build a
    /// file from several incompressible chunks (one blob, many segments),
    /// GET an early byte window, and assert the bytes are correct AND the
    /// backend served strictly fewer bytes than the whole blob. This proves
    /// the windowed-fetch win reaches the HTTP layer, not just the reader.
    #[tokio::test]
    async fn get_early_range_fetches_prefix_not_whole_blob() {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let local = Local::new(tmp.path().join("data"));
        let backend = BackendKind::Local(local.clone());

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        // Eight ~256 KiB incompressible chunks packed into one v4 blob.
        let chunk_len = 256 * 1024;
        let chunks: Vec<Vec<u8>> = (0..8)
            .map(|i| pseudo_random_bytes(0x5eed_0000 ^ i as u64, chunk_len))
            .collect();
        let file_data: Vec<u8> = chunks.iter().flatten().copied().collect();

        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        let mut chunkmetas = Vec::new();
        for c in &chunks {
            let hash = Hash::from(crate::hash::multihash(c).to_bytes());
            chunkmetas.push(ChunkMeta {
                hash,
                size: c.len(),
            });
            blob_buf.add_chunk(c, &mut blob_idx).await.unwrap();
        }
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        // Confirm a single multi-segment v4 blob was written.
        assert_eq!(blob_idx.count_blob_files(), 1);
        let blob_path = blob_idx
            .map
            .get(&chunkmetas[0].hash)
            .map(|loc| loc.blob_path().clone())
            .unwrap();
        let whole_blob_len = backend.read_data(&blob_path).await.unwrap().len() as u64;

        let fileref = FileRef {
            chunkmetas,
            paths: HashSet::from([PathBuf::from("video.bin")]),
        };
        let file_hash = Hash::from(hash::multihash(b"file_hash_placeholder").to_bytes());
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash, fileref);

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());
        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg: Config::default(),
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };
        std::mem::forget(tmp);
        let app = test_router(state);

        // GET an early window that lives entirely within the first
        // chunk, so only the front segment prefix must be fetched.
        let baseline = local.bytes_read();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/video.bin")
                    .header("Range", "bytes=0-999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, &file_data[0..1000], "early range bytes mismatch");

        let fetched = local.bytes_read() - baseline;
        assert!(
            fetched < whole_blob_len,
            "early range fetched {} bytes, expected strictly less than whole blob {}",
            fetched,
            whole_blob_len
        );
    }

    #[tokio::test]
    async fn get_object_range_beyond_eof_416() {
        let file_data: Vec<u8> = vec![0xAB; 100];
        let (state, _) = data_state("small.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/small.bin")
                    .header("Range", "bytes=200-300")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("InvalidRange"));
    }

    #[tokio::test]
    async fn get_object_nonexistent_key_404() {
        let file_data: Vec<u8> = vec![0x01, 0x02, 0x03];
        let (state, _) = data_state("exists.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/nope.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchKey"));
    }

    #[tokio::test]
    async fn head_object_nonexistent_key_404() {
        let file_data: Vec<u8> = vec![0x01, 0x02, 0x03];
        let (state, _) = data_state("exists.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/testvault/nope.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_object_wrong_bucket_404() {
        let file_data: Vec<u8> = vec![0x01, 0x02, 0x03];
        let (state, _) = data_state("file.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/wrongbucket/file.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchBucket"));
    }

    #[tokio::test]
    async fn get_object_returns_503_when_not_ready() {
        let app = not_ready_router();

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/anything.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NotReady"));
    }

    #[tokio::test]
    async fn get_object_range_start_at_zero() {
        let file_data: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let (state, _) = data_state("range.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/range.bin")
                    .header("Range", "bytes=0-9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 0-9/256"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 10);
        assert_eq!(body, &file_data[0..10]);
    }

    #[tokio::test]
    async fn get_object_range_clamps_end_past_eof() {
        let file_data: Vec<u8> = vec![0xAB; 100];
        let (state, _) = data_state("clamp.bin", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/clamp.bin")
                    .header("Range", "bytes=50-999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // S3 clamps end to EOF rather than returning 416
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 50-99/100"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 50);
        assert_eq!(body, &file_data[50..]);
    }

    /// Build a `ServeState` with real blob data and proper BlockRef
    /// entries in redb. Unlike `data_state`, this populates
    /// `plain.blocks` so the delete cascade can find and decrement
    /// BlockRef references.
    ///
    /// Writes `file_data` as a single chunk through `BlobBuffer`, then
    /// builds a PlainIndex with a FileRef and a BlockRef pointing at
    /// the chunk. The file is accessible at `path` in the virtual
    /// namespace.
    ///
    /// Returns the state, the original file data, and the blob path
    /// (so tests can assert on backend deletion).
    async fn data_state_with_blocks(
        path: &str,
        file_data: &[u8],
    ) -> (ServeState, Vec<u8>, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        // Write file_data as a single chunk through BlobBuffer.
        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        blob_buf.add_chunk(file_data, &mut blob_idx).await.unwrap();
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        // Extract the blob path from the blob index.
        let chunk_hash = crate::hash::multihash(file_data);
        let chunk_hash = Hash::from(chunk_hash.to_bytes());
        let blob_path = blob_idx
            .map
            .get(&chunk_hash)
            .map(|loc| loc.blob_path().clone())
            .unwrap();

        // Build a PlainIndex with FileRef and BlockRef.
        let chunk_meta = ChunkMeta {
            hash: chunk_hash.clone(),
            size: file_data.len(),
        };
        let fileref = FileRef {
            chunkmetas: vec![chunk_meta],
            paths: HashSet::from([PathBuf::from(path)]),
        };
        let file_hash = Hash::from(hash::multihash(b"file_hash_placeholder").to_bytes());

        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash.clone(),
            Position {
                offset: blob_idx.map.get(&chunk_hash).unwrap().payload_offset as usize,
                size: blob_idx.map.get(&chunk_hash).unwrap().raw_len as usize,
            },
        );

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash.clone(), fileref);
        plain.blocks.insert(chunk_hash, blockref);

        // Populate redb from both indexes.
        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());

        // Point the local index directory at the tempdir so a flush in
        // a test never writes into the working tree.
        let mut cfg = Config::default();
        cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        // Leak the tempdir so the backend and redb files survive.
        std::mem::forget(tmp);

        (state, file_data.to_vec(), blob_path)
    }

    /// Build a `ServeState` with two files that share a single chunk
    /// (same content, different paths). Both files reference the same
    /// blob, so deleting one file must NOT delete the blob.
    ///
    /// Returns the state and the blob path.
    async fn shared_chunk_state(
        path1: &str,
        path2: &str,
        file_data: &[u8],
    ) -> (ServeState, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        // Write file_data as a single chunk through BlobBuffer.
        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        blob_buf.add_chunk(file_data, &mut blob_idx).await.unwrap();
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        let chunk_hash = crate::hash::multihash(file_data);
        let chunk_hash = Hash::from(chunk_hash.to_bytes());
        let blob_path = blob_idx
            .map
            .get(&chunk_hash)
            .map(|loc| loc.blob_path().clone())
            .unwrap();
        let position = Position {
            offset: blob_idx.map.get(&chunk_hash).unwrap().payload_offset as usize,
            size: blob_idx.map.get(&chunk_hash).unwrap().raw_len as usize,
        };

        // Two distinct file hashes, both referencing the same chunk.
        let file_hash_1 = Hash::from(hash::multihash(b"file_hash_1").to_bytes());
        let file_hash_2 = Hash::from(hash::multihash(b"file_hash_2").to_bytes());

        let chunk_meta = ChunkMeta {
            hash: chunk_hash.clone(),
            size: file_data.len(),
        };
        let fileref_1 = FileRef {
            chunkmetas: vec![chunk_meta.clone()],
            paths: HashSet::from([PathBuf::from(path1)]),
        };
        let fileref_2 = FileRef {
            chunkmetas: vec![chunk_meta],
            paths: HashSet::from([PathBuf::from(path2)]),
        };

        let mut blockref = BlockRef::new();
        blockref
            .references
            .insert(file_hash_1.clone(), position.clone());
        blockref.references.insert(file_hash_2.clone(), position);

        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash_1, fileref_1);
        plain.files.insert(file_hash_2, fileref_2);
        plain.blocks.insert(chunk_hash, blockref);

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());

        // Point the local index directory at the tempdir so a flush in
        // a test never writes into the working tree.
        let mut cfg = Config::default();
        cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        std::mem::forget(tmp);

        (state, blob_path)
    }

    #[tokio::test]
    async fn delete_object_returns_204() {
        let file_data: Vec<u8> = (0..256u32).map(|i| i as u8).collect();
        let (state, _) = data_state("delme.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/delme.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let body = body_bytes(response.into_body()).await;
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn delete_object_then_get_404() {
        let file_data: Vec<u8> = vec![0x01, 0x02, 0x03, 0x04];
        let (state, _) = data_state("temp.txt", &file_data).await;
        let app = test_router(state);

        // DELETE the file.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/temp.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // GET returns 404.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/temp.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchKey"));

        // HEAD returns 404.
        let response = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/testvault/temp.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_object_nonexistent_404() {
        let file_data: Vec<u8> = vec![0x01];
        let (state, _) = data_state("exists.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/nope.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchKey"));
    }

    #[tokio::test]
    async fn delete_object_wrong_bucket_404() {
        let file_data: Vec<u8> = vec![0x01];
        let (state, _) = data_state("exists.txt", &file_data).await;
        let app = test_router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/wrongbucket/exists.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NoSuchBucket"));
    }

    #[tokio::test]
    async fn delete_object_returns_503_when_not_ready() {
        let app = not_ready_router();

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/anything.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_string(response.into_body()).await;
        assert!(body.contains("NotReady"));
    }

    /// A DELETE retires the dead blob but does not touch the backend
    /// until the catalog that no longer references it is published. The
    /// flush then deletes it, clears the queue, and does not resurrect
    /// the chunk in either catalog.
    #[tokio::test]
    async fn delete_object_defers_blob_delete_until_after_flush() {
        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let (state, _, blob_path) = data_state_with_blocks("unique.bin", &file_data).await;

        // The blob should exist before deletion.
        assert!(
            state.backend.exists(&blob_path).await.unwrap(),
            "blob should exist before delete"
        );

        let backend = state.backend.clone();
        let keys = state.keys.clone();
        let scratch = state.cfg.basedir().join("probe");
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/unique.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let state = lock.get().expect("state stays ready");

        // Before the flush the ciphertext must still be on the backend:
        // the published catalog still references it, and another device
        // may still need it.
        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "blob must survive until the catalog publish"
        );
        assert_eq!(
            state.redb.list_pending_delete_blobs().unwrap(),
            vec![blob_path.clone()],
            "dead blob must be queued for post-flush deletion"
        );
        assert!(
            state
                .redb
                .list_retired_blobs()
                .unwrap()
                .contains(&blob_path),
            "dead blob must be retired in the local store"
        );

        flush_indexes(state).await.unwrap();

        // After the publish the ciphertext is gone, the queue is empty,
        // and nothing resurrected the chunk.
        assert!(
            !backend.exists(&blob_path).await.unwrap(),
            "retired blob must be gone from the backend after the flush"
        );
        assert!(
            state.redb.list_pending_delete_blobs().unwrap().is_empty(),
            "the post-flush delete queue must be drained"
        );
        let (_, local_blob, _) = state.redb.dump_to_indexes().unwrap();
        assert!(
            !local_blob
                .map
                .values()
                .any(|loc| loc.blob_path() == &blob_path),
            "local catalog must not resurrect a chunk in the retired blob"
        );
        assert!(local_blob.retired_blobs.contains(&blob_path));

        let (_, remote_blob, _) = remote_catalog(&backend, &keys, scratch).await;
        assert!(
            !remote_blob
                .map
                .values()
                .any(|loc| loc.blob_path() == &blob_path),
            "remote catalog must not resurrect a chunk in the retired blob"
        );
        assert!(remote_blob.retired_blobs.contains(&blob_path));
    }

    /// A PUT overwrite retires the old blob but leaves its ciphertext in
    /// place until the flush publishes the new catalog.
    #[tokio::test]
    async fn put_object_overwrite_defers_old_blob_delete_until_after_flush() {
        let original_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let (state, _, blob_path) = data_state_with_blocks("overwrite.bin", &original_data).await;

        // The blob should exist before overwrite.
        assert!(
            state.backend.exists(&blob_path).await.unwrap(),
            "blob should exist before overwrite"
        );

        let backend = state.backend.clone();
        let keys = state.keys.clone();
        let scratch = state.cfg.basedir().join("probe");
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        // PUT different content to the same path.
        let new_data: Vec<u8> = vec![0xFF; 300];
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/overwrite.bin")
                    .body(Body::from(new_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // GET returns the new content.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/overwrite.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, new_data);

        let state = lock.get().expect("state stays ready");
        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "old blob must survive until the catalog publish"
        );
        assert_eq!(
            state.redb.list_pending_delete_blobs().unwrap(),
            vec![blob_path.clone()],
            "old blob must be queued for post-flush deletion"
        );

        flush_indexes(state).await.unwrap();

        assert!(
            !backend.exists(&blob_path).await.unwrap(),
            "old blob should be gone after the flush"
        );
        assert!(state.redb.list_pending_delete_blobs().unwrap().is_empty());
        let (_, local_blob, _) = state.redb.dump_to_indexes().unwrap();
        assert!(
            !local_blob
                .map
                .values()
                .any(|loc| loc.blob_path() == &blob_path),
            "local catalog must not resurrect a chunk in the overwritten blob"
        );

        let (remote_plain, remote_blob, _) = remote_catalog(&backend, &keys, scratch).await;
        assert!(
            !remote_blob
                .map
                .values()
                .any(|loc| loc.blob_path() == &blob_path),
            "remote catalog must not resurrect a chunk in the overwritten blob"
        );
        assert!(remote_blob.retired_blobs.contains(&blob_path));
        assert!(remote_plain
            .files_map_ref()
            .values()
            .any(|fr| fr.paths.contains(std::path::Path::new("overwrite.bin"))));
    }

    #[tokio::test]
    async fn delete_object_preserves_shared_blob() {
        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let (state, blob_path) = shared_chunk_state("file_a.bin", "file_b.bin", &file_data).await;

        // The blob should exist before deletion.
        assert!(
            state.backend.exists(&blob_path).await.unwrap(),
            "blob should exist before delete"
        );

        let backend = state.backend.clone();
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        // Delete file_a.bin.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/file_a.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // file_b.bin should still be accessible.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/file_b.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // The blob should still exist because file_b.bin still
        // references the shared chunk, and it must not be queued for
        // deletion either.
        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "blob should still exist after deleting one of two sharing files"
        );
        let state = lock.get().expect("state stays ready");
        assert!(
            state.redb.list_pending_delete_blobs().unwrap().is_empty(),
            "a still-referenced blob must not be queued for deletion"
        );

        // Now delete file_b.bin too.
        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/file_b.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The blob is retired, but its ciphertext survives until the
        // catalog publish.
        let state = lock.get().expect("state stays ready");
        assert_eq!(
            state.redb.list_pending_delete_blobs().unwrap(),
            vec![blob_path.clone()]
        );
        assert!(backend.exists(&blob_path).await.unwrap());

        flush_indexes(state).await.unwrap();

        // Now the blob should be gone, as no files reference it.
        assert!(
            !backend.exists(&blob_path).await.unwrap(),
            "blob should be gone after deleting both sharing files and flushing"
        );
        assert!(state.redb.list_pending_delete_blobs().unwrap().is_empty());
    }

    /// Overwriting a path with byte-identical content must be a true
    /// no-op: the ETag is unchanged, the existing blob survives
    /// untouched on the backend (not deleted-and-reuploaded), and the
    /// blob_index set is unchanged. This is the regression guard for
    /// the Stage 3 fix; the pre-fix ordering ran the delete cascade
    /// before the new commit, so an identical overwrite would remove
    /// the blob_index entry, delete the blob file, then re-add the
    /// entry and re-upload a fresh blob at the same content-addressed
    /// path, leaving the blob file with a new mtime.
    #[tokio::test]
    async fn put_object_overwrite_identical_is_noop() {
        let state = empty_state();
        let redb = state.redb.clone();
        let backend = state.backend.clone();
        let datadir = match &state.backend {
            BackendKind::Local(l) => l.datadir().to_path_buf(),
            BackendKind::AmazonS3(_) => unreachable!("test uses a local backend"),
        };
        let app = test_router(state);

        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();

        // First PUT writes the object and its blob.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/same.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let etag_first = response
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Snapshot the blob set and the on-disk blob mtime before the
        // identical overwrite.
        let (_, blob_idx_before, _) = redb.dump_to_indexes().unwrap();
        let blob_paths_before: HashSet<PathBuf> = blob_idx_before
            .map
            .values()
            .map(|l| l.blob_path().clone())
            .collect();
        assert_eq!(blob_paths_before.len(), 1);
        let blob_path = blob_paths_before.iter().next().unwrap().clone();
        let full_blob_path = datadir.join(&blob_path);
        let mtime_before = std::fs::metadata(&full_blob_path)
            .unwrap()
            .modified()
            .unwrap();

        // Second PUT with identical content.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/same.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let etag_second = response
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // ETag is unchanged (identical content hashes to the same file).
        assert_eq!(
            etag_first, etag_second,
            "ETag must not change on identical overwrite"
        );
        // The expected ETag is the multihash of the content.
        let expected_file_hash = Hash::from(hash::multihash(&file_data).to_bytes());
        assert_eq!(
            etag_second,
            format!("\"{}\"", expected_file_hash.dbg_short(16))
        );

        // The blob file on the backend was NOT deleted-and-recreated:
        // its modification time is unchanged.
        let mtime_after = std::fs::metadata(&full_blob_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_before, mtime_after,
            "blob must not be deleted-and-reuploaded on identical overwrite"
        );
        assert!(backend.exists(&blob_path).await.unwrap());

        // The blob_index set is unchanged.
        let (_, blob_idx_after, _) = redb.dump_to_indexes().unwrap();
        let blob_paths_after: HashSet<PathBuf> = blob_idx_after
            .map
            .values()
            .map(|l| l.blob_path().clone())
            .collect();
        assert_eq!(blob_paths_before, blob_paths_after);

        // GET returns the identical content.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/same.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, file_data);
    }

    /// Overwriting one of two paths that share a blob must not delete
    /// the shared blob: the other path still references it. This is
    /// the overwrite analogue of `delete_object_preserves_shared_blob`
    /// and guards the Stage 3 old-vs-new blob-set logic: after the new
    /// content commits, the old FileRef is unlinked and only blobs left
    /// unreferenced by *any* surviving path are reclaimed.
    #[tokio::test]
    async fn put_object_overwrite_preserves_shared_blob() {
        let shared_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();
        let (state, blob_path) = shared_chunk_state("file_a.bin", "file_b.bin", &shared_data).await;

        let backend = state.backend.clone();
        let app = test_router(state);

        // The shared blob exists before overwrite.
        assert!(backend.exists(&blob_path).await.unwrap());

        // Overwrite file_a.bin with distinct content.
        let new_data: Vec<u8> = vec![0xAA; 300];
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/file_a.bin")
                    .body(Body::from(new_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // file_b.bin still resolves to the original shared content.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/file_b.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(
            body, shared_data,
            "file_b.bin must still resolve after overwriting file_a.bin"
        );

        // The shared blob survives because file_b.bin still references it.
        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "shared blob must survive overwriting one of two referencing paths"
        );

        // file_a.bin now returns the new content.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/file_a.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, new_data);
    }

    /// Stage 5f.6: After a write, calling `flush_indexes` directly
    /// (skipping the debounce timer for determinism) must produce
    /// the three encrypted index files in `cfg.idxdir()` and push
    /// them to the backend so a subsequent `sync_from_backend` can
    /// recover them.
    #[tokio::test]
    async fn flush_indexes_writes_local_files_and_pushes_to_backend() {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };

        // Write one chunk through BlobBuffer so redb has something to dump.
        let file_data = b"flush me to disk and backend\n".to_vec();
        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        blob_buf.add_chunk(&file_data, &mut blob_idx).await.unwrap();
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        let chunk_hash = crate::hash::multihash(&file_data);
        let chunk_hash = Hash::from(chunk_hash.to_bytes());
        let chunk_meta = ChunkMeta {
            hash: chunk_hash,
            size: file_data.len(),
        };
        let fileref = FileRef {
            chunkmetas: vec![chunk_meta],
            paths: HashSet::from([PathBuf::from("flush.bin")]),
        };
        let file_hash = Hash::from(hash::multihash(b"flush_file_hash").to_bytes());
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(file_hash, fileref);

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(&plain, &blob_idx, &TagIndex::new())
            .unwrap();

        // Build a Config whose basedir is the tempdir so idxdir()
        // resolves to tmp/.blu/indexes/ and does not pollute the
        // repo working directory.
        let mut cfg = Config::default();
        cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(EncBlobReader::new(keys.clone(), backend.clone())),
            cfg,
            keys: keys.clone(),
            backend: backend.clone(),
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        // Run the flush inline. No debounce timer wait.
        flush_indexes(&state).await.unwrap();

        // All three index files must exist in the local idxdir.
        let idxdir = state.cfg.idxdir();
        let plain_path = idxdir.join("index.dat");
        let blob_path = idxdir.join("blob_index.dat");
        let tag_path = idxdir.join("tags.dat");
        assert!(plain_path.exists(), "plain index not written");
        assert!(blob_path.exists(), "blob index not written");
        assert!(tag_path.exists(), "tag index not written");

        // Each local file must be non-empty (encrypted CBOR).
        let plain_bytes = std::fs::read(&plain_path).unwrap();
        assert!(!plain_bytes.is_empty(), "plain index empty");
        let blob_bytes = std::fs::read(&blob_path).unwrap();
        assert!(!blob_bytes.is_empty(), "blob index empty");
        let tag_bytes = std::fs::read(&tag_path).unwrap();
        assert!(!tag_bytes.is_empty(), "tag index empty");

        // The push must have uploaded the same bytes to the backend
        // at the `indexes/` prefix. Verify via read_from_path.
        let remote_plain = state
            .backend
            .read_from_path(&std::path::Path::new("indexes").join("index.dat"))
            .await
            .unwrap();
        assert_eq!(remote_plain, plain_bytes, "pushed plain index mismatch");
        let remote_blob = state
            .backend
            .read_from_path(&std::path::Path::new("indexes").join("blob_index.dat"))
            .await
            .unwrap();
        assert_eq!(remote_blob, blob_bytes, "pushed blob index mismatch");
        let remote_tag = state
            .backend
            .read_from_path(&std::path::Path::new("indexes").join("tags.dat"))
            .await
            .unwrap();
        assert_eq!(remote_tag, tag_bytes, "pushed tag index mismatch");
    }

    /// Stage 5f.5a: End-to-end multipart upload. CreateMultipartUpload
    /// -> UploadPart x3 -> CompleteMultipartUpload, then GET the
    /// object and verify byte-for-byte equality with the
    /// concatenation of all parts.
    #[tokio::test]
    async fn multipart_upload_round_trip() {
        // Use an empty state so the multipart upload is the only
        // write. Build the state from scratch so the same backend
        // wires into both `state.backend` and `state.blob_reader`.
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };
        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(
                &PlainIndex::new_empty(),
                &BlobIndex::new(),
                &TagIndex::new(),
            )
            .unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg: Config::default(),
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };
        std::mem::forget(tmp);
        let app = test_router(state);

        // Step 1: CreateMultipartUpload via POST with `?uploads`.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/testvault/multipart.bin?uploads")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let xml = body_string(response.into_body()).await;
        assert!(xml.contains("InitiateMultipartUploadResult"), "got: {xml}");
        // Extract the UploadId from the XML.
        let upload_id = extract_xml_value(&xml, "UploadId").expect("UploadId not found in XML");
        assert!(!upload_id.is_empty());

        // Step 2: UploadPart x3 via PUT with `?partNumber=N&uploadId=X`.
        let parts: [Vec<u8>; 3] = [
            b"hello ".to_vec(),
            b"brave new ".to_vec(),
            b"world\n".to_vec(),
        ];
        for (i, part) in parts.iter().enumerate() {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!(
                            "/testvault/multipart.bin?partNumber={}&uploadId={}",
                            i + 1,
                            upload_id
                        ))
                        .body(Body::from(part.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "part {} failed", i + 1);
            assert!(response.headers().get(header::ETAG).is_some());
        }

        // Step 3: CompleteMultipartUpload via POST with `?uploadId=X`.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/testvault/multipart.bin?uploadId={}", upload_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let xml = body_string(response.into_body()).await;
        assert!(xml.contains("CompleteMultipartUploadResult"), "got: {xml}");
        assert!(xml.contains("<Bucket>testvault</Bucket>"));
        assert!(xml.contains("<Key>multipart.bin</Key>"));

        // Step 4: GET the object and verify the concatenation.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/multipart.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        let mut expected = Vec::new();
        for part in &parts {
            expected.extend_from_slice(part);
        }
        assert_eq!(body, expected, "multipart round-trip mismatch");
    }

    /// Stage 5f.5b: AbortMultipartUpload cleans up state. After
    /// abort, a subsequent UploadPart for the same upload_id returns
    /// 404 NoSuchUpload. The uploads map is empty after abort.
    #[tokio::test]
    async fn multipart_abort_cleans_up_state() {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));
        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };
        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());
        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(
                &PlainIndex::new_empty(),
                &BlobIndex::new(),
                &TagIndex::new(),
            )
            .unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg: Config::default(),
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };
        std::mem::forget(tmp);

        let app = test_router(state);

        // CreateMultipartUpload to get an upload_id.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/testvault/abort.bin?uploads")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let xml = body_string(response.into_body()).await;
        let upload_id = extract_xml_value(&xml, "UploadId").expect("UploadId not found in XML");

        // AbortMultipartUpload via DELETE with `?uploadId=X`.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/testvault/abort.bin?uploadId={}", upload_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // UploadPart with the aborted upload_id should now 404.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!(
                        "/testvault/abort.bin?partNumber=1&uploadId={}",
                        upload_id
                    ))
                    .body(Body::from(b"test".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let xml = body_string(response.into_body()).await;
        assert!(xml.contains("NoSuchUpload"), "got: {xml}");
    }

    /// Deterministic pseudo-random bytes for chunking fixtures.
    fn deterministic_bytes(len: usize) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"blu serve fastcdc fixture");
        let mut out = vec![0u8; len];
        hasher.finalize_xof().fill(&mut out);
        out
    }

    /// Build a `ServeState` backed by an empty redb and a fresh local
    /// backend. The tempdir is leaked so the redb file and backend
    /// files survive for the test's lifetime. Returns the state and
    /// the tempdir path (so the flush test can set `cfg.basedir` to
    /// it).
    fn empty_state() -> ServeState {
        let tmp = tempfile::tempdir().unwrap();
        let redb_path = tmp.path().join("test.redb");
        let backend = BackendKind::Local(Local::new(tmp.path().join("data")));

        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };
        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());

        let store = RedbStore::open(&redb_path).unwrap();
        store
            .populate_from_indexes(
                &PlainIndex::new_empty(),
                &BlobIndex::new(),
                &TagIndex::new(),
            )
            .unwrap();

        // Point the local index directory at the tempdir so a flush in
        // a test never writes into the working tree.
        let mut cfg = Config::default();
        cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let state = ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        std::mem::forget(tmp);
        state
    }

    /// Build a `ServeState` with `cfg.basedir` set to a fresh tempdir
    /// (leaked) so `idxdir()` resolves inside the temp tree. Used by
    /// the flush test, which needs to assert on local index files
    /// without polluting the repo working directory.
    fn empty_state_with_basedir() -> ServeState {
        let mut state = empty_state();
        let tmp = tempfile::tempdir().unwrap();
        state.cfg.set_basedir(tmp.path().to_path_buf());
        std::fs::create_dir_all(state.cfg.idxdir()).unwrap();
        std::mem::forget(tmp);
        state
    }

    /// Stage 5f.1: PutObject then GetObject round-trip from a fresh
    /// (empty) redb. PUT a file via the router, GET it back, assert
    /// byte-for-byte equality. Verify redb now has path, file, blob,
    /// and block entries.
    #[tokio::test]
    async fn put_object_round_trip_from_empty() {
        let state = empty_state();
        let app = test_router(state);

        let file_data: Vec<u8> = (0..1024u32).map(|i| (i % 256) as u8).collect();

        // PUT the file.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/data.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::ETAG).is_some());

        // GET it back.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/data.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, file_data, "round-trip data mismatch");

        // HEAD should also succeed and report the right content-length.
        let response = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/testvault/data.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "1024"
        );
    }

    /// Stage 5f.1 (assertion): After a PUT via the router, redb must
    /// contain path, file, blob, and block entries. This is a
    /// standalone test so the assertion runs even if the round-trip
    /// test above does not check counts.
    #[tokio::test]
    async fn put_object_populates_redb_tables() {
        let state = empty_state();
        let redb = state.redb.clone();
        let app = test_router(state);

        let file_data: Vec<u8> = vec![0xAB; 300];

        // Before PUT, all tables are empty.
        assert_eq!(redb.path_count().unwrap(), 0);
        assert_eq!(redb.file_count().unwrap(), 0);
        assert_eq!(redb.blob_count().unwrap(), 0);
        assert_eq!(redb.block_count().unwrap(), 0);

        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/blob.bin")
                    .body(Body::from(file_data))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // After PUT, all four tables have exactly one entry.
        assert_eq!(redb.path_count().unwrap(), 1);
        assert_eq!(redb.file_count().unwrap(), 1);
        assert_eq!(redb.blob_count().unwrap(), 1);
        assert_eq!(redb.block_count().unwrap(), 1);

        // The path resolves to a file_hash.
        assert!(redb.get_file_hash_by_path("blob.bin").unwrap().is_some());
    }

    /// Stage 5f.3: Dedup via the router. PUT the same content to two
    /// different paths. The second PUT must not create a new blob
    /// (blob_count stays at 1) because the chunk is already in the
    /// blob index. Both paths must GET back the same bytes and resolve
    /// to the same file_hash.
    #[tokio::test]
    async fn put_object_dedup_same_content_two_paths() {
        let state = empty_state();
        let redb = state.redb.clone();
        let app = test_router(state);

        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();

        // PUT the first copy.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/original.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let blob_count_after_first = redb.blob_count().unwrap();
        assert_eq!(blob_count_after_first, 1);

        // PUT the same content to a second path.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/duplicate.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // blob_count must not increase: the chunk is deduped.
        let blob_count_after_second = redb.blob_count().unwrap();
        assert_eq!(
            blob_count_after_second, blob_count_after_first,
            "blob count must not increase on dedup PUT"
        );

        // Both paths resolve to the same file_hash (same content =
        // same multihash).
        let hash_a = redb.get_file_hash_by_path("original.bin").unwrap().unwrap();
        let hash_b = redb
            .get_file_hash_by_path("duplicate.bin")
            .unwrap()
            .unwrap();
        assert_eq!(hash_a, hash_b, "both paths must resolve to same file hash");

        // Both GETs return identical bytes.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/original.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body_a = body_bytes(response.into_body()).await;

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/duplicate.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body_b = body_bytes(response.into_body()).await;

        assert_eq!(body_a, body_b, "both GETs must return identical bytes");
        assert_eq!(body_a, file_data, "GET must match original data");
    }

    /// Two paths with identical content (same file_hash) share a
    /// single FileRef. Deleting one path must NOT delete the FileRef,
    /// the blob, or the other path's ability to GET the content.
    /// Deleting the second (last) path must then cascade and drop the
    /// blob from the backend.
    #[tokio::test]
    async fn delete_dedup_path_preserves_other_path_then_last_drops_blob() {
        let state = empty_state();
        let redb = state.redb.clone();
        let backend = state.backend.clone();
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        let file_data: Vec<u8> = (0..512u32).map(|i| (i % 256) as u8).collect();

        // PUT the same content to two paths.
        for path in &["/testvault/original.bin", "/testvault/duplicate.bin"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(*path)
                        .body(Body::from(file_data.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }

        // Both paths resolve to the same file_hash.
        let hash_a = redb.get_file_hash_by_path("original.bin").unwrap().unwrap();
        let hash_b = redb
            .get_file_hash_by_path("duplicate.bin")
            .unwrap()
            .unwrap();
        assert_eq!(hash_a, hash_b, "both paths must share one file hash");

        // The FileRef must have two paths.
        let fileref = redb.get_fileref(&hash_a).unwrap().unwrap();
        assert_eq!(
            fileref.paths.len(),
            2,
            "FileRef must have two paths before delete"
        );

        // Delete one path.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/original.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The deleted path is gone.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/original.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // The surviving path still resolves and returns correct data.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/duplicate.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, file_data, "surviving path must return correct data");

        // The FileRef must still exist with one path.
        let surviving_ref = redb.get_fileref(&hash_a).unwrap().unwrap();
        assert_eq!(
            surviving_ref.paths.len(),
            1,
            "FileRef must have one path after deleting one of two"
        );

        // The blob location must still exist.
        assert!(
            redb.blob_count().unwrap() > 0,
            "blob index must not be empty after deleting one of two paths"
        );

        // Delete the last path.
        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/duplicate.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        // The FileRef is now gone.
        assert!(
            redb.get_fileref(&hash_a).unwrap().is_none(),
            "FileRef must be gone after deleting last path"
        );

        // The blob index is now empty (cascade deleted the chunk).
        assert_eq!(
            redb.blob_count().unwrap(),
            0,
            "blob index must be empty after deleting last path"
        );

        // The ciphertext is still on the backend until the publish.
        let state = lock.get().expect("state stays ready");
        let pending = state.redb.list_pending_delete_blobs().unwrap();
        assert_eq!(pending.len(), 1, "the dead blob must be queued");

        flush_indexes(state).await.unwrap();

        assert!(
            !backend.exists(&pending[0]).await.unwrap(),
            "the dead blob must be gone from the backend after the flush"
        );
        assert!(state.redb.list_pending_delete_blobs().unwrap().is_empty());
    }

    /// Stage 5f.6 (full): Flush after a router-driven PUT. PUT a file
    /// via the router, then call `flush_indexes` directly (skipping
    /// the debounce timer for determinism). Verify the three encrypted
    /// index files appear in `cfg.idxdir()` and are pushed to the
    /// backend via `read_from_path`.
    #[tokio::test]
    async fn flush_after_put_object() {
        let state = empty_state_with_basedir();
        let redb = state.redb.clone();
        let backend = state.backend.clone();
        let cfg_idxdir = state.cfg.idxdir();
        let app = test_router(state);

        let file_data: Vec<u8> = b"flush after put\n".to_vec();

        // PUT via the router so the full write path runs.
        let response = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/flushme.bin")
                    .body(Body::from(file_data))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(redb.path_count().unwrap(), 1);

        // The state was consumed by the router. Reconstruct a minimal
        // state for the flush call. We need the same redb, cfg, keys,
        // and backend. Recover them from the clones we kept and the
        // OnceLock that the router still holds. Since test_router
        // moves the state into an Arc<OnceLock>, we cannot get it
        // back. Instead, build a fresh state sharing the same redb,
        // keys, backend, and cfg.
        let kek = crate::keys::kek::Kek::generate();
        let keys = DekProvider::Local {
            kek,
            kek_version: 0,
        };
        let blob_reader = EncBlobReader::new(keys.clone(), backend.clone());
        let mut cfg = Config::default();
        cfg.set_basedir(cfg_idxdir.parent().unwrap().parent().unwrap().to_path_buf());

        let flush_state = ServeState {
            redb,
            bucket_name: "testvault".to_string(),
            index_updated_at: chrono::Utc
                .timestamp_opt(1718774400, 0)
                .unwrap()
                .naive_utc(),
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend: backend.clone(),
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        };

        // Run the flush inline.
        flush_indexes(&flush_state).await.unwrap();

        // All three index files must exist in the local idxdir.
        let plain_path = cfg_idxdir.join("index.dat");
        let blob_path = cfg_idxdir.join("blob_index.dat");
        let tag_path = cfg_idxdir.join("tags.dat");
        assert!(plain_path.exists(), "plain index not written");
        assert!(blob_path.exists(), "blob index not written");
        assert!(tag_path.exists(), "tag index not written");

        // Each local file must be non-empty (encrypted CBOR).
        let plain_bytes = std::fs::read(&plain_path).unwrap();
        assert!(!plain_bytes.is_empty(), "plain index empty");
        let blob_bytes = std::fs::read(&blob_path).unwrap();
        assert!(!blob_bytes.is_empty(), "blob index empty");
        let tag_bytes = std::fs::read(&tag_path).unwrap();
        assert!(!tag_bytes.is_empty(), "tag index empty");

        // The push must have uploaded the same bytes to the backend
        // at the `indexes/` prefix.
        let remote_plain = backend
            .read_from_path(&std::path::Path::new("indexes").join("index.dat"))
            .await
            .unwrap();
        assert_eq!(remote_plain, plain_bytes, "pushed plain index mismatch");

        let remote_blob = backend
            .read_from_path(&std::path::Path::new("indexes").join("blob_index.dat"))
            .await
            .unwrap();
        assert_eq!(remote_blob, blob_bytes, "pushed blob index mismatch");

        let remote_tag = backend
            .read_from_path(&std::path::Path::new("indexes").join("tags.dat"))
            .await
            .unwrap();
        assert_eq!(remote_tag, tag_bytes, "pushed tag index mismatch");
    }

    /// Edge case: PUT an empty body (zero-byte object), then GET it
    /// back. S3 accepts zero-byte objects. `chunk_bytes` returns an
    /// empty Vec for empty input, so `put_object_inner` writes a
    /// FileRef with zero chunks and no blob_index entry. The GET path
    /// must return 200 with an empty body.
    #[tokio::test]
    async fn put_object_empty_body() {
        let state = empty_state();
        let redb = state.redb.clone();
        let app = test_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/empty.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::ETAG).is_some());

        // redb must have a path and file entry, but no blob or block
        // entries (zero chunks).
        assert_eq!(redb.path_count().unwrap(), 1);
        assert_eq!(redb.file_count().unwrap(), 1);
        assert_eq!(redb.blob_count().unwrap(), 0);
        assert_eq!(redb.block_count().unwrap(), 0);

        // GET must return 200 with an empty body.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/empty.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "0");
        let body = body_bytes(response.into_body()).await;
        assert!(body.is_empty(), "empty body must round-trip as empty");

        // HEAD must also return 200 with content-length 0.
        let response = app
            .oneshot(
                Request::builder()
                    .method("HEAD")
                    .uri("/testvault/empty.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "0");
    }

    /// A `Range` request against a zero-byte object is answered as an
    /// empty 200 without any backend fetch: an empty representation
    /// ignores Range, so there is no range to satisfy.
    #[tokio::test]
    async fn get_object_range_on_empty_object_is_an_empty_200() {
        let state = empty_state();
        let app = test_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/empty-range.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/empty-range.bin")
                    .header("Range", "bytes=-5")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "0");
        let body = body_bytes(response.into_body()).await;
        assert!(body.is_empty(), "a zero-byte object has no bytes to serve");
    }

    /// Stage 4: A PUT above the old 2 MB axum default body limit
    /// must succeed (200 OK + ETag) and round-trip via GET. This
    /// validates the `DefaultBodyLimit::disable()` layer and the
    /// spool-to-temp-file streaming path.
    #[tokio::test]
    async fn put_object_large_body_above_old_limit() {
        let file_data: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let state = empty_state();
        let app = test_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/large.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // GET back the full content and verify byte-for-byte.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/large.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            file_data.len().to_string(),
        );
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), file_data.len());
        assert_eq!(body, file_data, "large PUT must round-trip byte-for-byte");
    }

    /// Stage 4: A multi-chunk file fetched via the non-range GET path
    /// must stream back correctly. The file is small enough to fit in
    /// one blob (multi-chunk, not multi-blob), but the streaming
    /// response body must concatenate chunks correctly.
    #[tokio::test]
    async fn streaming_get_multi_chunk_file() {
        let state = empty_state();
        let redb = state.redb.clone();
        let app = test_router(state);

        // A 6 MiB deterministic fixture spans several FastCDC chunks while
        // staying well under one blob's 64 MiB capacity.
        let file_data = deterministic_bytes(6 * 1024 * 1024);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/multi.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // GET back the full file via the streaming response body.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/testvault/multi.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, file_data, "streaming GET must round-trip correctly");

        // Sanity check the premise: the fixture really did span chunks.
        assert!(
            redb.block_count().unwrap() > 1,
            "fixture must chunk into more than one chunk"
        );
    }

    /// Stage 4: Multipart upload with parts spooled to temp files
    /// must complete and produce the correct content. Tests the
    /// `Vec<Option<NamedTempFile>>` spooling path end-to-end.
    #[tokio::test]
    async fn multipart_spool_round_trip() {
        let state = empty_state();
        let app = test_router(state);

        let part1 = b"hello ".to_vec();
        let part2 = b"brave new ".to_vec();
        let part3 = b"world\n".to_vec();
        let expected: Vec<u8> = [part1.as_slice(), part2.as_slice(), part3.as_slice()].concat();

        // Initiate multipart upload.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/testvault/mp.bin?uploads")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let xml = body_string(response.into_body()).await;
        let upload_id = extract_xml_value(&xml, "UploadId").expect("missing UploadId");

        // Upload parts.
        for (i, part) in [part1, part2, part3].iter().enumerate() {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!(
                            "/testvault/mp.bin?partNumber={}&uploadId={}",
                            i + 1,
                            upload_id
                        ))
                        .body(Body::from(part.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }

        // Complete multipart upload.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/testvault/mp.bin?uploadId={}", upload_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // GET the completed file and verify content.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/mp.bin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response.into_body()).await;
        assert_eq!(body, expected, "multipart spool must round-trip correctly");
    }

    /// Stage 4: Stale multipart uploads should be reaped by the
    /// background reaper. We insert one with an old `created_at` and
    /// trigger the reap synchronously (inlining the scan) to verify it
    /// gets cleaned up.
    #[tokio::test]
    async fn stale_multipart_upload_reaped() {
        use chrono::Utc;

        let state = empty_state();

        // Insert a stale upload (created_at 2 hours ago). Subtract a
        // Duration rather than mutating the hour field: with_hour wraps
        // within the same calendar day, so near UTC midnight the age
        // collapses to ~0 and the upload is not treated as stale.
        let stale_mpu = MultipartState {
            path: "stale.bin".to_string(),
            parts: Vec::new(),
            created_at: Utc::now().naive_utc() - chrono::Duration::hours(2),
        };
        state
            .multipart_uploads
            .lock()
            .await
            .insert("stale-id".to_string(), stale_mpu);

        // Run the reap scan inline.
        let now = chrono::Utc::now().naive_utc();
        let stale_ids: Vec<String> = state
            .multipart_uploads
            .lock()
            .await
            .iter()
            .filter(|(_, mpu)| {
                (now - mpu.created_at).num_seconds()
                    > crate::serve::server::MPU_STALE_THRESHOLD_SECS
            })
            .map(|(id, _)| id.clone())
            .collect();
        {
            let mut uploads = state.multipart_uploads.lock().await;
            for id in &stale_ids {
                uploads.remove(id);
            }
        }

        assert!(
            stale_ids.contains(&"stale-id".to_string()),
            "stale upload should be detected for reap"
        );
        assert!(
            state
                .multipart_uploads
                .lock()
                .await
                .get("stale-id")
                .is_none(),
            "stale upload should be removed"
        );
    }

    /// A flush must publish the merged catalog, not just the local view:
    /// a peer file that landed on the backend while this daemon was
    /// running has to survive the push, and the local redb has to adopt
    /// it. Tombstones from either side must survive too, so a flush
    /// never resurrects a delete.
    #[tokio::test]
    async fn flush_indexes_merges_peer_additions_and_keeps_tombstones() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(tmp.path().join("remote")));
        let keys = DekProvider::Local {
            kek: crate::keys::kek::Kek::generate(),
            kek_version: 0,
        };

        // Peer state: a file this daemon has never seen, plus a
        // tombstone for content it has never seen either.
        let peer_hash = Hash::from(hash::multihash(b"peer-file").to_bytes());
        let peer_dead = Hash::from(hash::multihash(b"peer-tombstone").to_bytes());
        let mut peer_plain = PlainIndex::new_empty();
        peer_plain.files.insert(
            peer_hash.clone(),
            FileRef {
                chunkmetas: vec![],
                paths: HashSet::from([PathBuf::from("peer.txt")]),
            },
        );
        peer_plain
            .file_times
            .insert(peer_hash.clone(), 1_700_000_000);
        peer_plain
            .deleted_files
            .insert(peer_dead.clone(), 1_700_000_050);
        seed_remote_catalog(tmp.path().join("seedvault"), &peer_plain, &keys, &backend).await;

        // Local state: one local file and one local tombstone.
        let local_hash = Hash::from(hash::multihash(b"local-file").to_bytes());
        let local_dead = Hash::from(hash::multihash(b"local-tombstone").to_bytes());
        let mut local_plain = PlainIndex::new_empty();
        local_plain.files.insert(
            local_hash.clone(),
            FileRef {
                chunkmetas: vec![],
                paths: HashSet::from([PathBuf::from("local.txt")]),
            },
        );
        local_plain
            .file_times
            .insert(local_hash.clone(), 1_700_000_100);
        local_plain
            .deleted_files
            .insert(local_dead.clone(), 1_700_000_150);

        let state = state_for_flush(
            &tmp.path().join("localvault"),
            &local_plain,
            &keys,
            &backend,
        );

        flush_indexes(&state).await.unwrap();

        // The backend catalog holds both sides' files and both sides'
        // tombstones.
        let (remote_plain, _, _) = remote_catalog(&backend, &keys, tmp.path().join("probe")).await;
        assert!(
            remote_plain.files.contains_key(&peer_hash),
            "peer file must survive the local flush"
        );
        assert!(
            remote_plain.files.contains_key(&local_hash),
            "local file must reach the backend"
        );
        assert_eq!(
            remote_plain.deleted_files.get(&peer_dead),
            Some(&1_700_000_050),
            "peer tombstone must survive the local flush"
        );
        assert_eq!(
            remote_plain.deleted_files.get(&local_dead),
            Some(&1_700_000_150),
            "local tombstone must reach the backend"
        );

        // This daemon now serves the peer file too.
        assert!(
            state
                .redb
                .get_file_hash_by_path("peer.txt")
                .unwrap()
                .is_some(),
            "redb must adopt peer additions during the flush"
        );
        assert!(state
            .redb
            .get_file_hash_by_path("local.txt")
            .unwrap()
            .is_some());
    }

    /// A `DELETE` served locally, then flushed, must remove the object
    /// from the backend catalog even when the backend still lists it.
    /// The tombstone is what makes the delete stick.
    #[tokio::test]
    async fn delete_then_flush_propagates_tombstone_to_backend() {
        let tmp = tempfile::tempdir().unwrap();
        let backend = BackendKind::Local(Local::new(tmp.path().join("remote")));
        let keys = DekProvider::Local {
            kek: crate::keys::kek::Kek::generate(),
            kek_version: 0,
        };

        let doomed_hash = Hash::from(hash::multihash(b"doomed-file").to_bytes());
        let add_ts: i64 = 1_700_000_000;
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(
            doomed_hash.clone(),
            FileRef {
                chunkmetas: vec![],
                paths: HashSet::from([PathBuf::from("doomed.txt")]),
            },
        );
        plain.file_times.insert(doomed_hash.clone(), add_ts);

        // The backend still lists the file when the delete happens.
        seed_remote_catalog(tmp.path().join("seedvault"), &plain, &keys, &backend).await;

        let state = state_for_flush(&tmp.path().join("localvault"), &plain, &keys, &backend);
        let lock = Arc::new(OnceLock::new());
        lock.set(state).unwrap();
        let app = router_with_state(lock.clone());

        let response = app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/testvault/doomed.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let state = lock.get().expect("state stays ready");
        flush_indexes(state).await.unwrap();

        let (remote_plain, _, _) = remote_catalog(&backend, &keys, tmp.path().join("probe")).await;
        assert!(
            !remote_plain.files.contains_key(&doomed_hash),
            "the deleted file must be gone from the backend catalog"
        );
        let del_ts = remote_plain
            .deleted_files
            .get(&doomed_hash)
            .copied()
            .expect("the tombstone must reach the backend");
        assert!(
            del_ts >= add_ts,
            "tombstone {del_ts} must not be older than the add time {add_ts}"
        );

        // The local store served the delete and reloaded the merged
        // result without resurrecting the file.
        assert!(state
            .redb
            .get_file_hash_by_path("doomed.txt")
            .unwrap()
            .is_none());
        assert!(state.redb.get_fileref(&doomed_hash).unwrap().is_none());
    }

    /// Build a vault whose single file's chunk lives in one blob, publish
    /// the catalog, and return the handles a restart would reuse.
    async fn published_single_blob_vault(
        root: &std::path::Path,
    ) -> (DekProvider, BackendKind, std::path::PathBuf) {
        let backend = BackendKind::Local(Local::new(root.join("remote")));
        let keys = test_keys();
        let cfg = crash_vault_config(root);
        std::fs::create_dir_all(cfg.idxdir()).unwrap();

        let file_data = b"crash recovery content".to_vec();
        let mut blob_idx = BlobIndex::new();
        let mut blob_buf = crate::blob::BlobBuffer::new(&backend, keys.clone());
        blob_buf.add_chunk(&file_data, &mut blob_idx).await.unwrap();
        blob_buf.finalize(&mut blob_idx).await.unwrap();

        let chunk_hash = Hash::from(hash::multihash(&file_data).to_bytes());
        let location = blob_idx.map.get(&chunk_hash).unwrap().clone();
        let blob_path = location.blob_path().clone();

        let file_hash = Hash::from(hash::multihash(b"crash-file").to_bytes());
        let mut plain = PlainIndex::new_empty();
        plain.files.insert(
            file_hash.clone(),
            FileRef {
                chunkmetas: vec![ChunkMeta {
                    hash: chunk_hash.clone(),
                    size: file_data.len(),
                }],
                paths: HashSet::from([PathBuf::from("doomed.txt")]),
            },
        );
        let mut blockref = BlockRef::new();
        blockref.references.insert(
            file_hash,
            Position {
                offset: location.payload_offset as usize,
                size: location.raw_len as usize,
            },
        );
        plain.blocks.insert(chunk_hash, blockref);

        cfg.write_plain_index(&plain, &keys).unwrap();
        cfg.write_blob_index(&blob_idx, &keys).unwrap();
        cfg.write_tag_index(&TagIndex::new(), &keys).unwrap();
        cfg.push_indexes(&backend).await.unwrap();

        (keys, backend, blob_path)
    }

    /// The vault config a restart would read for `published_single_blob_vault`.
    fn crash_vault_config(root: &std::path::Path) -> Config {
        let mut cfg = Config::default();
        cfg.set_basedir(root.join("vault"));
        cfg
    }

    /// Reopen the local redb from the published catalog, exactly as the
    /// `blu serve` startup sync does.
    async fn reopen_state(cfg: Config, keys: &DekProvider, backend: &BackendKind) -> ServeState {
        let (cfg, keys, backend, store, updated_at, blob_reader) =
            sync::sync_from_backend(cfg, keys.clone(), backend.clone(), None)
                .await
                .unwrap();
        ServeState {
            redb: Arc::new(store),
            bucket_name: "testvault".to_string(),
            index_updated_at: updated_at,
            blob_reader: Arc::new(blob_reader),
            cfg,
            keys,
            backend,
            write_mutex: Mutex::new(()),
            flush_timer: Mutex::new(None),
            multipart_uploads: Mutex::new(HashMap::new()),
            preflight_cache: PreflightCache::new(),
        }
    }

    /// A DELETE that never flushed must not cost live ciphertext: the
    /// published catalog still references the blob, so the startup drain
    /// only clears the queue entry and leaves the blob alone.
    #[tokio::test]
    async fn startup_drain_keeps_blob_from_unflushed_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let (keys, backend, blob_path) = published_single_blob_vault(tmp.path()).await;

        let state = reopen_state(crash_vault_config(tmp.path()), &keys, &backend).await;
        let file_hash = state
            .redb
            .get_file_hash_by_path("doomed.txt")
            .unwrap()
            .unwrap();
        let stats = state
            .redb
            .delete_object_index(&file_hash, "doomed.txt")
            .unwrap();
        assert_eq!(stats.blobs_dead, vec![blob_path.clone()]);
        assert!(backend.exists(&blob_path).await.unwrap());

        // Crash before the flush publishes anything.
        drop(state);

        let state = reopen_state(crash_vault_config(tmp.path()), &keys, &backend).await;
        assert_eq!(
            state.redb.list_pending_delete_blobs().unwrap(),
            vec![blob_path.clone()],
            "the post-flush delete queue must survive the restart"
        );
        assert!(
            !state
                .redb
                .list_retired_blobs()
                .unwrap()
                .contains(&blob_path),
            "the resync must rebuild retirement from the published catalog"
        );

        let synced_blob = state.cfg.load_blob_index_or_default(&state.keys);
        assert!(synced_blob.path_index.contains_key(&blob_path));
        drain_pending_deletes(&state, &synced_blob).await.unwrap();

        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "an unflushed delete must never delete live ciphertext"
        );
        assert!(state.redb.list_pending_delete_blobs().unwrap().is_empty());
    }

    /// A DELETE whose retirement did reach the published catalog is safe
    /// to finish after a crash: the startup drain deletes the retired,
    /// unreferenced blob.
    #[tokio::test]
    async fn startup_drain_deletes_blob_from_flushed_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let (keys, backend, blob_path) = published_single_blob_vault(tmp.path()).await;

        let state = reopen_state(crash_vault_config(tmp.path()), &keys, &backend).await;
        let file_hash = state
            .redb
            .get_file_hash_by_path("doomed.txt")
            .unwrap()
            .unwrap();
        state
            .redb
            .delete_object_index(&file_hash, "doomed.txt")
            .unwrap();

        // Publish the catalog, then crash before the drain runs.
        let (plain, blob, tag) = state.redb.dump_to_indexes().unwrap();
        state.cfg.write_plain_index(&plain, &state.keys).unwrap();
        state.cfg.write_blob_index(&blob, &state.keys).unwrap();
        state.cfg.write_tag_index(&tag, &state.keys).unwrap();
        crate::cli::helpers::push_indexes_or_fail(
            &state.cfg,
            &state.keys,
            None,
            Some(&state.backend),
        )
        .await
        .unwrap();
        assert!(
            backend.exists(&blob_path).await.unwrap(),
            "the crash must land before the drain deletes anything"
        );

        drop(state);

        let state = reopen_state(crash_vault_config(tmp.path()), &keys, &backend).await;
        assert_eq!(
            state.redb.list_pending_delete_blobs().unwrap(),
            vec![blob_path.clone()]
        );

        let synced_blob = state.cfg.load_blob_index_or_default(&state.keys);
        assert!(synced_blob.retired_blobs.contains(&blob_path));
        assert!(!synced_blob.path_index.contains_key(&blob_path));
        drain_pending_deletes(&state, &synced_blob).await.unwrap();

        assert!(
            !backend.exists(&blob_path).await.unwrap(),
            "a blob retired by the published catalog must be deleted on restart"
        );
        assert!(state.redb.list_pending_delete_blobs().unwrap().is_empty());
    }

    /// A multi-chunk file served through an open-ended range must
    /// stream the exact tail: the response carries the precise
    /// `Content-Length` and `Content-Range`, and the body is stitched
    /// across the chunk boundary that the range spans.
    #[tokio::test]
    async fn get_object_open_ended_range_streams_across_chunks() {
        let state = empty_state();
        let app = test_router(state);

        // 600_000 bytes spans two chunks (512 KiB = 524_288 bytes).
        let file_data: Vec<u8> = (0..600_000).map(|i| (i % 251) as u8).collect();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/testvault/tail.bin")
                    .body(Body::from(file_data.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Start inside the first chunk so the window covers the tail of
        // chunk one and all of chunk two.
        let start: u64 = 500_000;
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/testvault/tail.bin")
                    .header("Range", format!("bytes={start}-"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "100000"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 500000-599999/600000"
        );

        let body = body_bytes(response.into_body()).await;
        assert_eq!(body.len(), 100_000);
        assert_eq!(
            body,
            &file_data[start as usize..],
            "streamed range must match the file tail across the chunk boundary"
        );
    }

    /// Extract the first inner text of a tag from an XML string.
    /// Used in multipart tests to pull `UploadId` out of S3 XML
    /// responses. Returns `None` if the tag is missing or empty.
    fn extract_xml_value(xml: &str, tag: &str) -> Option<String> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        let value = xml[start..end].to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    }
}
