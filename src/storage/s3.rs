//! Amazon S3 storage backend implementation.

use aws_config::stalled_stream_protection::StalledStreamProtectionConfig;
use aws_config::timeout::TimeoutConfig;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::operation::get_object::GetObjectError;
use aws_sdk_s3::operation::head_object::HeadObjectError;
use aws_sdk_s3::operation::restore_object::RestoreObjectError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{
    GlacierJobParameters, IntelligentTieringAccessTier, IntelligentTieringStatus, RestoreRequest,
    StorageClass, Tier,
};
use std::path::{Path, PathBuf};

use super::transport::{Transport, TransportConfig};
use super::{
    ItConfigSummary, ObjectAvailability, ObjectStat, RestoreOptions, RestoreTier, TAG_ROLE_BLOB,
    TAG_ROLE_CATALOG, TAG_ROLE_KEY,
};
use crate::error::BluError;
use crate::hash::Hash;

#[cfg(test)]
#[path = "s3_tests.rs"]
mod s3_tests;

/// Timeouts applied to every S3 request this backend makes.
///
/// The SDK defaults (a 3.1s connect timeout) are too tight for concurrent
/// TLS handshakes on a high-latency link; the values come from the shared
/// [`TransportConfig`] so an operator override reaches the SDK.
fn s3_timeout_config(transport: &TransportConfig) -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(transport.connect_timeout)
        .read_timeout(transport.read_timeout)
        .build()
}

/// Stalled-stream protection settings for every S3 request.
///
/// Protection stays enabled in both directions; only the grace period is
/// configurable, because the SDK default (5s) cancels a body that is
/// starved whenever many streams share a slow pipe.
fn s3_stall_config(transport: &TransportConfig) -> StalledStreamProtectionConfig {
    StalledStreamProtectionConfig::enabled()
        .grace_period(transport.stall_grace_period)
        .build()
}

/// Amazon S3 storage backend.
///
/// This backend stores encrypted blob files in an S3 bucket. All I/O
/// is async and driven by the caller's Tokio runtime.
///
/// Blob puts use `INTELLIGENT_TIERING` and tag `blu-role=blob`. Catalog
/// puts (`indexes/`, `keys/`) use `STANDARD` and tag `blu-role=catalog`.
///
/// `Clone` is cheap: `aws_sdk_s3::Client` is `Arc`-backed internally and
/// the [`Transport`] shares one permit pool across clones.
#[derive(Clone)]
pub struct AmazonS3 {
    bucket: String,
    prefix: PathBuf,
    client: aws_sdk_s3::Client,
    transport: Transport,
}

impl std::fmt::Debug for AmazonS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AmazonS3")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("concurrency", &self.transport.concurrency())
            .finish()
    }
}

impl AmazonS3 {
    /// Create a new Amazon S3 storage backend with the given bucket name,
    /// optional prefix, and optional region.
    ///
    /// If region is None, it will be determined from the environment
    /// (AWS_REGION, AWS_DEFAULT_REGION) or the AWS config file.
    pub async fn new<P: AsRef<Path>>(
        bucket: &str,
        prefix: Option<P>,
        region: Option<&str>,
    ) -> Self {
        Self::with_transport(bucket, prefix, region, TransportConfig::default()).await
    }

    /// Create a backend with an explicit transport policy.
    pub async fn with_transport<P: AsRef<Path>>(
        bucket: &str,
        prefix: Option<P>,
        region: Option<&str>,
        transport_config: TransportConfig,
    ) -> Self {
        let mut config_loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .timeout_config(s3_timeout_config(&transport_config))
            .stalled_stream_protection(s3_stall_config(&transport_config));

        if let Some(r) = region {
            config_loader = config_loader.region(aws_sdk_s3::config::Region::new(r.to_owned()));
        }

        let config = config_loader.load().await;
        let client = aws_sdk_s3::Client::new(&config);

        let prefix = match prefix {
            Some(ref p) => p.as_ref().to_path_buf(),
            None => PathBuf::new(),
        };

        info!("S3 backend: bucket={}, prefix={}", bucket, prefix.display());

        Self {
            bucket: bucket.to_owned(),
            prefix,
            client,
            transport: Transport::new(transport_config),
        }
    }

    /// Build a backend around an already-configured client.
    ///
    /// Used by tests to point the backend at a local mock S3 server while
    /// keeping every transport behavior (retries, concurrency budget,
    /// metadata timeouts) under test.
    #[cfg(test)]
    pub(crate) fn from_client(
        bucket: &str,
        prefix: Option<PathBuf>,
        client: aws_sdk_s3::Client,
        transport: Transport,
    ) -> Self {
        Self {
            bucket: bucket.to_owned(),
            prefix: prefix.unwrap_or_default(),
            client,
            transport,
        }
    }

    /// Transport policy (concurrency budget and retry settings) this
    /// backend applies to every operation.
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Convert a path to an S3 key string.
    fn path_to_key(&self, path: &Path) -> String {
        self.prefix.join(path).to_string_lossy().to_string()
    }

    /// Read the data blob at the given path from S3.
    pub async fn read_data(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        self.transport
            .execute_bulk(|| self.read_data_once(path))
            .await
    }

    /// Read the data blob at `path`, reporting each retry first.
    pub async fn read_data_observed<H, HFut>(
        &self,
        path: &Path,
        mut on_retry: H,
    ) -> Result<Vec<u8>, BluError>
    where
        H: FnMut(usize, usize) -> HFut,
        HFut: std::future::Future<Output = ()>,
    {
        self.transport
            .execute_bulk_observed(
                || self.read_data_once(path),
                move |attempt, max_attempts, _err| on_retry(attempt, max_attempts),
            )
            .await
    }

    /// Read the byte range `[start, end)` (end exclusive) of the object
    /// at the given path.
    ///
    /// HTTP `Range` is inclusive on both ends, so the request uses
    /// `bytes={start}-{end-1}`. S3 clamps the upper bound to the object
    /// size, so a window past EOF returns the available tail. An empty
    /// window (`end <= start`) returns an empty vector without a
    /// request.
    pub async fn read_range(&self, path: &Path, start: u64, end: u64) -> Result<Vec<u8>, BluError> {
        if end <= start {
            return Ok(Vec::new());
        }
        self.transport
            .execute_bulk(|| self.read_range_once(path, start, end))
            .await
    }

    /// Read the byte range `[start, end)`, reporting each retry first.
    pub async fn read_range_observed<H, HFut>(
        &self,
        path: &Path,
        start: u64,
        end: u64,
        mut on_retry: H,
    ) -> Result<Vec<u8>, BluError>
    where
        H: FnMut(usize, usize) -> HFut,
        HFut: std::future::Future<Output = ()>,
    {
        if end <= start {
            return Ok(Vec::new());
        }
        self.transport
            .execute_bulk_observed(
                || self.read_range_once(path, start, end),
                move |attempt, max_attempts, _err| on_retry(attempt, max_attempts),
            )
            .await
    }

    /// Write data to a content-addressed path derived from the hash.
    ///
    /// Puts as `INTELLIGENT_TIERING` with `blu-role=blob` so bucket
    /// Intelligent-Tiering archive configs can filter blob objects.
    /// Takes ownership of `data` and converts it to reference-counted
    /// bytes exactly once, so a retry re-sends the same buffer without
    /// another full-copy allocation.
    pub async fn write_data(&self, hash: &Hash, data: Vec<u8>) -> Result<PathBuf, BluError> {
        let path = super::path_for(hash)?;
        let key = self.path_to_key(&path);
        let payload = bytes::Bytes::from(data);

        info!("S3 write: key={}", key);

        self.transport
            .execute_bulk(|| {
                let body = ByteStream::from(payload.clone());
                let key = key.clone();
                async move {
                    self.client
                        .put_object()
                        .bucket(&self.bucket)
                        .key(&key)
                        .body(body)
                        .storage_class(StorageClass::IntelligentTiering)
                        .tagging(role_tagging_query(TAG_ROLE_BLOB))
                        .send()
                        .await
                        .map_err(|e| BluError::S3Error(format_sdk_error(&e)))?;
                    Ok(())
                }
            })
            .await?;

        Ok(path)
    }

    /// Check if a blob exists at the given path.
    pub async fn exists(&self, path: &Path) -> Result<bool, BluError> {
        self.transport
            .execute_metadata(|| self.exists_once(path))
            .await
    }

    /// Delete a blob at the given path.
    pub async fn delete(&self, path: &Path) -> Result<(), BluError> {
        self.transport
            .execute_metadata(|| self.delete_once(path))
            .await
    }

    /// Delete the object at `path` when it is present.
    ///
    /// S3 `DeleteObject` is already idempotent for a missing key, so this
    /// delegates to [`AmazonS3::delete`] and only absorbs an error that
    /// still reports not-found. A crash-resumed compaction can therefore
    /// rerun its deletes without special-casing absence.
    pub async fn delete_if_exists(&self, path: &Path) -> Result<(), BluError> {
        match self.delete(path).await {
            Ok(()) => Ok(()),
            Err(err) if err.is_not_found() => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Write data to a known path in the backend (not hash-derived).
    ///
    /// Catalog paths (`indexes/`, `keys/`) are put as `STANDARD` with
    /// `blu-role=catalog`. Other known paths default to the same catalog
    /// policy so non-blob objects stay hot.
    pub async fn write_to_path(&self, path: &Path, data: &[u8]) -> Result<(), BluError> {
        let key = self.path_to_key(path);
        let payload = bytes::Bytes::copy_from_slice(data);

        info!("S3 write_to_path: key={}", key);

        self.transport
            .execute_bulk(|| {
                let body = ByteStream::from(payload.clone());
                let key = key.clone();
                async move {
                    self.client
                        .put_object()
                        .bucket(&self.bucket)
                        .key(&key)
                        .body(body)
                        .storage_class(StorageClass::Standard)
                        .tagging(role_tagging_query(TAG_ROLE_CATALOG))
                        .send()
                        .await
                        .map_err(|e| BluError::S3Error(format_sdk_error(&e)))?;
                    Ok(())
                }
            })
            .await
    }

    /// Read data from a known path in the backend (not hash-derived).
    pub async fn read_from_path(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        self.transport
            .execute_bulk(|| self.read_from_path_once(path))
            .await
    }

    /// List relative paths of content-addressed blob objects under the
    /// backend prefix.
    ///
    /// Uses paginated `ListObjectsV2` scoped to the `blobs/` prefix, so
    /// catalog material (`indexes/`, `keys/`) is never listed. Keys are
    /// returned without the configured prefix, matching local relative
    /// paths. Each page is retried on its own, with its continuation
    /// token captured per attempt, so a failure on page 47 retries page
    /// 47 instead of restarting the listing.
    pub async fn list_blob_paths(&self) -> Result<Vec<PathBuf>, BluError> {
        self.list_prefix(super::BLOB_PREFIX).await
    }

    /// List relative paths of objects under `<prefix>/` in the bucket.
    ///
    /// A single `LIST indexes/` is how pack discovery finds every catalog
    /// pack, so the prefix scoping is what keeps a pull from walking the
    /// blob shards. Keys come back without the configured vault prefix and
    /// keep the `<prefix>/` component, matching local relative paths, and
    /// are sorted ascending. A prefix with no objects yields an empty
    /// vector. The prefix is trimmed of leading and trailing `/`; an empty
    /// prefix or one containing `..` is rejected.
    ///
    /// Pages are retried independently, with the continuation token
    /// captured per attempt, so a transient failure retries the current
    /// page rather than restarting the whole listing.
    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<PathBuf>, BluError> {
        let clean_prefix = super::clean_list_prefix(prefix)?;
        let mut out = Vec::new();
        let vault_prefix = {
            let p = self.prefix.to_string_lossy();
            if p.is_empty() {
                String::new()
            } else if p.ends_with('/') {
                p.into_owned()
            } else {
                format!("{}/", p)
            }
        };
        let list_prefix = format!("{}{}/", vault_prefix, clean_prefix);

        let mut continuation: Option<String> = None;
        loop {
            let page_token = continuation.take();

            let resp = self
                .transport
                .execute_metadata(|| {
                    let token = page_token.clone();
                    let list_prefix = list_prefix.clone();
                    async move {
                        let mut req = self
                            .client
                            .list_objects_v2()
                            .bucket(&self.bucket)
                            .prefix(&list_prefix)
                            .max_keys(1000);
                        if let Some(token) = token {
                            req = req.continuation_token(token);
                        }
                        req.send()
                            .await
                            .map_err(|e| BluError::S3Error(format_sdk_error(&e)))
                    }
                })
                .await?;

            for obj in resp.contents() {
                let Some(key) = obj.key() else {
                    continue;
                };
                // Strip the vault prefix (not the blobs/ component) so
                // relative paths match `path_for` output.
                let rel = if vault_prefix.is_empty() {
                    key.to_string()
                } else if let Some(stripped) = key.strip_prefix(&vault_prefix) {
                    stripped.to_string()
                } else {
                    continue;
                };
                if rel.is_empty() || rel.ends_with('/') {
                    continue;
                }
                out.push(PathBuf::from(&rel));
            }

            if resp.is_truncated().unwrap_or(false) {
                continuation = resp.next_continuation_token().map(|s| s.to_string());
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }

        out.sort();
        Ok(out)
    }

    /// HeadObject probe for storage class, archive status, and restore state.
    pub async fn stat_object(&self, path: &Path) -> Result<ObjectStat, BluError> {
        self.transport
            .execute_metadata(|| self.stat_object_once(path))
            .await
    }

    /// Initiate RestoreObject for an archived object.
    ///
    /// `prior` is an optional earlier HeadObject probe (e.g. from a
    /// thaw classification); when provided it is trusted and no new
    /// HEAD is issued. Pass `None` to re-probe current state first.
    ///
    /// The probe and the restore request are separate transport calls,
    /// never nested, so `max_concurrency` of 1 cannot deadlock.
    ///
    /// Intelligent-Tiering archive tiers use `Tier` only (no `Days`).
    /// Classic Glacier / Deep Archive storage classes use `Days` plus
    /// `GlacierJobParameters`. Already-in-progress and already-hot
    /// errors are treated as success (idempotent).
    pub async fn restore_object(
        &self,
        path: &Path,
        prior: Option<&ObjectStat>,
        opts: &RestoreOptions,
    ) -> Result<(), BluError> {
        let key = self.path_to_key(path);
        let owned;
        let stat = match prior {
            Some(s) => s,
            None => {
                // Probe before taking a permit; the probe itself uses the
                // transport and returns its permit before we ask for one.
                owned = self.stat_object(path).await?;
                &owned
            }
        };

        match stat.availability {
            ObjectAvailability::Available | ObjectAvailability::Restored { .. } => {
                return Ok(());
            }
            ObjectAvailability::Restoring => return Ok(()),
            ObjectAvailability::Archived => {}
        }

        let tier = match opts.tier {
            RestoreTier::Bulk => Tier::Bulk,
            RestoreTier::Standard => Tier::Standard,
        };

        let restore_request = build_restore_request(stat.storage_class.as_deref(), opts.days, tier);

        self.transport
            .execute_metadata(|| {
                let request = restore_request.clone();
                let key = key.clone();
                async move {
                    let result = self
                        .client
                        .restore_object()
                        .bucket(&self.bucket)
                        .key(&key)
                        .restore_request(request)
                        .send()
                        .await;
                    match result {
                        Ok(_) => Ok(()),
                        Err(err) => map_restore_error(err),
                    }
                }
            })
            .await
    }

    /// List the bucket's Intelligent-Tiering configurations and
    /// summarize whether any enabled config archives to Deep Archive.
    ///
    /// Heuristic: filter contents are not matched against blu paths,
    /// only the presence of an enabled Deep Archive Access tiering is
    /// checked. Requires `s3:GetIntelligentTieringConfiguration`; an
    /// IAM denial surfaces as [`BluError::S3Error`] for the caller to
    /// downgrade. Each page retries on its own continuation token.
    pub async fn intelligent_tiering_summary(&self) -> Result<Option<ItConfigSummary>, BluError> {
        let mut ids = Vec::new();
        let mut deep_archive_enabled = false;
        let mut continuation: Option<String> = None;
        loop {
            let page_token = continuation.take();

            let resp = self
                .transport
                .execute_metadata(|| {
                    let token = page_token.clone();
                    async move {
                        let mut req = self
                            .client
                            .list_bucket_intelligent_tiering_configurations()
                            .bucket(&self.bucket);
                        if let Some(token) = token {
                            req = req.continuation_token(token);
                        }
                        req.send()
                            .await
                            .map_err(|e| BluError::S3Error(format_sdk_error(&e)))
                    }
                })
                .await?;

            for cfg in resp.intelligent_tiering_configuration_list() {
                ids.push(cfg.id().to_string());
                let enabled = matches!(cfg.status(), IntelligentTieringStatus::Enabled);
                let has_deep_archive = cfg
                    .tierings()
                    .iter()
                    .any(|t| t.access_tier() == &IntelligentTieringAccessTier::DeepArchiveAccess);
                if enabled && has_deep_archive {
                    deep_archive_enabled = true;
                }
            }

            if resp.is_truncated().unwrap_or(false) {
                continuation = resp.next_continuation_token().map(|s| s.to_string());
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        ids.sort();
        Ok(Some(ItConfigSummary {
            ids,
            deep_archive_enabled,
        }))
    }

    async fn read_data_once(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        let object = self.get_object_once(path, None).await?;
        let body = object
            .body
            .collect()
            .await
            .map_err(|e| BluError::S3Error(format_s3_error(&e)))?;
        Ok(body.into_bytes().to_vec())
    }

    async fn read_range_once(
        &self,
        path: &Path,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, BluError> {
        let object = self
            .get_object_once(path, Some(format!("bytes={}-{}", start, end - 1)))
            .await?;
        let body = object
            .body
            .collect()
            .await
            .map_err(|e| BluError::S3Error(format_s3_error(&e)))?;
        Ok(body.into_bytes().to_vec())
    }

    async fn get_object_once(
        &self,
        path: &Path,
        range: Option<String>,
    ) -> Result<aws_sdk_s3::operation::get_object::GetObjectOutput, BluError> {
        let key = self.path_to_key(path);
        let mut req = self.client.get_object().bucket(&self.bucket).key(&key);
        if let Some(range) = range {
            req = req.range(range);
        }
        req.send().await.map_err(|e| map_get_error(path, e))
    }

    async fn read_from_path_once(&self, path: &Path) -> Result<Vec<u8>, BluError> {
        let object = self.get_object_once(path, None).await?;
        let body = object
            .body
            .collect()
            .await
            .map_err(|e| BluError::S3Error(format_s3_error(&e)))?;
        Ok(body.into_bytes().to_vec())
    }

    async fn exists_once(&self, path: &Path) -> Result<bool, BluError> {
        let key = self.path_to_key(path);

        let result = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await;

        match result {
            Ok(_) => Ok(true),
            Err(err) => {
                if let Some(service_err) = err.as_service_error() {
                    if matches!(service_err, HeadObjectError::NotFound(_)) {
                        return Ok(false);
                    }
                }
                Err(BluError::S3Error(format_sdk_error(&err)))
            }
        }
    }

    async fn delete_once(&self, path: &Path) -> Result<(), BluError> {
        let key = self.path_to_key(path);

        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
            .map_err(|e| BluError::S3Error(format_sdk_error(&e)))?;

        Ok(())
    }

    async fn stat_object_once(&self, path: &Path) -> Result<ObjectStat, BluError> {
        let key = self.path_to_key(path);

        let resp = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
            .map_err(|err| {
                if let Some(service_err) = err.as_service_error() {
                    if matches!(service_err, HeadObjectError::NotFound(_)) {
                        return BluError::StorageFileNotFound {
                            path: path.to_path_buf(),
                        };
                    }
                }
                BluError::S3Error(format_sdk_error(&err))
            })?;

        let storage_class = resp.storage_class().map(|c| c.as_str().to_string());
        let archive_status = resp.archive_status().map(|s| s.as_str().to_string());
        let restore_header = resp.restore().map(|s| s.to_string());
        let content_length = resp.content_length().map(|n| n as u64);
        let last_modified_ms = resp
            .last_modified()
            .and_then(|dt| dt.to_millis().ok())
            .and_then(|ms| u64::try_from(ms).ok());

        let availability = classify_availability(
            storage_class.as_deref(),
            archive_status.as_deref(),
            restore_header.as_deref(),
        );

        Ok(ObjectStat {
            path: path.to_path_buf(),
            storage_class,
            archive_status,
            availability,
            restore_header,
            content_length,
            last_modified_ms,
        })
    }
}

fn role_tagging_query(role: &str) -> String {
    format!("{TAG_ROLE_KEY}={role}")
}

/// Format an S3/SDK error including the full `source` chain.
///
/// `SdkError::DispatchFailure` displays only as `"dispatch failure"`; the
/// connector cause lives on [`std::error::Error::source`] and is lost by
/// plain `to_string()`.
fn format_s3_error(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        parts.push(src.to_string());
        cur = src.source();
    }
    parts.join(": ")
}

/// Format an SDK error so the AWS service code and message are visible.
///
/// Without this, an `AccessDenied` body surfaces only as `"service
/// error"`, which hides both the cause and the retry classification
/// (permanent client errors must not be retried). The formatted string
/// always ends with the plain [`format_s3_error`] rendering so the
/// connector source chain is never lost.
fn format_sdk_error<E>(err: &SdkError<E>) -> String
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    let mut parts = Vec::new();
    if let Some(service_err) = err.as_service_error() {
        if let Some(code) = service_err.code() {
            parts.push(format!("code={code}"));
        }
        if let Some(message) = service_err.message() {
            parts.push(message.to_string());
        }
    }
    parts.push(format_s3_error(err));
    parts.join(": ")
}

fn map_get_error(path: &Path, err: SdkError<GetObjectError>) -> BluError {
    match err.as_service_error() {
        Some(GetObjectError::InvalidObjectState(state)) => BluError::ObjectArchived {
            path: path.to_path_buf(),
            storage_class: state.storage_class().map(|c| c.as_str().to_string()),
            access_tier: state.access_tier().map(|t| t.as_str().to_string()),
        },
        // A missing object never heals on a retry, so it must not look
        // like a transient service error.
        Some(GetObjectError::NoSuchKey(_)) => BluError::StorageFileNotFound {
            path: path.to_path_buf(),
        },
        _ => BluError::S3Error(format_sdk_error(&err)),
    }
}

fn map_restore_error(err: SdkError<RestoreObjectError>) -> Result<(), BluError> {
    if let Some(service_err) = err.as_service_error() {
        if matches!(
            service_err,
            RestoreObjectError::ObjectAlreadyInActiveTierError(_)
        ) {
            return Ok(());
        }
        if service_err.code() == Some("RestoreAlreadyInProgress") {
            return Ok(());
        }
    }
    if err.code() == Some("RestoreAlreadyInProgress") {
        return Ok(());
    }
    Err(BluError::S3Error(format_sdk_error(&err)))
}

fn build_restore_request(storage_class: Option<&str>, days: u32, tier: Tier) -> RestoreRequest {
    let days_i32 = i32::try_from(days).unwrap_or(i32::MAX);
    match storage_class {
        Some("INTELLIGENT_TIERING") => RestoreRequest::builder().tier(tier).build(),
        // GLACIER_IR is instant retrieval: it classifies as Available
        // and never reaches restore request building.
        Some("GLACIER") | Some("DEEP_ARCHIVE") => {
            let glacier = GlacierJobParameters::builder()
                .tier(tier)
                .build()
                .expect("tier required");
            RestoreRequest::builder()
                .days(days_i32)
                .glacier_job_parameters(glacier)
                .build()
        }
        // Unknown or missing class: send both forms S3 accepts for archive
        // restores (days + top-level tier). Prefer glacier-style days for
        // classic archive classes; IT ignores days when tier is set.
        _ => RestoreRequest::builder()
            .days(days_i32)
            .tier(tier.clone())
            .glacier_job_parameters(
                GlacierJobParameters::builder()
                    .tier(tier)
                    .build()
                    .expect("tier required"),
            )
            .build(),
    }
}

/// Parse the S3 `x-amz-restore` header.
///
/// Examples:
/// - `ongoing-request="true"`
/// - `ongoing-request="false", expiry-date="Fri, 01 Jan 2027 00:00:00 GMT"`
fn parse_restore_header(header: &str) -> (bool, Option<String>) {
    let ongoing = header.contains("ongoing-request=\"true\"");
    let expiry_hint = header
        .split("expiry-date=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(|s| s.to_string());
    (ongoing, expiry_hint)
}

/// Classify GET availability from HeadObject fields.
fn classify_availability(
    storage_class: Option<&str>,
    archive_status: Option<&str>,
    restore_header: Option<&str>,
) -> ObjectAvailability {
    let (ongoing, expiry_hint) = match restore_header {
        Some(h) => parse_restore_header(h),
        None => (false, None),
    };

    if ongoing {
        return ObjectAvailability::Restoring;
    }

    // Temporary restore copy present (classic Glacier / Deep Archive).
    if restore_header.is_some() && !ongoing {
        return ObjectAvailability::Restored { expiry_hint };
    }

    match storage_class {
        Some("GLACIER") | Some("DEEP_ARCHIVE") => ObjectAvailability::Archived,
        Some("INTELLIGENT_TIERING") => match archive_status {
            Some("ARCHIVE_ACCESS") | Some("DEEP_ARCHIVE_ACCESS") => ObjectAvailability::Archived,
            _ => ObjectAvailability::Available,
        },
        _ => ObjectAvailability::Available,
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::hash::multihash;
    use std::time::Duration;

    #[test]
    fn role_tagging_query_blob_and_catalog() {
        assert_eq!(role_tagging_query(TAG_ROLE_BLOB), "blu-role=blob");
        assert_eq!(role_tagging_query(TAG_ROLE_CATALOG), "blu-role=catalog");
    }

    /// Connect and read timeouts come from the transport policy, clearing
    /// the 3.1s SDK default that timed out simultaneous TLS handshakes.
    #[test]
    fn s3_timeout_config_sets_connect_and_read() {
        let cfg = s3_timeout_config(&TransportConfig::default());
        assert_eq!(cfg.connect_timeout(), Some(Duration::from_secs(15)));
        assert_eq!(cfg.read_timeout(), Some(Duration::from_secs(60)));
        assert_eq!(cfg.operation_timeout(), None);
    }

    /// Stalled-stream protection stays enabled with a grace period wide
    /// enough for bandwidth-starved streams.
    #[test]
    fn s3_stall_config_keeps_protection_with_long_grace() {
        let cfg = s3_stall_config(&TransportConfig::default());
        assert!(cfg.is_enabled());
        assert!(cfg.download_enabled());
        assert!(cfg.upload_enabled());
        assert_eq!(cfg.grace_period(), Duration::from_secs(30));
    }

    #[test]
    fn format_s3_error_includes_source_chain() {
        #[derive(Debug)]
        struct Leaf;
        impl std::fmt::Display for Leaf {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "connection reset by peer")
            }
        }
        impl std::error::Error for Leaf {}

        #[derive(Debug)]
        struct Mid(Leaf);
        impl std::fmt::Display for Mid {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "dispatch failure")
            }
        }
        impl std::error::Error for Mid {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let err = Mid(Leaf);
        let msg = format_s3_error(&err);
        assert!(
            msg.contains("dispatch failure") && msg.contains("connection reset by peer"),
            "expected source chain in message, got: {msg}"
        );
        // Plain Display loses the leaf; that is the bug we are fixing.
        assert_eq!(err.to_string(), "dispatch failure");
    }

    #[test]
    fn parse_restore_header_ongoing() {
        let (ongoing, expiry) = parse_restore_header("ongoing-request=\"true\"");
        assert!(ongoing);
        assert!(expiry.is_none());
    }

    #[test]
    fn parse_restore_header_restored() {
        let (ongoing, expiry) = parse_restore_header(
            "ongoing-request=\"false\", expiry-date=\"Fri, 01 Jan 2027 00:00:00 GMT\"",
        );
        assert!(!ongoing);
        assert_eq!(expiry.as_deref(), Some("Fri, 01 Jan 2027 00:00:00 GMT"));
    }

    #[test]
    fn classify_intelligent_tiering_deep_archive() {
        let avail = classify_availability(
            Some("INTELLIGENT_TIERING"),
            Some("DEEP_ARCHIVE_ACCESS"),
            None,
        );
        assert_eq!(avail, ObjectAvailability::Archived);
    }

    #[test]
    fn classify_intelligent_tiering_hot() {
        let avail = classify_availability(Some("INTELLIGENT_TIERING"), None, None);
        assert_eq!(avail, ObjectAvailability::Available);
    }

    #[test]
    fn classify_glacier_restoring() {
        let avail =
            classify_availability(Some("DEEP_ARCHIVE"), None, Some("ongoing-request=\"true\""));
        assert_eq!(avail, ObjectAvailability::Restoring);
    }

    #[test]
    fn classify_glacier_restored() {
        let avail = classify_availability(
            Some("DEEP_ARCHIVE"),
            None,
            Some("ongoing-request=\"false\", expiry-date=\"Fri, 01 Jan 2027 00:00:00 GMT\""),
        );
        match avail {
            ObjectAvailability::Restored { expiry_hint } => {
                assert_eq!(
                    expiry_hint.as_deref(),
                    Some("Fri, 01 Jan 2027 00:00:00 GMT")
                );
            }
            other => panic!("expected Restored, got {other:?}"),
        }
    }

    #[test]
    fn classify_standard_available() {
        let avail = classify_availability(Some("STANDARD"), None, None);
        assert_eq!(avail, ObjectAvailability::Available);
    }

    #[test]
    fn build_restore_request_it_has_tier_no_days() {
        let req = build_restore_request(Some("INTELLIGENT_TIERING"), 14, Tier::Bulk);
        assert!(req.days().is_none());
        assert_eq!(req.tier(), Some(&Tier::Bulk));
        assert!(req.glacier_job_parameters().is_none());
    }

    #[test]
    fn build_restore_request_deep_archive_has_days() {
        let req = build_restore_request(Some("DEEP_ARCHIVE"), 14, Tier::Standard);
        assert_eq!(req.days(), Some(14));
        assert!(req.glacier_job_parameters().is_some());
        assert_eq!(
            req.glacier_job_parameters().unwrap().tier(),
            &Tier::Standard
        );
    }

    /// Build a backend for live S3 tests from environment variables.
    ///
    /// `BLU_TEST_S3_BUCKET` is required; `BLU_TEST_S3_PREFIX` and
    /// `AWS_REGION` are optional. Uses the ambient AWS credential
    /// chain (profile, env, or instance role).
    async fn live_backend() -> AmazonS3 {
        let bucket =
            std::env::var("BLU_TEST_S3_BUCKET").expect("set BLU_TEST_S3_BUCKET to run this test");
        let prefix = std::env::var("BLU_TEST_S3_PREFIX").ok();
        let region = std::env::var("AWS_REGION").ok();
        AmazonS3::new(&bucket, prefix.as_deref(), region.as_deref()).await
    }

    /// Fresh key under `blobs/live-test/` so re-runs never collide.
    fn live_test_path(label: &str) -> PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        PathBuf::from(format!("blobs/live-test/{label}-{ts}"))
    }

    /// Live S3 range-read test. Ignored by default because it needs a
    /// real bucket and credentials. Run with:
    ///
    /// ```sh
    /// BLU_TEST_S3_BUCKET=my-bucket cargo test --  \
    ///     --ignored s3_read_range_live
    /// ```
    #[tokio::test]
    #[ignore = "requires live S3 bucket and credentials"]
    async fn s3_read_range_live() {
        let backend = live_backend().await;

        let data: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        let hash = Hash::from(multihash(&data).to_bytes());
        let path = backend.write_data(&hash, data.clone()).await.unwrap();

        // Interior window returns exactly the requested bytes.
        let window = backend.read_range(&path, 1000, 2000).await.unwrap();
        assert_eq!(window, &data[1000..2000]);

        // End past EOF clamps to the object tail.
        let tail = backend.read_range(&path, 4000, 1_000_000).await.unwrap();
        assert_eq!(tail, &data[4000..]);

        // Empty window issues no request and returns empty.
        let empty = backend.read_range(&path, 10, 10).await.unwrap();
        assert!(empty.is_empty());

        backend.delete(&path).await.unwrap();
    }

    /// Live verification of the Intelligent-Tiering restore path.
    ///
    /// Confirms the put policy landed (IT storage class, `blu-role=blob`
    /// tag, hot availability) and that the IT restore request shape
    /// (Tier only, no Days) is accepted by S3: a hot IT object cannot
    /// be restored, so S3 must reject with exactly
    /// `ObjectAlreadyInActiveTierError`, which proves the request
    /// serialized and was understood. Finishes in seconds.
    ///
    /// Runbook:
    ///
    /// ```sh
    /// BLU_TEST_S3_BUCKET=my-bucket cargo test -- \
    ///     --ignored s3_restore_request_shape_it_live --nocapture
    /// ```
    ///
    /// Creates and deletes one small blob object. Record results in
    /// `docs/design/S3_COLD_STORAGE_DESIGN.md`.
    #[tokio::test]
    #[ignore = "requires live S3 bucket and credentials"]
    async fn s3_restore_request_shape_it_live() {
        let backend = live_backend().await;

        // write_data puts INTELLIGENT_TIERING + blu-role=blob.
        let data = b"blu live IT restore-shape probe".to_vec();
        let hash = Hash::from(multihash(&data).to_bytes());
        let path = backend.write_data(&hash, data).await.unwrap();

        // Confirm the put policy landed: IT class, hot, blob tag.
        let stat = backend.stat_object(&path).await.unwrap();
        assert_eq!(stat.storage_class.as_deref(), Some("INTELLIGENT_TIERING"));
        assert_eq!(stat.availability, ObjectAvailability::Available);

        let key = backend.path_to_key(&path);
        let tags = backend
            .client
            .get_object_tagging()
            .bucket(&backend.bucket)
            .key(&key)
            .send()
            .await
            .unwrap();
        assert!(tags
            .tag_set()
            .iter()
            .any(|t| t.key() == TAG_ROLE_KEY && t.value() == TAG_ROLE_BLOB));

        // Raw RestoreObject with the IT shape (Tier only, no Days).
        // A hot IT object cannot be restored; S3 must reject with
        // ObjectAlreadyInActiveTierError, proving the request
        // serialized correctly and was understood.
        let req = build_restore_request(Some("INTELLIGENT_TIERING"), 14, Tier::Bulk);
        let err = backend
            .client
            .restore_object()
            .bucket(&backend.bucket)
            .key(&key)
            .restore_request(req)
            .send()
            .await
            .expect_err("hot IT object must reject restore");
        match err.as_service_error() {
            Some(RestoreObjectError::ObjectAlreadyInActiveTierError(_)) => {}
            other => panic!("expected ObjectAlreadyInActiveTierError, got {other:?}"),
        }

        // The public API short-circuits hot objects without sending a
        // restore, both with a fresh HEAD and with a prior stat.
        backend
            .restore_object(&path, None, &RestoreOptions::default())
            .await
            .unwrap();
        backend
            .restore_object(&path, Some(&stat), &RestoreOptions::default())
            .await
            .unwrap();

        backend.delete(&path).await.unwrap();
    }

    /// Live verification of a real Bulk restore from the GLACIER
    /// storage class, from initiation through a successful GET.
    ///
    /// This is a multi-hour test: Bulk retrieval from S3 Glacier
    /// Flexible Retrieval typically completes in 5-12 hours. Run it,
    /// walk away, check back.
    ///
    /// Runbook:
    ///
    /// ```sh
    /// BLU_TEST_S3_BUCKET=my-bucket cargo test -- \
    ///     --ignored s3_restore_glacier_bulk_live --nocapture
    /// ```
    ///
    /// Optional: `BLU_TEST_RESTORE_TIMEOUT_HOURS` (default 26).
    /// Creates one small GLACIER object per run and deletes it
    /// afterwards (early-deletion fee on a few KB is a fraction of a
    /// cent). Record the observed duration and any error shapes in
    /// `docs/design/S3_COLD_STORAGE_DESIGN.md`.
    #[tokio::test]
    #[ignore = "requires live S3 bucket, credentials, and multi-hour wait"]
    async fn s3_restore_glacier_bulk_live() {
        let backend = live_backend().await;
        let path = live_test_path("glacier-bulk-restore");
        let key = backend.path_to_key(&path);

        let data = b"blu live glacier bulk restore probe".to_vec();
        backend
            .client
            .put_object()
            .bucket(&backend.bucket)
            .key(&key)
            .body(ByteStream::from(data.clone()))
            .storage_class(StorageClass::Glacier)
            .send()
            .await
            .unwrap();

        // A fresh GLACIER object is archived and not GET-able.
        let stat = backend.stat_object(&path).await.unwrap();
        assert_eq!(stat.availability, ObjectAvailability::Archived);

        // Initiate a Bulk restore; the temporary copy lives for 1 day.
        let opts = RestoreOptions {
            days: 1,
            tier: RestoreTier::Bulk,
        };
        backend
            .restore_object(&path, Some(&stat), &opts)
            .await
            .unwrap();

        // The restore is now in flight, and re-firing is a no-op.
        let stat = backend.stat_object(&path).await.unwrap();
        assert_eq!(stat.availability, ObjectAvailability::Restoring);
        backend
            .restore_object(&path, Some(&stat), &opts)
            .await
            .unwrap();

        // Poll until the temporary copy exists (multi-hour for Bulk).
        let timeout_hours: u64 = std::env::var("BLU_TEST_RESTORE_TIMEOUT_HOURS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(26);
        let started = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(timeout_hours * 3600);
        let final_stat = loop {
            let stat = backend.stat_object(&path).await.unwrap();
            match stat.availability {
                ObjectAvailability::Restored { .. } | ObjectAvailability::Available => break stat,
                ObjectAvailability::Restoring => {
                    assert!(
                        started.elapsed() < timeout,
                        "restore did not complete within {}h",
                        timeout_hours
                    );
                    eprintln!("still restoring (elapsed {:?})", started.elapsed());
                    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                }
                ObjectAvailability::Archived => panic!("restore was never initiated"),
            }
        };
        eprintln!(
            "restore completed in {:?}; x-amz-restore: {:?}",
            started.elapsed(),
            final_stat.restore_header
        );

        // GET works against the temporary copy and returns the bytes.
        let got = backend.read_data(&path).await.unwrap();
        assert_eq!(got, data);

        backend.delete(&path).await.unwrap();
    }
}
