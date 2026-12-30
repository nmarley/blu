//! Mock S3 server and transport-level tests for the S3 backend.
//!
//! The mock speaks just enough of the S3 HTTP/XML surface for this
//! backend: GET (with `Range`), PUT, HEAD, DELETE, ListObjectsV2,
//! RestoreObject, and the Intelligent-Tiering configuration listing.
//! Faults and latency are injectable, and the mock client disables SDK
//! retries so the blu transport layer is what gets exercised.
//!
//! `s3.rs` keeps the pure unit tests (error formatting, timeout/stall
//! config, availability classification, restore-request shape) and the
//! live-bucket smoke tests.

use super::*;
use crate::hash::multihash;

use axum::body::Body;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

/// One stored object plus the metadata HeadObject would report.
#[derive(Clone, Default)]
struct MockObject {
    data: Vec<u8>,
    storage_class: Option<String>,
    archive_status: Option<String>,
    restore_header: Option<String>,
    last_modified: Option<String>,
}

#[derive(Default)]
struct MockInner {
    objects: Mutex<HashMap<String, MockObject>>,
    /// `"METHOD key"` -> remaining injected 503s.
    faults: Mutex<HashMap<String, usize>>,
    /// `"METHOD key"` -> requests observed.
    attempts: Mutex<HashMap<String, usize>>,
    /// `"METHOD key"` -> permanent error (status, code).
    overrides: Mutex<HashMap<String, (StatusCode, String)>>,
    /// Page size the mock uses for ListObjectsV2 when set, so a test can
    /// force a multi-page listing regardless of the caller's `max-keys`.
    list_page_size: Mutex<Option<usize>>,
    latency: Mutex<Duration>,
    inflight: AtomicUsize,
    peak_inflight: AtomicUsize,
}

impl MockInner {
    fn inject_fault(&self, method: &str, key: &str, count: usize) {
        self.faults
            .lock()
            .unwrap()
            .insert(format!("{method} {key}"), count);
    }

    fn set_error(&self, method: &str, key: &str, status: StatusCode, code: &str) {
        self.overrides
            .lock()
            .unwrap()
            .insert(format!("{method} {key}"), (status, code.to_string()));
    }

    fn set_latency(&self, latency: Duration) {
        *self.latency.lock().unwrap() = latency;
    }

    fn set_list_page_size(&self, page_size: usize) {
        *self.list_page_size.lock().unwrap() = Some(page_size);
    }

    fn attempts(&self, method: &str, key: &str) -> usize {
        *self
            .attempts
            .lock()
            .unwrap()
            .get(&format!("{method} {key}"))
            .unwrap_or(&0)
    }

    fn peak_inflight(&self) -> usize {
        self.peak_inflight.load(Ordering::SeqCst)
    }

    fn put(&self, key: &str, object: MockObject) {
        self.objects.lock().unwrap().insert(key.to_string(), object);
    }

    fn has(&self, key: &str) -> bool {
        self.objects.lock().unwrap().contains_key(key)
    }

    fn get(&self, key: &str) -> Option<MockObject> {
        self.objects.lock().unwrap().get(key).cloned()
    }

    fn record_attempt(&self, method: &str, key: &str) {
        let mut map = self.attempts.lock().unwrap();
        *map.entry(format!("{method} {key}")).or_insert(0) += 1;
    }

    fn take_fault(&self, method: &str, key: &str) -> bool {
        let mut faults = self.faults.lock().unwrap();
        match faults.get_mut(&format!("{method} {key}")) {
            Some(remaining) if *remaining > 0 => {
                *remaining -= 1;
                true
            }
            _ => false,
        }
    }

    fn reject(&self, method: &str, key: &str) -> Option<Response> {
        let override_error = self
            .overrides
            .lock()
            .unwrap()
            .get(&format!("{method} {key}"))
            .cloned();
        if let Some((status, code)) = override_error {
            return Some(s3_error(status, &code, "injected permanent failure"));
        }
        if self.take_fault(method, key) {
            return Some(s3_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "SlowDown",
                "injected transient failure",
            ));
        }
        None
    }

    async fn sleep_latency(&self) {
        let latency = *self.latency.lock().unwrap();
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
    }
}

/// Counts a request as in flight for the high-water mark.
struct InflightGuard(Arc<MockInner>);

impl InflightGuard {
    fn new(inner: &Arc<MockInner>) -> Self {
        let now = inner.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        inner.peak_inflight.fetch_max(now, Ordering::SeqCst);
        Self(Arc::clone(inner))
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

fn s3_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{code}</Code><Message>{message}</Message></Error>"
    );
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/xml".parse().expect("static header value"),
    );
    resp
}

fn xml_ok(body: String) -> Response {
    let mut resp = Response::new(Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/xml".parse().expect("static header value"),
    );
    resp
}

/// Parse an inclusive `bytes=start-end` range request.
fn parse_range(value: &str) -> Option<(u64, u64)> {
    let spec = value.strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

async fn bucket_get(
    State(state): State<Arc<MockInner>>,
    UrlPath(_bucket): UrlPath<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    if query.contains_key("intelligent-tiering") {
        state.record_attempt("GET-IT", "");
        if let Some(resp) = state.reject("GET-IT", "") {
            return resp;
        }
        // The SDK deserializer insists on the model-shaped root
        // element name, not the `...Result` element the real
        // service emits.
        return xml_ok(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketIntelligentTieringConfigurationsOutput>\
             <IsTruncated>false</IsTruncated>\
             <IntelligentTieringConfiguration>\
             <Id>blu-blobs-deep-archive</Id>\
             <Status>Enabled</Status>\
             <Tiering><Days>365</Days>\
             <AccessTier>DEEP_ARCHIVE_ACCESS</AccessTier></Tiering>\
             </IntelligentTieringConfiguration>\
             </ListBucketIntelligentTieringConfigurationsOutput>"
                .to_string(),
        );
    }

    state.record_attempt("LIST", "");
    if let Some(resp) = state.reject("LIST", "") {
        return resp;
    }
    let prefix = query.get("prefix").cloned().unwrap_or_default();
    let objects = state.objects.lock().unwrap();
    let mut keys: Vec<String> = objects
        .keys()
        .filter(|k| k.starts_with(&prefix))
        .cloned()
        .collect();
    keys.sort();

    let requested_max = query
        .get("max-keys")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1000);
    let page_size = state
        .list_page_size
        .lock()
        .unwrap()
        .unwrap_or(requested_max)
        .min(requested_max)
        .max(1);
    let start = query
        .get("continuation-token")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let end = (start + page_size).min(keys.len());
    let page = keys.get(start..end).unwrap_or(&[]);

    let mut contents = String::new();
    for key in page {
        let object = &objects[key];
        contents.push_str(&format!(
            "<Contents><Key>{}</Key><Size>{}</Size>\
             <LastModified>2026-01-01T00:00:00.000Z</LastModified>\
             <ETag>\"mock\"</ETag><StorageClass>STANDARD</StorageClass></Contents>",
            key,
            object.data.len()
        ));
    }
    let truncated = end < keys.len();
    let next_token = if truncated {
        format!("<NextContinuationToken>{end}</NextContinuationToken>")
    } else {
        String::new()
    };
    xml_ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult><Name>blu-test</Name><Prefix>{prefix}</Prefix>\
         <KeyCount>{}</KeyCount><MaxKeys>{requested_max}</MaxKeys>\
         <IsTruncated>{truncated}</IsTruncated>{next_token}{contents}</ListBucketResult>",
        page.len()
    ))
}

async fn get_object(
    State(state): State<Arc<MockInner>>,
    UrlPath((_bucket, key)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    state.record_attempt("GET", &key);
    if let Some(resp) = state.reject("GET", &key) {
        return resp;
    }
    let Some(object) = state.get(&key) else {
        return s3_error(
            StatusCode::NOT_FOUND,
            "NoSuchKey",
            "The specified key does not exist.",
        );
    };

    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_range);
    match range {
        Some((start, end)) => {
            let total = object.data.len() as u64;
            let start = start.min(total);
            let stop = (end + 1).min(total).max(start);
            let slice = object.data[start as usize..stop as usize].to_vec();
            let mut resp = Response::new(Body::from(slice));
            *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
            resp.headers_mut().insert(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", start, stop.saturating_sub(1), total)
                    .parse()
                    .expect("valid content range"),
            );
            resp
        }
        None => Response::new(Body::from(object.data)),
    }
}

async fn head_object(
    State(state): State<Arc<MockInner>>,
    UrlPath((_bucket, key)): UrlPath<(String, String)>,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    state.record_attempt("HEAD", &key);
    if let Some(resp) = state.reject("HEAD", &key) {
        return resp;
    }
    let Some(object) = state.get(&key) else {
        return s3_error(StatusCode::NOT_FOUND, "NotFound", "Not Found");
    };

    let mut resp = Response::new(Body::empty());
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_LENGTH,
        object
            .data
            .len()
            .to_string()
            .parse()
            .expect("valid content length"),
    );
    if let Some(class) = &object.storage_class {
        headers.insert(
            "x-amz-storage-class",
            class.parse().expect("valid storage class header"),
        );
    }
    if let Some(status) = &object.archive_status {
        headers.insert(
            "x-amz-archive-status",
            status.parse().expect("valid archive status header"),
        );
    }
    if let Some(restore) = &object.restore_header {
        headers.insert(
            "x-amz-restore",
            restore.parse().expect("valid restore header"),
        );
    }
    if let Some(last_modified) = &object.last_modified {
        headers.insert(
            header::LAST_MODIFIED,
            last_modified.parse().expect("valid last-modified header"),
        );
    }
    resp
}

async fn put_object(
    State(state): State<Arc<MockInner>>,
    UrlPath((_bucket, key)): UrlPath<(String, String)>,
    body: Body,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    state.record_attempt("PUT", &key);
    if let Some(resp) = state.reject("PUT", &key) {
        return resp;
    }
    let bytes = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("request body");
    state.put(
        &key,
        MockObject {
            data: bytes.to_vec(),
            ..MockObject::default()
        },
    );
    let mut resp = Response::new(Body::empty());
    resp.headers_mut().insert(
        header::ETAG,
        "\"mock-etag\"".parse().expect("valid etag header"),
    );
    resp
}

async fn delete_object(
    State(state): State<Arc<MockInner>>,
    UrlPath((_bucket, key)): UrlPath<(String, String)>,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    state.record_attempt("DELETE", &key);
    if let Some(resp) = state.reject("DELETE", &key) {
        return resp;
    }
    state.objects.lock().unwrap().remove(&key);
    StatusCode::NO_CONTENT.into_response()
}

async fn restore_object(
    State(state): State<Arc<MockInner>>,
    UrlPath((_bucket, key)): UrlPath<(String, String)>,
) -> Response {
    let _guard = InflightGuard::new(&state);
    state.sleep_latency().await;
    state.record_attempt("POST", &key);
    if let Some(resp) = state.reject("POST", &key) {
        return resp;
    }
    StatusCode::ACCEPTED.into_response()
}

/// Running mock server plus its shared state.
struct MockS3 {
    inner: Arc<MockInner>,
    addr: std::net::SocketAddr,
    _task: tokio::task::JoinHandle<()>,
}

impl MockS3 {
    async fn start() -> Self {
        let inner = Arc::new(MockInner::default());
        let app = Router::new()
            .route("/{bucket}", get(bucket_get))
            // The SDK requests bucket-level operations with a
            // trailing slash (`/bucket/?list-type=2`).
            .route("/{bucket}/", get(bucket_get))
            .route(
                "/{bucket}/{*key}",
                get(get_object)
                    .head(head_object)
                    .put(put_object)
                    .delete(delete_object)
                    .post(restore_object),
            )
            .with_state(Arc::clone(&inner));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let task =
            tokio::spawn(async move { axum::serve(listener, app).await.expect("mock serve") });
        Self {
            inner,
            addr,
            _task: task,
        }
    }

    /// A backend wired to this server with the given policy.
    fn backend(&self, config: TransportConfig) -> AmazonS3 {
        self.backend_with_prefix(None, config)
    }

    /// A backend wired to this server with a vault prefix in its key space.
    fn backend_with_prefix(&self, prefix: Option<&str>, config: TransportConfig) -> AmazonS3 {
        use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};

        let sdk_config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .region(Region::new("us-east-1"))
            .endpoint_url(format!("http://{}", self.addr))
            .force_path_style(true)
            // SDK retries off: the blu transport must be what
            // retries, so attempt counts are ours to assert.
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .timeout_config(TimeoutConfig::disabled())
            .stalled_stream_protection(StalledStreamProtectionConfig::disabled())
            .build();
        let client = aws_sdk_s3::Client::from_conf(sdk_config);
        AmazonS3::from_client(
            "blu-test",
            prefix.map(PathBuf::from),
            client,
            Transport::new(config),
        )
    }

    fn put(&self, key: &str, object: MockObject) {
        self.inner.put(key, object);
    }
}

/// Transport policy for mock tests: instant retries, generous
/// metadata cap.
fn fast_transport(concurrency: usize) -> TransportConfig {
    let mut config = TransportConfig::default().with_concurrency(concurrency);
    config.max_attempts = 3;
    config.retry_base_delay = Duration::ZERO;
    config.metadata_timeout = Duration::from_secs(10);
    config
}

/// A stored object with no archive metadata.
fn object(data: &[u8]) -> MockObject {
    MockObject {
        data: data.to_vec(),
        ..MockObject::default()
    }
}

#[tokio::test]
async fn mock_read_data_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/target";
    server.put(key, object(b"hello from mock s3"));
    server.inner.inject_fault("GET", key, 1);

    let data = backend.read_data(Path::new(key)).await.unwrap();
    assert_eq!(data, b"hello from mock s3");
    assert_eq!(server.inner.attempts("GET", key), 2);
}

#[tokio::test]
async fn mock_read_range_retries_transient_503_with_exact_window() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/ranged";
    let payload: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    server.put(key, object(&payload));
    server.inner.inject_fault("GET", key, 1);

    let window = backend.read_range(Path::new(key), 100, 200).await.unwrap();
    assert_eq!(window, &payload[100..200]);
    assert_eq!(server.inner.attempts("GET", key), 2);

    // An empty window never reaches the server at all.
    let empty = backend.read_range(Path::new(key), 10, 10).await.unwrap();
    assert!(empty.is_empty());
    assert_eq!(server.inner.attempts("GET", key), 2);
}

#[tokio::test]
async fn mock_read_from_path_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "indexes/index.dat";
    server.put(key, object(b"catalog ciphertext"));
    server.inner.inject_fault("GET", key, 1);

    let data = backend.read_from_path(Path::new(key)).await.unwrap();
    assert_eq!(data, b"catalog ciphertext");
    assert_eq!(server.inner.attempts("GET", key), 2);
}

#[tokio::test]
async fn mock_write_data_retries_and_uploads_exact_bytes() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let payload = b"sealed blob bytes for upload".to_vec();
    let hash = Hash::from(multihash(&payload).to_bytes());
    let expected_path = super::super::path_for(&hash).unwrap();
    let key = expected_path.to_string_lossy().to_string();
    server.inner.inject_fault("PUT", &key, 1);

    let written = backend.write_data(&hash, payload.clone()).await.unwrap();
    assert_eq!(written, expected_path);
    assert_eq!(server.inner.attempts("PUT", &key), 2);
    let stored = server.inner.get(&key).expect("object stored");
    assert_eq!(stored.data, payload);
}

#[tokio::test]
async fn mock_write_to_path_retries_and_uploads_exact_bytes() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "indexes/blob_index.dat";
    let payload = b"blob index ciphertext".to_vec();
    server.inner.inject_fault("PUT", key, 1);

    backend
        .write_to_path(Path::new(key), &payload)
        .await
        .unwrap();
    assert_eq!(server.inner.attempts("PUT", key), 2);
    assert_eq!(server.inner.get(key).expect("object stored").data, payload);
}

#[tokio::test]
async fn mock_exists_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/present";
    server.put(key, object(b"present"));
    server.inner.inject_fault("HEAD", key, 1);

    assert!(backend.exists(Path::new(key)).await.unwrap());
    assert_eq!(server.inner.attempts("HEAD", key), 2);
}

#[tokio::test]
async fn mock_stat_object_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/cold";
    server.put(
        key,
        MockObject {
            data: b"cold".to_vec(),
            storage_class: Some("INTELLIGENT_TIERING".to_string()),
            archive_status: Some("ARCHIVE_ACCESS".to_string()),
            restore_header: None,
            last_modified: None,
        },
    );
    server.inner.inject_fault("HEAD", key, 1);

    let stat = backend.stat_object(Path::new(key)).await.unwrap();
    assert_eq!(stat.availability, ObjectAvailability::Archived);
    assert_eq!(stat.storage_class.as_deref(), Some("INTELLIGENT_TIERING"));
    assert_eq!(stat.content_length, Some(4));
    assert_eq!(server.inner.attempts("HEAD", key), 2);
}

#[tokio::test]
async fn mock_delete_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/doomed";
    server.put(key, object(b"delete me"));
    server.inner.inject_fault("DELETE", key, 1);

    backend.delete(Path::new(key)).await.unwrap();
    assert!(!server.inner.has(key), "object must be gone");
    assert_eq!(server.inner.attempts("DELETE", key), 2);
}

#[tokio::test]
async fn mock_list_blob_paths_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    server.put("blobs/6/aaa/aaabb/one", object(b"one"));
    server.put("blobs/6/ccc/cccdd/two", object(b"two"));
    server.put("indexes/index.dat", object(b"not a blob"));
    server.inner.inject_fault("LIST", "", 1);

    let paths = backend.list_blob_paths().await.unwrap();
    assert_eq!(
        paths,
        vec![
            PathBuf::from("blobs/6/aaa/aaabb/one"),
            PathBuf::from("blobs/6/ccc/cccdd/two"),
        ]
    );
    assert_eq!(server.inner.attempts("LIST", ""), 2);
}

#[tokio::test]
async fn mock_list_prefix_indexes_excludes_blobs() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    server.put("indexes/t000-aaaa.pack", object(b"pack"));
    server.put("indexes/t001-bbbb.pack", object(b"pack"));
    server.put("blobs/6/aaa/aaabb/one", object(b"one"));
    server.put("keys/kek.toml", object(b"kek"));

    let paths = backend.list_prefix("indexes").await.unwrap();
    assert_eq!(
        paths,
        vec![
            PathBuf::from("indexes/t000-aaaa.pack"),
            PathBuf::from("indexes/t001-bbbb.pack"),
        ]
    );
}

#[tokio::test]
async fn mock_list_prefix_indexes_strips_vault_prefix() {
    let server = MockS3::start().await;
    let backend = server.backend_with_prefix(Some("vaults/home"), fast_transport(2));
    server.put("vaults/home/indexes/t000-aaaa.pack", object(b"pack"));
    server.put("vaults/home/blobs/6/aaa/aaabb/one", object(b"one"));
    server.put("other/indexes/t000-cccc.pack", object(b"pack"));

    let paths = backend.list_prefix("indexes").await.unwrap();
    assert_eq!(paths, vec![PathBuf::from("indexes/t000-aaaa.pack")]);
}

#[tokio::test]
async fn mock_list_prefix_paginates_through_every_page() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let mut expected = Vec::new();
    for i in 0..5 {
        let key = format!("indexes/t00{i}-pack{i}.pack");
        server.put(&key, object(b"pack"));
        expected.push(PathBuf::from(key));
    }
    server.inner.set_list_page_size(2);

    let paths = backend.list_prefix("indexes").await.unwrap();
    assert_eq!(paths, expected);
    assert_eq!(
        server.inner.attempts("LIST", ""),
        3,
        "five objects at two per page take three LIST calls"
    );
}

#[tokio::test]
async fn mock_stat_object_reports_last_modified_ms() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "indexes/t000-aaaa.pack";
    server.put(
        key,
        MockObject {
            data: b"pack".to_vec(),
            last_modified: Some("Thu, 01 Jan 2026 00:00:00 GMT".to_string()),
            ..MockObject::default()
        },
    );

    let stat = backend.stat_object(Path::new(key)).await.unwrap();
    // 2026-01-01T00:00:00Z in epoch milliseconds.
    assert_eq!(stat.last_modified_ms, Some(1_767_225_600_000));
}

#[tokio::test]
async fn mock_verify_object_size_checks_probed_length() {
    let server = MockS3::start().await;
    let backend = crate::storage::BackendKind::AmazonS3(server.backend(fast_transport(2)));
    let key = "indexes/t000-aaaa.pack";
    server.put(key, object(b"pack"));

    backend.verify_object_size(Path::new(key), 4).await.unwrap();

    let err = backend
        .verify_object_size(Path::new(key), 5)
        .await
        .unwrap_err();
    assert!(
        matches!(err, BluError::StorageError(_)),
        "expected StorageError, got {err:?}"
    );
    assert_eq!(server.inner.attempts("HEAD", key), 2);
}

#[tokio::test]
async fn mock_restore_object_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/glacier";
    server.put(
        key,
        MockObject {
            data: b"archived".to_vec(),
            storage_class: Some("GLACIER".to_string()),
            ..MockObject::default()
        },
    );
    let stat = backend.stat_object(Path::new(key)).await.unwrap();
    assert_eq!(stat.availability, ObjectAvailability::Archived);
    server.inner.inject_fault("POST", key, 1);

    backend
        .restore_object(Path::new(key), Some(&stat), &RestoreOptions::default())
        .await
        .unwrap();
    assert_eq!(server.inner.attempts("POST", key), 2);
}

#[tokio::test]
async fn mock_intelligent_tiering_summary_retries_transient_503() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    server.inner.inject_fault("GET-IT", "", 1);

    let summary = backend.intelligent_tiering_summary().await.unwrap();
    let summary = summary.expect("mock returns a configuration");
    assert_eq!(summary.ids, vec!["blu-blobs-deep-archive".to_string()]);
    assert!(summary.deep_archive_enabled);
    assert_eq!(server.inner.attempts("GET-IT", ""), 2);
}

#[tokio::test]
async fn mock_missing_object_fails_fast_without_retry() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/gone";
    server
        .inner
        .set_error("GET", key, StatusCode::NOT_FOUND, "NoSuchKey");

    let err = backend.read_data(Path::new(key)).await.unwrap_err();
    assert!(
        matches!(err, BluError::StorageFileNotFound { .. }),
        "expected StorageFileNotFound, got {err:?}"
    );
    assert_eq!(
        server.inner.attempts("GET", key),
        1,
        "a missing object must never retry"
    );
}

/// A HEAD 404 is a normal "absent" answer, not an error and not
/// something to retry.
#[tokio::test]
async fn mock_missing_head_reports_absent_without_retry() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/never-stored";

    assert!(!backend.exists(Path::new(key)).await.unwrap());
    assert_eq!(server.inner.attempts("HEAD", key), 1);

    let err = backend.stat_object(Path::new(key)).await.unwrap_err();
    assert!(
        matches!(err, BluError::StorageFileNotFound { .. }),
        "expected StorageFileNotFound, got {err:?}"
    );
    assert_eq!(server.inner.attempts("HEAD", key), 2);
}

#[tokio::test]
async fn mock_archived_object_maps_to_object_archived() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/deep-archive";
    server
        .inner
        .set_error("GET", key, StatusCode::FORBIDDEN, "InvalidObjectState");

    let err = backend.read_data(Path::new(key)).await.unwrap_err();
    assert!(
        matches!(err, BluError::ObjectArchived { .. }),
        "expected ObjectArchived, got {err:?}"
    );
    assert_eq!(server.inner.attempts("GET", key), 1);
}

#[tokio::test]
async fn mock_access_denied_fails_fast_with_code_in_message() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(2));
    let key = "blobs/6/aaa/aaabb/denied";
    server
        .inner
        .set_error("GET", key, StatusCode::FORBIDDEN, "AccessDenied");

    let err = backend.read_data(Path::new(key)).await.unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("AccessDenied"),
        "service code missing from message: {message}"
    );
    assert_eq!(
        server.inner.attempts("GET", key),
        1,
        "a permanent auth error must not retry"
    );
}

#[tokio::test]
async fn mock_concurrency_budget_is_enforced_end_to_end() {
    for limit in [1usize, 2, 4] {
        let server = MockS3::start().await;
        let backend = server.backend(fast_transport(limit));
        server.inner.set_latency(Duration::from_millis(5));

        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..8 {
            let key = format!("blobs/6/aaa/aaabb/obj-{i}");
            server.put(&key, object(b"payload"));
            let backend = backend.clone();
            tasks.spawn(async move { backend.read_data(Path::new(&key)).await });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap().unwrap();
        }

        let peak = server.inner.peak_inflight();
        assert!(
            peak <= limit,
            "peak in-flight {peak} exceeded concurrency limit {limit}"
        );
        assert!(peak >= 1, "no request ever reached the mock server");
    }
}

/// A `restore_object` call with no prior probe issues a HEAD before
/// the RestoreObject request. With a single permit that ordering must
/// not deadlock, so the probe can never be nested inside the permit
/// that the restore request needs.
#[tokio::test]
async fn mock_restore_object_without_prior_does_not_deadlock() {
    let server = MockS3::start().await;
    let backend = server.backend(fast_transport(1));
    let key = "blobs/6/aaa/aaabb/glacier-no-prior";
    server.put(
        key,
        MockObject {
            data: b"archived".to_vec(),
            storage_class: Some("GLACIER".to_string()),
            ..MockObject::default()
        },
    );
    server.inner.inject_fault("POST", key, 1);

    let result = tokio::time::timeout(
        Duration::from_secs(10),
        backend.restore_object(Path::new(key), None, &RestoreOptions::default()),
    )
    .await
    .expect("restore_object must not deadlock at max_concurrency = 1");
    result.unwrap();

    assert_eq!(server.inner.attempts("HEAD", key), 1);
    assert_eq!(server.inner.attempts("POST", key), 2);
}

/// Restore initiation works from the classification it was planned with.
///
/// Classifying a set of archived blobs costs one HEAD each, and requesting
/// their restores must not add another HEAD pass: the plan is updated in
/// memory from the initiation result instead.
#[tokio::test]
async fn mock_thaw_classifies_and_initiates_without_second_head_pass() {
    use crate::thaw::{classify_blobs, initiate_thaw};

    let server = MockS3::start().await;
    let backend = crate::storage::BackendKind::AmazonS3(server.backend(fast_transport(2)));

    let keys: Vec<String> = (0..3)
        .map(|i| format!("blobs/6/aaa/aaabb/archived-{i}"))
        .collect();
    for key in &keys {
        server.put(
            key,
            MockObject {
                data: b"archived".to_vec(),
                storage_class: Some("GLACIER".to_string()),
                ..MockObject::default()
            },
        );
    }
    let paths: Vec<PathBuf> = keys.iter().map(PathBuf::from).collect();

    let mut plan = classify_blobs(&backend, &paths).await.unwrap();
    assert_eq!(plan.archived.len(), 3);

    let init = initiate_thaw(&backend, &plan, &RestoreOptions::default())
        .await
        .unwrap();
    assert_eq!(init.initiated.len(), 3);
    assert!(init.failed.is_empty());
    plan.mark_initiated(&init);

    assert!(plan.archived.is_empty());
    assert_eq!(plan.restoring.len(), 3);
    assert!(plan
        .restoring
        .iter()
        .all(|cold| cold.stat.availability == ObjectAvailability::Restoring));

    for key in &keys {
        assert_eq!(
            server.inner.attempts("HEAD", key),
            1,
            "each blob must be HEADed exactly once ({key})"
        );
        assert_eq!(
            server.inner.attempts("POST", key),
            1,
            "each archived blob needs exactly one RestoreObject ({key})"
        );
    }
}

/// Deterministic low-compressibility bytes, so blobs span real
/// segments.
fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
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

/// Every `.blu.part` file still present under `root`.
fn leftover_parts(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .map(|name| name.to_string_lossy().ends_with(".blu.part"))
                .unwrap_or(false)
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Multi-blob restore over a slow, flaky S3-shaped link.
///
/// Four encrypted v4 blobs are stored in the mock server; every blob's
/// first GET gets a 503, and every request pays latency. The restore
/// must still finish with zero failed blobs and byte-exact files,
/// which is only possible if the transport retries with backoff while
/// keeping the same bounded concurrency budget.
#[tokio::test]
async fn mock_slow_link_restore_end_to_end() {
    use crate::blob::format::{self, TocEntry};
    use crate::blob::seal_blob_v4;
    use crate::block::{ChunkMeta, FileRef, PlainIndex};
    use crate::catalog::{BlobBlockLocation, BlobIndex};
    use crate::dek_provider::DekProvider;
    use crate::keys::kek::Kek;
    use crate::restore::{execute_restore, plan_restore, RestoreConfig, RestoreEvent};

    let server = MockS3::start().await;
    let backend = crate::storage::BackendKind::AmazonS3(server.backend(fast_transport(2)));
    server.inner.set_latency(Duration::from_millis(5));

    let keys = DekProvider::Local {
        kek: Kek::generate(),
        kek_version: 0,
    };
    let mut plain = PlainIndex::new_empty();
    let mut blob_index = BlobIndex::new();
    let mut expected: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut file_hashes = Vec::new();
    let mut blob_keys = Vec::new();

    for i in 0..4u64 {
        let content = pseudo_random(0x9000 + i * 2, 6000);
        let first = content[..2500].to_vec();
        let second = content[2500..].to_vec();
        let chunks = [first, second];

        // Two chunks packed into one v4 blob: a 1 MiB ladder rung whose
        // data lives in the first segment only.
        let mut payload = Vec::new();
        let mut entries = Vec::new();
        for chunk in &chunks {
            let (stored, codec) = format::compress_chunk(chunk).unwrap();
            entries.push(TocEntry {
                chunk_hash: Hash::from(multihash(chunk).to_bytes()),
                payload_offset: payload.len() as u32,
                stored_len: stored.len() as u32,
                raw_len: chunk.len() as u32,
                codec: codec.to_u8(),
            });
            payload.extend_from_slice(&stored);
        }
        let sealed = seal_blob_v4(payload, entries.clone(), &keys).unwrap();
        let blob_hash = sealed.blob_hash.clone();
        let blob_path = super::super::path_for(&blob_hash).unwrap();
        let key = blob_path.to_string_lossy().to_string();
        server.put(&key, object(&sealed.encrypted_bytes));
        server.inner.inject_fault("GET", &key, 1);
        blob_keys.push(key);

        blob_index.set_blob_header(blob_path.clone(), sealed.header);
        let mut metas = Vec::new();
        for (chunk, entry) in chunks.iter().zip(entries.iter()) {
            blob_index.add_chunk_location(
                &entry.chunk_hash,
                &BlobBlockLocation::new(blob_path.clone(), entry),
            );
            metas.push(ChunkMeta::new(chunk));
        }

        let mut hasher = crate::hash::StreamingHash::new();
        hasher.update(&content);
        let file_hash = hasher.finalize();
        let mut fileref = FileRef::new(metas);
        let path = PathBuf::from(format!("docs/file-{i}.bin"));
        fileref.paths.insert(path.clone());
        plain.files.insert(file_hash.clone(), fileref);
        file_hashes.push(file_hash);
        expected.push((path, content));
    }

    let dest = tempfile::tempdir().unwrap();
    let plan = plan_restore(
        &plain,
        &blob_index,
        &file_hashes,
        Some(dest.path()),
        &mut |_| {},
    )
    .unwrap();

    let concurrency = backend.concurrency();
    let mut events = Vec::new();
    let summary = execute_restore(
        plan,
        &backend,
        &keys,
        RestoreConfig {
            max_inflight_blobs: concurrency,
        },
        |event| events.push(event),
    )
    .await
    .unwrap();

    assert_eq!(summary.files_matched, 4);
    assert_eq!(summary.files_restored, 4);
    assert_eq!(summary.files_unavailable, 0);
    assert_eq!(summary.files_conflicted, 0);
    assert_eq!(summary.blobs_fetched, 4);

    for (path, content) in &expected {
        let restored = std::fs::read(dest.path().join(path)).unwrap();
        assert_eq!(
            &restored,
            content,
            "content mismatch for {}",
            path.display()
        );
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, RestoreEvent::BlobRetrying { attempt: 2, .. })),
        "expected a BlobRetrying event from the transport retry layer"
    );
    assert_eq!(leftover_parts(dest.path()), Vec::<PathBuf>::new());

    for key in &blob_keys {
        assert_eq!(
            server.inner.attempts("GET", key),
            2,
            "each blob should be fetched once, retried once ({key})"
        );
    }
}
