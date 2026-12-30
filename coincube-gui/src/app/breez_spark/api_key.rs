//! Gathers the Breez API key at each Spark start: the environment, the cached
//! copy of the key the Connect API serves, the API itself, the key file, the
//! compile-time value. [`resolve_api_key`] decides between them.
//!
//! Rules this module keeps:
//!
//! - **The request says nothing about the user.** `GET /api/v1/config/spark`
//!   goes out on a client built for that one request, with no session, device
//!   or user-agent header, so it cannot be tied to a signed-in account by a
//!   header or a shared connection.
//! - **Every Cube behaves the same.** One cache file at the data-folder root
//!   serves every Cube and network, so a duress decoy sends the same request
//!   and leaves the same trace as a real Cube. It must stay out of `spark/`,
//!   which the duress scrub empties.
//! - **A start waits for the network only when nothing is cached**, and then
//!   for at most [`FETCH_TIMEOUT`]. A stale key is used as it is and refreshed
//!   in the background for the next start.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::config::{
    api_key_from_file, compile_time_api_key, resolve_api_key, ApiKeyInputs, ApiKeySource,
    API_KEY_ENV, API_KEY_FILE_NAME,
};

/// The cache, at the data-folder root. The duress scrub leaves it alone.
pub const CACHE_FILE_NAME: &str = "spark-api-key.json";

/// How long a start with nothing cached may wait for the API.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// A cached key older than this is refreshed in the background.
const REFRESH_AFTER_SECS: u64 = 24 * 60 * 60;

/// How long a failed background refresh holds off the next one.
const REFRESH_BACKOFF_SECS: u64 = 60 * 60;

/// A longer value is not a key.
const MAX_KEY_BYTES: usize = 4096;

/// Cap on the response body and on the cache file: a key and its JSON.
const MAX_JSON_BYTES: usize = 16 * 1024;

/// The key as the API last served it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedApiKey {
    pub key: String,
    /// The API it came from. An entry from another API is ignored, so a
    /// local test server's key never reaches a production session.
    pub base_url: String,
    /// Unix seconds.
    pub fetched_at: u64,
    /// Unix seconds of the last failed background refresh since `fetched_at`.
    #[serde(default)]
    pub last_failure_at: Option<u64>,
}

impl CachedApiKey {
    /// Whether to refresh the key in the background. A timestamp in the
    /// future means the clock moved, so it counts as neither a fresh key nor a
    /// recent failure.
    pub fn refresh_due(&self, now: u64) -> bool {
        let within = |since: u64, limit: u64| now.checked_sub(since).is_some_and(|age| age < limit);
        !within(self.fetched_at, REFRESH_AFTER_SECS)
            && !self
                .last_failure_at
                .is_some_and(|at| within(at, REFRESH_BACKOFF_SECS))
    }
}

/// The key for a Spark start, and where it came from. Read afresh every time,
/// so a refreshed key is used by the next start in the same process.
///
/// `datadir` is the data-folder root, not a network folder.
pub async fn resolve(datadir: &Path) -> Option<(String, ApiKeySource)> {
    let environment = std::env::var(API_KEY_ENV).ok();
    let resolved = resolve_with(
        datadir,
        environment.as_deref(),
        api_key_from_file,
        compile_time_api_key(),
        KeyServer::configured(),
        unix_now(),
    )
    .await;
    match &resolved {
        Some((_, source)) => tracing::debug!("Breez API key read from {}", source),
        None => tracing::warn!(
            "no Breez API key: {} is unset, the Connect API gave none, and there is no {} \
             file beside the application",
            API_KEY_ENV,
            API_KEY_FILE_NAME
        ),
    }
    resolved
}

/// [`resolve`] with its inputs passed in. `server` is `None` when fetching is
/// off, which also means no entry can be matched to an API.
async fn resolve_with(
    datadir: &Path,
    environment: Option<&str>,
    file: impl FnOnce() -> Option<String>,
    compile_time: Option<&str>,
    server: Option<KeyServer>,
    now: u64,
) -> Option<(String, ApiKeySource)> {
    let mut inputs = ApiKeyInputs {
        environment,
        compile_time,
        ..Default::default()
    };
    // The environment is a full override: no cache read, no request.
    if environment.is_some_and(|value| !value.trim().is_empty()) {
        return resolve_api_key(inputs);
    }

    let cached = server
        .as_ref()
        .and_then(|server| read_cache(datadir, &server.base_url));
    let mut fetched = None;
    let mut from_file = None;
    if let Some(entry) = &cached {
        inputs.cache = Some(&entry.key);
        if let Some(server) = server.filter(|_| entry.refresh_due(now)) {
            spawn_refresh(datadir.to_path_buf(), server);
        }
    } else {
        if let Some(server) = &server {
            // Every start with nothing cached tries, whatever failed before,
            // so reconnecting and restarting is always enough.
            fetched = server.fetch_and_cache(datadir, now).await.ok();
        }
        if fetched.is_none() {
            from_file = file();
        }
    }
    inputs.server = fetched.as_deref();
    inputs.file = from_file.as_deref();
    resolve_api_key(inputs)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Refreshes the cache without holding up the start that noticed it was old.
/// Cubes opening together share one refresh.
fn spawn_refresh(datadir: PathBuf, server: KeyServer) {
    static REFRESHING: AtomicBool = AtomicBool::new(false);
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            REFRESHING.store(false, Ordering::Release);
        }
    }

    if REFRESHING.swap(true, Ordering::AcqRel) {
        return;
    }
    let done = Done;
    tokio::spawn(async move {
        let _done = done;
        refresh(&datadir, &server, unix_now()).await;
    });
}

/// One background refresh. It writes the cache only: a running Spark keeps the
/// key it started with.
async fn refresh(datadir: &Path, server: &KeyServer, now: u64) {
    if server.fetch_and_cache(datadir, now).await.is_ok() {
        return;
    }
    // Read again rather than reuse the entry the start saw: another process
    // may have refreshed it meanwhile.
    if let Some(mut entry) = read_cache(datadir, &server.base_url) {
        if entry.refresh_due(now) {
            entry.last_failure_at = Some(now);
            store_cache(datadir, &entry);
        }
    }
}

/// Where the key is served from.
#[derive(Debug, Clone)]
struct KeyServer {
    base_url: String,
    timeout: Duration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SparkConfigResponse {
    breez_api_key: String,
}

/// Why the API gave no key. Carries no part of the response.
#[derive(Debug)]
enum FetchError {
    Request(reqwest::Error),
    Status(reqwest::StatusCode),
    TooLarge,
    Malformed,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(e) => {
                write!(f, "{}", e)?;
                // reqwest's own text leaves out the cause (DNS, TLS, timeout).
                let mut cause = std::error::Error::source(e);
                while let Some(e) = cause {
                    write!(f, ": {}", e)?;
                    cause = e.source();
                }
                Ok(())
            }
            Self::Status(status) => write!(f, "the API answered {}", status),
            Self::TooLarge => f.write_str("the response is too large"),
            Self::Malformed => f.write_str("the response holds no usable key"),
        }
    }
}

impl From<reqwest::Error> for FetchError {
    fn from(e: reqwest::Error) -> Self {
        Self::Request(e)
    }
}

impl KeyServer {
    /// The Connect API this app is configured for. `None` in this crate's unit
    /// tests: a debug build defaults to the production API, which no test may
    /// call.
    fn configured() -> Option<Self> {
        (!cfg!(test)).then(|| Self {
            base_url: crate::services::coincube_api_base_url(),
            timeout: FETCH_TIMEOUT,
        })
    }

    async fn fetch_and_cache(&self, datadir: &Path, now: u64) -> Result<String, FetchError> {
        let key = self.fetch().await.inspect_err(|e| {
            tracing::warn!("cannot fetch the Breez API key: {}", e);
        })?;
        store_cache(
            datadir,
            &CachedApiKey {
                key: key.clone(),
                base_url: self.base_url.clone(),
                fetched_at: now,
                last_failure_at: None,
            },
        );
        Ok(key)
    }

    /// Never `CoincubeClient`: that one sends device headers, and its pooled
    /// connections may already carry a signed-in session.
    async fn fetch(&self) -> Result<String, FetchError> {
        let client = reqwest::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!self.base_url.starts_with("http://"))
            .build()?;
        let mut response = client
            .get(format!("{}/api/v1/config/spark", self.base_url))
            .send()
            .await?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(FetchError::Status(response.status()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_JSON_BYTES {
                return Err(FetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        // The parse error could quote the body, so it is not kept.
        serde_json::from_slice::<SparkConfigResponse>(&body)
            .ok()
            .map(|response| response.breez_api_key)
            .filter(|key| is_plausible_key(key))
            .ok_or(FetchError::Malformed)
    }
}

/// Stricter than the key file, which a person may edit: a served key is used
/// exactly as sent or not at all.
fn is_plausible_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_BYTES
        && !key.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The cached key from `base_url`. Anything missing, unreadable, malformed or
/// from another API is no cache.
fn read_cache(datadir: &Path, base_url: &str) -> Option<CachedApiKey> {
    let path = datadir.join(CACHE_FILE_NAME);
    // Only a regular file: opening a FIFO of that name would block the start.
    if !std::fs::metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .ok()?
        .take(MAX_JSON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_JSON_BYTES {
        return None;
    }
    serde_json::from_slice::<CachedApiKey>(&bytes)
        .ok()
        .filter(|entry| entry.base_url == base_url && is_plausible_key(&entry.key))
}

/// A cache that cannot be written costs the next start a request, no more.
fn store_cache(datadir: &Path, entry: &CachedApiKey) {
    if let Err(e) = write_cache(datadir, entry) {
        tracing::warn!("cannot save {}: {}", CACHE_FILE_NAME, e);
    }
}

/// Replaces the cache whole, so a reader sees the old entry or the new one.
fn write_cache(datadir: &Path, entry: &CachedApiKey) -> std::io::Result<()> {
    struct PendingFile(PathBuf);
    impl Drop for PendingFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let bytes = serde_json::to_vec(entry)?;
    let pending = PendingFile(datadir.join(format!(".spark-api-key-{}.tmp", uuid::Uuid::new_v4())));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&pending.0)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&pending.0, datadir.join(CACHE_FILE_NAME))?;
    #[cfg(unix)]
    std::fs::File::open(datadir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = REFRESH_AFTER_SECS;
    const HOUR: u64 = REFRESH_BACKOFF_SECS;

    /// Answers every connection with `response` and reports each raw request.
    /// `None` accepts and never answers.
    async fn serve(response: Option<String>) -> (KeyServer, mpsc::UnboundedReceiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (requests, received) = mpsc::unbounded_channel();
        let silent = response.is_none();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => request.push(byte),
                        Err(_) => break,
                    }
                }
                let _ = requests.send(String::from_utf8(request).unwrap());
                match &response {
                    Some(response) => {
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }
        });
        // Short only for the server that never answers: a busy test host must
        // not time out the others.
        let timeout = if silent {
            Duration::from_secs(1)
        } else {
            Duration::from_secs(30)
        };
        (KeyServer { base_url, timeout }, received)
    }

    fn http(status: &str, body: &str) -> Option<String> {
        Some(format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ))
    }

    fn key_body(key: &str) -> Option<String> {
        http(
            "200 OK",
            &serde_json::json!({ "breezApiKey": key }).to_string(),
        )
    }

    fn entry(server: &KeyServer, key: &str, fetched_at: u64) -> CachedApiKey {
        CachedApiKey {
            key: key.to_string(),
            base_url: server.base_url.clone(),
            fetched_at,
            last_failure_at: None,
        }
    }

    async fn start(
        dir: &Path,
        environment: Option<&str>,
        server: &KeyServer,
    ) -> Option<(String, ApiKeySource)> {
        resolve_with(
            dir,
            environment,
            || Some("file-key".to_string()),
            Some("baked-key"),
            Some(server.clone()),
            unix_now(),
        )
        .await
    }

    fn found(key: &str, source: ApiKeySource) -> Option<(String, ApiKeySource)> {
        Some((key.to_string(), source))
    }

    #[test]
    fn refresh_is_due_after_a_day_and_an_hour_after_a_failure() {
        let aged = |age: u64, failure: Option<u64>| CachedApiKey {
            key: "k".into(),
            base_url: "https://api.example".into(),
            fetched_at: NOW - age,
            last_failure_at: failure.map(|ago| NOW - ago),
        };
        assert!(!aged(0, None).refresh_due(NOW));
        assert!(!aged(DAY - 1, None).refresh_due(NOW));
        assert!(aged(DAY, None).refresh_due(NOW));
        assert!(!aged(2 * DAY, Some(HOUR - 1)).refresh_due(NOW));
        assert!(aged(2 * DAY, Some(HOUR)).refresh_due(NOW));

        // The clock went back: neither a fresh key nor a recent failure.
        let mut ahead = aged(0, None);
        ahead.fetched_at = NOW + 1;
        assert!(ahead.refresh_due(NOW));
        ahead.last_failure_at = Some(NOW + 1);
        assert!(ahead.refresh_due(NOW));
    }

    #[tokio::test]
    async fn environment_settles_it_without_a_request_or_a_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (server, mut requests) = serve(key_body("served-key")).await;
        assert_eq!(
            start(dir.path(), Some("env-key"), &server).await,
            found("env-key", ApiKeySource::Environment)
        );
        assert!(requests.try_recv().is_err());
        assert!(!dir.path().join(CACHE_FILE_NAME).exists());
        // An exported-but-empty variable is not an override.
        assert_eq!(
            start(dir.path(), Some(" "), &server).await,
            found("served-key", ApiKeySource::Server)
        );
    }

    #[tokio::test]
    async fn first_start_fetches_and_the_next_reads_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let (server, mut requests) = serve(key_body("served-key")).await;
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("served-key", ApiKeySource::Server)
        );
        assert!(requests.try_recv().is_ok());
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("served-key", ApiKeySource::Cache)
        );
        assert!(requests.try_recv().is_err(), "a fresh cache makes no call");
    }

    /// The API learns that an IP address started Spark, and nothing else.
    #[tokio::test]
    async fn request_carries_no_identity() {
        let (server, mut requests) = serve(key_body("served-key")).await;
        server.fetch().await.unwrap();
        let request = requests.try_recv().unwrap();
        let mut lines = request.trim_end().lines();
        assert_eq!(lines.next(), Some("GET /api/v1/config/spark HTTP/1.1"));
        for line in lines {
            let name = line.split(':').next().unwrap().to_ascii_lowercase();
            assert!(
                ["host", "accept", "accept-encoding"].contains(&name.as_str()),
                "unexpected request header: {}",
                line
            );
        }
    }

    #[tokio::test]
    async fn stale_cache_starts_spark_at_once_and_the_next_start_gets_the_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _requests) = serve(key_body("new-key")).await;
        write_cache(dir.path(), &entry(&server, "old-key", unix_now() - 2 * DAY)).unwrap();
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("old-key", ApiKeySource::Cache)
        );
        // The refresh is a detached task; wait for what it leaves behind.
        tokio::time::timeout(Duration::from_secs(10), async {
            // On Windows a read that meets the replacement can fail.
            while read_cache(dir.path(), &server.base_url).is_none_or(|e| e.key != "new-key") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the stale key is refreshed in the background");
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("new-key", ApiKeySource::Cache)
        );
    }

    #[tokio::test]
    async fn refresh_renews_an_unchanged_key_and_clears_the_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _requests) = serve(key_body("same-key")).await;
        let mut old = entry(&server, "same-key", NOW - 2 * DAY);
        old.last_failure_at = Some(NOW - HOUR);
        write_cache(dir.path(), &old).unwrap();
        refresh(dir.path(), &server, NOW).await;
        assert_eq!(
            read_cache(dir.path(), &server.base_url),
            Some(entry(&server, "same-key", NOW))
        );
    }

    #[tokio::test]
    async fn unusable_answers_fall_through_and_only_a_refresh_records_them() {
        let too_long = "k".repeat(MAX_KEY_BYTES + 1);
        let answers = [
            ("503", http("503 Service Unavailable", "{}")),
            ("redirect", http("302 Found", r#"{"breezApiKey":"k"}"#)),
            ("not JSON", http("200 OK", "<html>")),
            ("other JSON", http("200 OK", r#"{"key":"k"}"#)),
            ("empty key", key_body("")),
            ("inner whitespace", key_body("a b")),
            ("control character", key_body("a\u{7}b")),
            ("key too long", key_body(&too_long)),
            ("body too large", key_body(&"k".repeat(MAX_JSON_BYTES))),
            ("timeout", None),
        ];
        for (name, answer) in answers {
            let (server, mut requests) = serve(answer).await;

            // Nothing cached: the key file is used, nothing is written, and
            // the next start tries again.
            let dir = tempfile::tempdir().unwrap();
            for _ in 0..2 {
                assert_eq!(
                    start(dir.path(), None, &server).await,
                    found("file-key", ApiKeySource::File),
                    "{name}"
                );
                assert!(requests.try_recv().is_ok(), "{}: no request made", name);
                if name == "timeout" {
                    // This server holds its one connection open.
                    break;
                }
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "{name}");

            // A stale key: kept, with the failure noted.
            let old = entry(&server, "old-key", NOW - 2 * DAY);
            write_cache(dir.path(), &old).unwrap();
            refresh(dir.path(), &server, NOW).await;
            let after = read_cache(dir.path(), &server.base_url).unwrap();
            assert_eq!(after.last_failure_at, Some(NOW), "{name}");
            assert_eq!((after.key, after.fetched_at), (old.key, old.fetched_at));
        }
    }

    #[tokio::test]
    async fn unreachable_server_falls_through_to_the_file_then_the_compile_time_key() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = KeyServer {
            base_url: format!("http://{}", listener.local_addr().unwrap()),
            timeout: Duration::from_secs(5),
        };
        drop(listener);
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("file-key", ApiKeySource::File)
        );
        assert_eq!(
            resolve_with(
                dir.path(),
                None,
                || None,
                Some("baked-key"),
                Some(server),
                NOW
            )
            .await,
            found("baked-key", ApiKeySource::CompileTime)
        );
    }

    #[tokio::test]
    async fn a_key_cached_from_another_api_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let (server, _requests) = serve(key_body("served-key")).await;
        let mut other = entry(&server, "local-api-key", unix_now());
        other.base_url = "http://127.0.0.1:1".to_string();
        write_cache(dir.path(), &other).unwrap();
        assert_eq!(
            start(dir.path(), None, &server).await,
            found("served-key", ApiKeySource::Server)
        );
    }

    #[test]
    fn cache_round_trips_and_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let server = KeyServer {
            base_url: "https://api.example".into(),
            timeout: FETCH_TIMEOUT,
        };
        for key in ["first-key", "second-key"] {
            let written = entry(&server, key, NOW);
            write_cache(dir.path(), &written).unwrap();
            assert_eq!(read_cache(dir.path(), &server.base_url), Some(written));
        }
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(CACHE_FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn an_unusable_cache_file_is_no_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CACHE_FILE_NAME);
        let base = "https://api.example";
        assert_eq!(read_cache(dir.path(), base), None);
        for content in [
            String::new(),
            "{".to_string(),
            r#"{"key":"k"}"#.to_string(),
            format!(r#"{{"key":"","baseUrl":"{base}","fetchedAt":1}}"#),
            format!(r#"{{"key":"a b","baseUrl":"{base}","fetchedAt":1}}"#),
            format!(
                r#"{{"key":"k","baseUrl":"{base}","fetchedAt":1}}{}"#,
                " ".repeat(MAX_JSON_BYTES)
            ),
        ] {
            std::fs::write(&path, &content).unwrap();
            assert_eq!(read_cache(dir.path(), base), None, "{content:.60}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(read_cache(dir.path(), base), None);
    }

    #[test]
    fn unit_tests_never_reach_the_configured_api() {
        assert!(KeyServer::configured().is_none());
    }
}
