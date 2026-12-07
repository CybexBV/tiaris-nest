use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode as AxumStatus, Uri},
};
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

use super::*;

const SCOPE: &str = "o-0123456789abcdef0123456789abcdef";
const TOKEN: &str = "tsc2.dev.4102444800.o-0123456789abcdef0123456789abcdef.w.nest-1.MAC";
const REVISION: &str = "4826a578aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

/// Forgets every grant and the token, as a Nest without upload state.
fn reset(fixture: &Fixture) {
    let _ = fs::remove_dir_all(uploads_dir(&fixture.data_dir));
    let _ = fs::remove_file(credentials_path(&fixture.data_dir));
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |byte: u8| block.iter().map(|value| value ^ byte).collect::<Vec<_>>();
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// One store path in the Nest cache: its NAR file and signed narinfo.
struct CachedPath {
    store_path: String,
    nar_url: String,
    file_hash: String,
    file_size: u64,
    nar_hash: String,
    references: Vec<String>,
    narinfo: String,
}

struct Fixture {
    root: PathBuf,
    data_dir: PathBuf,
    uploader: Uploader,
    paths: Vec<CachedPath>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn cached_path(cache: &Path, hash_char: char, name: &str, references: &[&str]) -> CachedPath {
    let hash = hash_char.to_string().repeat(32);
    let store_path = format!("/nix/store/{hash}-{name}");
    let bytes = format!("compressed NAR of {name}\n")
        .repeat(1000)
        .into_bytes();
    let file_digest: [u8; 32] = Sha256::digest(&bytes).into();
    let file_name = crate::cache::encode_nix_base32_sha256(&file_digest);
    let nar_url = format!("nar/{file_name}.nar.zst");
    fs::write(cache.join(&nar_url), &bytes).unwrap();
    let file_hash = format!("sha256:{file_name}");
    let nar_hash = format!(
        "sha256:{}",
        crate::cache::encode_nix_base32_sha256(&Sha256::digest(name.as_bytes()).into())
    );
    let references = references
        .iter()
        .map(|reference| format!("/nix/store/{reference}"))
        .collect::<Vec<_>>();
    let narinfo = format!(
        "StorePath: {store_path}\nURL: {nar_url}\nCompression: zstd\nFileHash: {file_hash}\n\
         FileSize: {}\nNarHash: {nar_hash}\nNarSize: 4096\nReferences: {}\n\
         Deriver: {hash}-{name}.drv\nSig: tiaris-nest-1:{}\n",
        bytes.len(),
        references
            .iter()
            .map(|reference| reference.trim_start_matches("/nix/store/"))
            .collect::<Vec<_>>()
            .join(" "),
        STANDARD.encode([7u8; 64]),
    );
    fs::write(cache.join(format!("{hash}.narinfo")), &narinfo).unwrap();
    CachedPath {
        store_path,
        nar_url,
        file_hash,
        file_size: bytes.len() as u64,
        nar_hash,
        references,
        narinfo,
    }
}

fn fixture(name: &str) -> Fixture {
    let root =
        std::env::temp_dir().join(format!("tiaris-nest-upload-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let cache = root.join("cache");
    fs::create_dir_all(cache.join("nar")).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    let app = cached_path(&cache, 'a', "tiaris-agent-0.2", &[]);
    let units = cached_path(
        &cache,
        'b',
        "system-units",
        &["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tiaris-agent-0.2"],
    );
    // Built and cached, but not granted: never uploaded.
    let other = cached_path(&cache, 'c', "ungranted", &[]);
    Fixture {
        uploader: Uploader {
            cache_root: cache,
            bytes_per_second: 64 * 1024 * 1024,
            allow_loopback_http: true,
        },
        data_dir: root.join("data"),
        root,
        paths: vec![app, units, other],
    }
}

fn grant_paths(paths: &[&CachedPath]) -> Value {
    paths
        .iter()
        .map(|path| {
            json!({
                "store_path": path.store_path,
                "nar_url": path.nar_url,
                "compression": "zstd",
                "file_hash": path.file_hash,
                "file_size": path.file_size,
                "nar_hash": path.nar_hash,
                "nar_size": 4096,
                "references": path.references,
            })
        })
        .collect()
}

fn sign_grant(payload: &Value) -> (String, String) {
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let mac = URL_SAFE_NO_PAD.encode(hmac_sha256(
        KEY,
        &[
            b"TIARIS-SOFTWARE-CACHE-UPLOAD-GRANT-V1\n".as_slice(),
            encoded.as_bytes(),
        ]
        .concat(),
    ));
    let id = hex::encode(&Sha256::digest(encoded.as_bytes())[..16]);
    (format!("tug1.{encoded}.{mac}"), id)
}

fn grant(fixture: &Fixture, scope: &str, expires: i64) -> (String, String) {
    let now = Utc::now().timestamp();
    sign_grant(&json!({
        "schema": GRANT_SCHEMA,
        "issuer": "dev",
        "scope": scope,
        "subject": "nest-1",
        "issued_at": now,
        "expires": expires,
        "manifest_id": "11111111-2222-4333-8444-555555555555",
        "paths": grant_paths(&[&fixture.paths[0], &fixture.paths[1]]),
        "files": [],
    }))
}

fn upload_config(url: &str, token: &str, grants: &[(String, String)]) -> Value {
    json!({
        "url": url,
        "token": token,
        "expires_at": (Utc::now() + chrono::Duration::hours(24)).to_rfc3339(),
        "grants": grants.iter().map(|(grant, id)| json!({
            "grant": grant, "grant_id": id, "expires_at": "2026-11-07T00:00:00Z",
            "path_count": 2, "file_count": 1,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Default)]
struct Server {
    requests: Vec<String>,
    stored: BTreeMap<String, Vec<u8>>,
    /// Statuses for the next PUTs, then 201.
    fail_puts: Vec<u16>,
}

/// An organization tree that behaves like `upload.py` for one Nest.
async fn serve(state: Arc<Mutex<Server>>) -> String {
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let state = state.clone();
            async move {
                let mut server = state.lock().unwrap();
                let path = uri.path().to_string();
                server.requests.push(format!("{method} {path}"));
                let expected = format!("Basic {}", STANDARD.encode(format!("nest:{TOKEN}")));
                if headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    != Some(expected.as_str())
                {
                    return (AxumStatus::UNAUTHORIZED, String::new());
                }
                let Some(name) = path.strip_prefix(&format!("/o/dev/{SCOPE}/")) else {
                    return (AxumStatus::NOT_FOUND, String::new());
                };
                let name = name.to_string();
                match method {
                    Method::POST if name == "upload-grants" => {
                        (AxumStatus::CREATED, "{\"result\": \"ok\"}".into())
                    }
                    Method::GET if server.stored.contains_key(&name) => {
                        (AxumStatus::OK, String::new())
                    }
                    Method::GET => (AxumStatus::NOT_FOUND, String::new()),
                    Method::PUT => {
                        if let Some(status) =
                            (!server.fail_puts.is_empty()).then(|| server.fail_puts.remove(0))
                        {
                            return (AxumStatus::from_u16(status).unwrap(), String::new());
                        }
                        let length = headers
                            .get("content-length")
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| value.parse::<usize>().ok());
                        if length != Some(body.len()) || headers.get(GRANT_HEADER).is_none() {
                            return (AxumStatus::LENGTH_REQUIRED, String::new());
                        }
                        if name.ends_with(".narinfo") {
                            let text = String::from_utf8_lossy(&body).to_string();
                            let url = text
                                .lines()
                                .find_map(|line| line.strip_prefix("URL: "))
                                .unwrap_or_default()
                                .to_string();
                            if !server.stored.contains_key(&url) {
                                return (AxumStatus::CONFLICT, String::new());
                            }
                        }
                        server.stored.insert(name, body.to_vec());
                        (AxumStatus::CREATED, String::new())
                    }
                    _ => (AxumStatus::NOT_FOUND, String::new()),
                }
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/o/dev/{SCOPE}")
}

/// The one grant held: its state record.
fn held_state(fixture: &Fixture) -> GrantState {
    let mut held = held_grants(&uploads_dir(&fixture.data_dir));
    assert_eq!(held.len(), 1);
    held.remove(0).state
}

async fn grant_state(fixture: &Fixture) -> (String, String, i64) {
    let state = held_state(fixture);
    (state.state, state.error, state.next_attempt_at)
}

#[tokio::test]
async fn apply_keeps_the_token_private_and_records_grants() {
    let fixture = fixture("apply");
    let url = format!("https://cache.tiaris.com/o/dev/{SCOPE}");
    let good = grant(&fixture, SCOPE, 4_102_444_800);
    let other_tree = grant(
        &fixture,
        "o-ffffffffffffffffffffffffffffffff",
        4_102_444_800,
    );
    let wrong_id = (good.0.clone(), "0".repeat(32));
    let config = upload_config(&url, TOKEN, &[good.clone(), other_tree, wrong_id]);
    apply_with(&fixture.data_dir, Some(&config), false)
        .await
        .unwrap();

    let path = credentials_path(&fixture.data_dir);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let stored = read_credentials(&fixture.data_dir).unwrap();
    assert_eq!(
        (stored.url.as_str(), stored.token.as_str()),
        (url.as_str(), TOKEN)
    );
    assert!(!format!("{stored:?}").contains(TOKEN));
    let managed: ManagedUpload = serde_json::from_value(config.clone()).unwrap();
    assert!(!format!("{managed:?}").contains(TOKEN));

    let rows = held_grants(&uploads_dir(&fixture.data_dir))
        .into_iter()
        .map(|held| (held.id, held.state.manifest_id, held.state.state))
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [(
            good.1.clone(),
            Some("11111111-2222-4333-8444-555555555555".into()),
            "pending".into()
        )]
    );

    // A grant Manage stops sending is forgotten; no upload access forgets all.
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[])),
        false,
    )
    .await
    .unwrap();
    assert!(report(&fixture.data_dir).unwrap().is_empty());
    apply_with(&fixture.data_dir, Some(&config), false)
        .await
        .unwrap();
    apply_with(&fixture.data_dir, None, false).await.unwrap();
    assert!(!path.exists());
    assert!(report(&fixture.data_dir).unwrap().is_empty());

    for (url, token) in [
        (format!("http://cache.tiaris.com/o/dev/{SCOPE}"), TOKEN),
        ("https://cache.tiaris.com/o/dev/o-123".to_string(), TOKEN),
        (format!("https://cache.tiaris.com/o/{SCOPE}"), TOKEN),
        (format!("https://cache.tiaris.com/o/Dev/{SCOPE}"), TOKEN),
        (
            format!("https://cache.tiaris.com:8443/o/dev/{SCOPE}"),
            TOKEN,
        ),
        (
            format!("https://user@cache.tiaris.com/o/dev/{SCOPE}"),
            TOKEN,
        ),
        (format!("https://cache.tiaris.com/o/dev/{SCOPE}?x=1"), TOKEN),
        (url.clone(), "tok en"),
        (url.clone(), "token\nmachine evil"),
    ] {
        let config = upload_config(&url, token, &[]);
        assert!(
            apply_with(&fixture.data_dir, Some(&config), false)
                .await
                .is_err(),
            "{url} {token:?}"
        );
    }
    assert!(!path.exists());
}

#[tokio::test]
async fn uploads_granted_paths_nar_before_narinfo() {
    let fixture = fixture("upload");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted.clone()])),
        true,
    )
    .await
    .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();

    let [app, units, _] = &fixture.paths[..] else {
        unreachable!()
    };
    let narinfo = |path: &CachedPath| format!("{}.narinfo", &path.store_path[11..43]);
    let requests = server.lock().unwrap().requests.clone();
    let prefix = format!("/o/dev/{SCOPE}");
    assert_eq!(
        requests,
        [
            format!("POST {prefix}/upload-grants"),
            format!("GET {prefix}/{}", narinfo(app)),
            format!("PUT {prefix}/{}", app.nar_url),
            format!("PUT {prefix}/{}", narinfo(app)),
            format!("GET {prefix}/{}", narinfo(units)),
            format!("PUT {prefix}/{}", units.nar_url),
            format!("PUT {prefix}/{}", narinfo(units)),
        ]
    );
    {
        let server = server.lock().unwrap();
        // The narinfo exactly as Nix wrote it, with the Nest signature.
        assert_eq!(server.stored[&narinfo(app)], app.narinfo.as_bytes());
        assert_eq!(
            server.stored[&app.nar_url],
            fs::read(fixture.uploader.cache_root.join(&app.nar_url)).unwrap()
        );
        assert!(!server.stored.keys().any(|key| key.contains("ccccc")));
    }
    let report = report(&fixture.data_dir).unwrap();
    assert_eq!(report.len(), 1);
    let entry = &report[0];
    assert_eq!(entry.grant_id, granted.1);
    assert_eq!(entry.state, "uploaded");
    assert_eq!((entry.paths_total, entry.paths_uploaded), (2, 2));
    assert_eq!(entry.items_failed, 0);
    assert!(entry.bytes_uploaded > (app.file_size + units.file_size) as i64);
    assert_eq!(
        serde_json::to_value(entry).unwrap()["manifest_id"],
        "11111111-2222-4333-8444-555555555555"
    );

    // Done: a later pass sends nothing.
    server.lock().unwrap().requests.clear();
    upload_pass(
        &fixture.data_dir,
        &fixture.uploader,
        Utc::now() + chrono::Duration::hours(1),
    )
    .await
    .unwrap();
    assert!(server.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn transient_failures_back_off_and_resume_where_they_stopped() {
    let fixture = fixture("retry");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted])),
        true,
    )
    .await
    .unwrap();
    // The first path goes through, then the service is unavailable.
    server.lock().unwrap().fail_puts = vec![201, 201, 503];
    let start = Utc::now();
    upload_pass(&fixture.data_dir, &fixture.uploader, start)
        .await
        .unwrap();
    let (state, error, next) = grant_state(&fixture).await;
    assert_eq!((state.as_str(), error.as_str()), ("uploading", "http_503"));
    let window = start.timestamp()..=Utc::now().timestamp();
    assert!(window.contains(&(next - BACKOFF_BASE_SECONDS)), "{next}");

    server.lock().unwrap().requests.clear();
    upload_pass(
        &fixture.data_dir,
        &fixture.uploader,
        start + chrono::Duration::seconds(30),
    )
    .await
    .unwrap();
    assert!(server.lock().unwrap().requests.is_empty());

    upload_pass(
        &fixture.data_dir,
        &fixture.uploader,
        start + chrono::Duration::seconds(61),
    )
    .await
    .unwrap();
    let requests = server.lock().unwrap().requests.clone();
    // Registered once; the first path is not sent again.
    assert!(
        !requests
            .iter()
            .any(|request| request.contains("upload-grants"))
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.contains(&fixture.paths[0].nar_url))
    );
    assert_eq!(grant_state(&fixture).await.0, "uploaded");
    let attempts = held_state(&fixture).attempts;
    assert_eq!(attempts, 0, "success resets the backoff");
}

#[tokio::test]
async fn backoff_counts_from_the_failure_not_from_the_start_of_the_pass() {
    let fixture = fixture("backoff");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted])),
        true,
    )
    .await
    .unwrap();
    // A pass that started ten minutes ago (a long upload) and then failed.
    server.lock().unwrap().fail_puts = vec![503, 503];
    let long_ago = Utc::now() - chrono::Duration::minutes(10);
    upload_pass(&fixture.data_dir, &fixture.uploader, long_ago)
        .await
        .unwrap();
    let (_, _, next) = grant_state(&fixture).await;
    assert!(
        next >= Utc::now().timestamp() + BACKOFF_BASE_SECONDS - 1,
        "{next}"
    );
    server.lock().unwrap().requests.clear();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    assert!(server.lock().unwrap().requests.is_empty());
    // The next failure waits twice as long.
    upload_pass(
        &fixture.data_dir,
        &fixture.uploader,
        Utc::now() + chrono::Duration::seconds(61),
    )
    .await
    .unwrap();
    let (_, _, later) = grant_state(&fixture).await;
    assert!(
        later >= Utc::now().timestamp() + 2 * BACKOFF_BASE_SECONDS - 1,
        "{later}"
    );
}

#[tokio::test]
async fn a_corrupted_nar_is_never_sent_and_a_broken_grant_fails_alone() {
    let fixture = fixture("corrupt");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    // Same size, other bytes: only the FileHash check catches it.
    let nar = fixture.uploader.cache_root.join(&fixture.paths[0].nar_url);
    let mut bytes = fs::read(&nar).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&nar, bytes).unwrap();
    let broken = grant(&fixture, SCOPE, 4_102_444_800);
    let good = grant(&fixture, SCOPE, 4_102_444_801);
    let config = upload_config(&url, TOKEN, &[broken.clone(), good.clone()]);
    apply_with(&fixture.data_dir, Some(&config), true)
        .await
        .unwrap();
    fs::write(
        uploads_dir(&fixture.data_dir).join(grant_file(&broken.1)),
        "tug1.bm90IGpzb24.mac",
    )
    .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    let requests = server.lock().unwrap().requests.clone();
    assert!(
        !requests
            .iter()
            .any(|request| request.contains(&fixture.paths[0].nar_url))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.contains(&fixture.paths[1].nar_url))
    );
    let reports = report(&fixture.data_dir).unwrap();
    let entry = |id: &str| reports.iter().find(|entry| entry.grant_id == id).unwrap();
    let broken = entry(&broken.1);
    assert_eq!(
        (
            broken.state.as_str(),
            broken.error.as_str(),
            broken.paths_total
        ),
        ("failed", "grant_invalid", 0)
    );
    let good = entry(&good.1);
    assert_eq!(
        (good.state.as_str(), good.error.as_str()),
        ("failed", "nar_mismatch")
    );
    assert_eq!((good.paths_uploaded, good.items_failed), (1, 1));
}

#[tokio::test]
async fn items_that_do_not_match_their_grant_are_never_sent() {
    let fixture = fixture("mismatch");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let now = Utc::now().timestamp();
    let mut paths = grant_paths(&[&fixture.paths[0], &fixture.paths[1]]);
    paths[0]["file_hash"] = json!(format!("sha256:{}", "0".repeat(52)));
    let granted = sign_grant(&json!({
        "schema": GRANT_SCHEMA, "issuer": "dev", "scope": SCOPE, "subject": "nest-1",
        "issued_at": now, "expires": 4_102_444_800i64, "paths": paths,
        // A file such as the Manage source archive, which Manage granted
        // until 17 November 2026: this Nest never uploads one.
        "files": [{"path": format!("manage-source/{REVISION}.tar"),
                   "sha256": "f".repeat(64), "size": 2100}],
    }));
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted])),
        true,
    )
    .await
    .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    let requests = server.lock().unwrap().requests.clone();
    assert!(
        !requests
            .iter()
            .any(|request| request.contains(&fixture.paths[0].nar_url))
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.contains("manage-source"))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.contains(&fixture.paths[1].nar_url))
    );
    let (state, error, _) = grant_state(&fixture).await;
    assert_eq!(state, "failed");
    let entry = report(&fixture.data_dir).unwrap().remove(0);
    assert_eq!(
        (entry.paths_total, entry.paths_uploaded, entry.items_failed),
        (2, 1, 1)
    );
    assert_eq!(error, "narinfo_mismatch");
}

#[tokio::test]
async fn quota_expiry_and_missing_tokens_stop_uploads() {
    let fixture = fixture("stop");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted])),
        true,
    )
    .await
    .unwrap();
    server.lock().unwrap().fail_puts = vec![507];
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    assert_eq!(grant_state(&fixture).await.0, "failed");
    assert_eq!(grant_state(&fixture).await.1, "quota_exceeded");

    // An expired grant is never uploaded.
    reset(&fixture);
    let soon = Utc::now().timestamp() + 60;
    let expiring = grant(&fixture, SCOPE, soon);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[expiring])),
        true,
    )
    .await
    .unwrap();
    server.lock().unwrap().requests.clear();
    upload_pass(
        &fixture.data_dir,
        &fixture.uploader,
        Utc::now() + chrono::Duration::minutes(5),
    )
    .await
    .unwrap();
    assert_eq!(grant_state(&fixture).await.0, "expired");
    assert!(server.lock().unwrap().requests.is_empty());

    // Without a current write token nothing is sent.
    reset(&fixture);
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    let mut config = upload_config(&url, TOKEN, &[granted]);
    config["expires_at"] = json!((Utc::now() - chrono::Duration::minutes(1)).to_rfc3339());
    apply_with(&fixture.data_dir, Some(&config), true)
        .await
        .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    assert!(server.lock().unwrap().requests.is_empty());
    assert_eq!(grant_state(&fixture).await.0, "pending");
}

#[tokio::test]
async fn uploads_are_limited_to_the_upload_rate() {
    let data = vec![7u8; 25_000];
    let mut reader = Throttled::new(
        &data[..],
        Some(Arc::new(SharedBandwidthLimiter::new(10_000))),
    );
    let started = Instant::now();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, data);
    // One second of burst, then 10 000 bytes per second.
    assert!(
        started.elapsed() >= Duration::from_millis(1400),
        "{:?}",
        started.elapsed()
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// #298's `deploy/software-cache/server/upload.py` as the server:
/// `TIARIS_NEST_UPLOAD_PY=…/upload.py cargo test -- --ignored real_upload_service`.
#[tokio::test]
#[ignore = "needs python3 and the Manage cache server's upload.py"]
async fn real_upload_service_accepts_nest_uploads() {
    let script = std::env::var("TIARIS_NEST_UPLOAD_PY").expect("set TIARIS_NEST_UPLOAD_PY");
    let fixture = fixture("real-service");
    let server_root = fixture.root.join("server");
    fs::create_dir_all(server_root.join("secrets")).unwrap();
    fs::create_dir_all(server_root.join("orgs")).unwrap();
    fs::write(
        server_root.join("secrets/issuers.conf"),
        format!(
            "js_var $tiaris_cache_key_dev \"{}\";\n",
            STANDARD.encode(KEY)
        ),
    )
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = tokio::process::Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--root")
        .arg(&server_root)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let expires = Utc::now().timestamp() + 3600;
    let claims = format!("tsc2.dev.{expires}.{SCOPE}.w.nest-1");
    let token = format!(
        "{claims}.{}",
        URL_SAFE_NO_PAD.encode(hmac_sha256(KEY, claims.as_bytes()))
    );
    let granted = grant(&fixture, SCOPE, expires);
    let url = format!("http://127.0.0.1:{port}/o/dev/{SCOPE}");
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, &token, &[granted])),
        true,
    )
    .await
    .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    let entry = report(&fixture.data_dir).unwrap().remove(0);
    assert_eq!(entry.state, "uploaded", "{entry:?}");
    let tree = server_root.join("orgs").join("dev").join(SCOPE);
    for path in &fixture.paths[..2] {
        assert!(tree.join(&path.nar_url).is_file());
        assert_eq!(
            fs::read_to_string(tree.join(format!("{}.narinfo", &path.store_path[11..43]))).unwrap(),
            path.narinfo
        );
    }
    assert!(!tree.join(&fixture.paths[2].nar_url).exists());
    child.kill().await.unwrap();
}

#[tokio::test]
async fn corrupt_upload_state_never_sends_beyond_the_grant() {
    let fixture = fixture("corrupt-state");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let granted = grant(&fixture, SCOPE, 4_102_444_800);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted.clone()])),
        true,
    )
    .await
    .unwrap();
    let dir = uploads_dir(&fixture.data_dir);
    let name = state_file(&granted.1);
    // A state naming an item the grant does not have (index 2 of 2 paths)
    // is not trusted: the grant starts again with exactly its own items.
    let mut state: Value = state_files::read(&dir, &name, STATE_SCHEMA, MAX_STATE_BYTES).unwrap();
    state["uploaded"] = json!([0, 2]);
    state["state"] = json!("uploading");
    state_files::write(&dir, &name, STATE_SCHEMA, MAX_STATE_BYTES, &state).unwrap();
    let held = held_state(&fixture);
    assert_eq!((held.state.as_str(), held.uploaded.len()), ("pending", 0));
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    let requests = server.lock().unwrap().requests.clone();
    let puts = requests
        .iter()
        .filter(|request| request.starts_with("PUT"))
        .count();
    assert_eq!(
        puts, 4,
        "two NARs and two narinfos, nothing else: {requests:?}"
    );
    assert_eq!(held_state(&fixture).state, "uploaded");

    // Garbage state: the grant is not uploaded until Manage records it again.
    fs::write(dir.join(&name), b"\x00\x01garbage").unwrap();
    assert!(held_grants(&dir).is_empty());
    assert!(report(&fixture.data_dir).unwrap().is_empty());
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted.clone()])),
        true,
    )
    .await
    .unwrap();
    assert_eq!(held_state(&fixture).state, "pending");

    // A missing grant document fails that grant alone.
    fs::remove_file(dir.join(grant_file(&granted.1))).unwrap();
    server.lock().unwrap().requests.clear();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    assert!(server.lock().unwrap().requests.is_empty());
    let entry = report(&fixture.data_dir).unwrap().remove(0);
    assert_eq!(
        (entry.state.as_str(), entry.error.as_str()),
        ("failed", "grant_invalid")
    );
    // Manage's next configuration forgets what it no longer grants.
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[])),
        true,
    )
    .await
    .unwrap();
    assert!(state_files::list(&dir, "", 100).is_empty());
}

#[tokio::test]
async fn at_most_the_grant_limit_is_held() {
    let fixture = fixture("grant-limit");
    let url = format!("https://cache.tiaris.com/o/dev/{SCOPE}");
    let grants = (0..MAX_GRANTS as i64 + 4)
        .map(|index| grant(&fixture, SCOPE, 4_102_444_800 + index))
        .collect::<Vec<_>>();
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &grants)),
        false,
    )
    .await
    .unwrap();
    assert_eq!(report(&fixture.data_dir).unwrap().len(), MAX_GRANTS);
}

#[tokio::test]
async fn uploads_many_granted_paths_concurrently() {
    let fixture = fixture("parallel-many");
    let server = Arc::new(Mutex::new(Server::default()));
    let url = serve(server.clone()).await;
    let chars = ['0', '1', '2', '3', '4', '6', '7', '8', '9', 'a'];
    let extra: Vec<CachedPath> = chars
        .iter()
        .enumerate()
        .map(|(i, c)| cached_path(&fixture.uploader.cache_root, *c, &format!("pkg-{i}"), &[]))
        .collect();
    let refs: Vec<&CachedPath> = extra.iter().collect();
    let payload = json!({
        "schema": GRANT_SCHEMA,
        "issuer": "dev",
        "scope": SCOPE,
        "subject": "nest-1",
        "issued_at": Utc::now().timestamp(),
        "expires": 4_102_444_800i64,
        "manifest_id": "22222222-3333-4444-8555-666666666666",
        "paths": grant_paths(&refs),
        "files": [],
    });
    let granted = sign_grant(&payload);
    apply_with(
        &fixture.data_dir,
        Some(&upload_config(&url, TOKEN, &[granted])),
        true,
    )
    .await
    .unwrap();
    upload_pass(&fixture.data_dir, &fixture.uploader, Utc::now())
        .await
        .unwrap();
    assert_eq!(grant_state(&fixture).await.0, "uploaded");
    assert_eq!(held_state(&fixture).uploaded.len(), extra.len());
    let stored = server.lock().unwrap().stored.clone();
    assert_eq!(stored.len(), extra.len() * 2);
    for path in &extra {
        assert!(stored.contains_key(&path.nar_url));
    }
}
