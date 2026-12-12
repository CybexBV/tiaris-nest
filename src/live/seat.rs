//! The seat API on the LAN listener (`runtime.md` §4): join, state, restore,
//! save, and the boot context the signed EFI file asks for over HTTPS.
use std::{net::IpAddr, sync::Arc};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use super::{
    Live,
    custody::{Refusal, SaveMeta, random_token},
    wire::{
        self, EmptyRequest, HandinFile, JoinRequest, JoinResponse, RestoreRequest, RestoreResponse,
        SaveRequest, validate_files,
    },
};

/// Every LAN request but a save: small JSON bodies.
const SMALL_BODY_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Peer(pub IpAddr);

pub(crate) fn router(live: Arc<Live>) -> Router {
    Router::new()
        .route("/live/v1/seat/join", post(join))
        .route("/live/v1/seat/state", post(state))
        .route("/live/v1/seat/restore", post(restore))
        .route(
            "/live/v1/seat/save",
            post(save).layer(DefaultBodyLimit::max(wire::SAVE_BODY_MAX_BYTES)),
        )
        .route("/live/v1/boot/context", get(boot_context))
        .merge(super::staff::router())
        .layer(DefaultBodyLimit::max(SMALL_BODY_BYTES))
        .with_state(live)
}

pub(crate) fn error(status: StatusCode, code: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error_code": code })),
    )
        .into_response()
}

pub(crate) fn refusal(refusal: Refusal) -> Response {
    match refusal {
        Refusal::Unauthorized => error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Refusal::Forbidden(code) => error(StatusCode::FORBIDDEN, code),
        Refusal::NotFound => error(StatusCode::NOT_FOUND, "not_found"),
        Refusal::Conflict(code) => error(StatusCode::CONFLICT, code),
        Refusal::Invalid(code) => error(StatusCode::BAD_REQUEST, code),
    }
}

pub(crate) fn ok<T: serde::Serialize>(body: T) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn unavailable() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "not_ready")
}

/// The bearer token, when it has the shape tokens have.
fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    let valid = (16..=512).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b));
    valid.then(|| token.to_string())
}

fn peer_key(peer: Option<Extension<Peer>>) -> String {
    peer.map_or_else(|| "unknown".into(), |Extension(Peer(ip))| ip.to_string())
}

/// The blob's associated data: a copy only decrypts as the content it was.
pub(crate) fn blob_aad(sitting: Uuid, attempt: Uuid, digest: &str) -> String {
    format!("tiaris-live-v1/{sitting}/{attempt}/{digest}")
}

async fn join(
    State(live): State<Arc<Live>>,
    peer: Option<Extension<Peer>>,
    headers: HeaderMap,
    Json(request): Json<JoinRequest>,
) -> Response {
    let peer = peer_key(peer);
    if !live.allow(format!("join:{peer}"), 30) {
        return error(StatusCode::TOO_MANY_REQUESTS, "slow_down");
    }
    let Some(token) = bearer(&headers) else {
        return refusal(Refusal::Unauthorized);
    };
    if !wire::is_canonical_mac(&request.mac) {
        return error(StatusCode::BAD_REQUEST, "live_invalid");
    }
    let mut core = live.core.lock().await;
    let now = core.now();
    let Some(sitting) = core.journal.active.as_mut() else {
        return refusal(Refusal::NotFound);
    };
    let before = sitting.clone();
    match sitting.join(&token, &request.mac, Some(peer), now) {
        Ok(session) => match core.persist() {
            Ok(()) => ok(JoinResponse { token: session }),
            Err(err) => {
                warn!(error = %err, "Live join could not be recorded");
                core.journal.active = Some(before);
                unavailable()
            }
        },
        Err(refused) => refusal(refused),
    }
}

async fn state(
    State(live): State<Arc<Live>>,
    headers: HeaderMap,
    Json(_): Json<EmptyRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return refusal(Refusal::Unauthorized);
    };
    let mut core = live.core.lock().await;
    let now = core.now();
    if let Some(sitting) = core.journal.active.as_ref() {
        if let Ok(session) = sitting.seat_session(&token) {
            let id = session.id.clone();
            // Recorded before answering: a hand-over counts from here.
            live.touch(&id, now);
            return match sitting.seat_state(&id, now) {
                Ok(state) => ok(state),
                Err(refused) => refusal(refused),
            };
        }
    }
    match core.journal.farewell_state(&token, now) {
        Some(state) => ok(state),
        None => refusal(Refusal::Unauthorized),
    }
}

async fn restore(
    State(live): State<Arc<Live>>,
    headers: HeaderMap,
    Json(request): Json<RestoreRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return refusal(Refusal::Unauthorized);
    };
    let (store, sitting_id, saved) = {
        let core = live.core.lock().await;
        let Some(sitting) = core.journal.active.as_ref() else {
            return refusal(Refusal::Unauthorized);
        };
        let session = match sitting.seat_session(&token) {
            Ok(session) => session.id.clone(),
            Err(refused) => return refusal(refused),
        };
        match sitting.restore(&session, request.attempt_id, request.generation) {
            Ok(saved) => (core.store.clone(), sitting.sitting_id(), saved),
            Err(refused) => return refusal(refused),
        }
    };
    let Some(saved) = saved else {
        return ok(RestoreResponse {
            sequence: 0,
            files: Vec::new(),
        });
    };
    let files = match (saved.blob.clone(), store) {
        (None, _) => Vec::new(),
        (Some(blob), Some(store)) => {
            let aad = blob_aad(sitting_id, request.attempt_id, &saved.digest);
            match read_files(store, sitting_id, blob, aad, saved.digest.clone()).await {
                Ok(files) => files,
                Err(err) => {
                    warn!(error = %err, "Live copy could not be read for a restore");
                    return unavailable();
                }
            }
        }
        (Some(_), None) => return unavailable(),
    };
    ok(RestoreResponse {
        sequence: saved.sequence,
        files,
    })
}

/// Reads and checks one copy: it must still be the content it was saved as.
pub(crate) async fn read_files(
    store: Arc<super::Store>,
    sitting: Uuid,
    blob: String,
    aad: String,
    digest: String,
) -> anyhow::Result<Vec<HandinFile>> {
    tokio::task::spawn_blocking(move || {
        let plain = store.read_blob(&sitting.to_string(), &blob, &aad)?;
        let files: Vec<HandinFile> = serde_json::from_slice(&plain)?;
        anyhow::ensure!(
            validate_files(&files)?.sha256 == digest,
            "a Live copy does not match its record"
        );
        Ok(files)
    })
    .await?
}

async fn save(
    State(live): State<Arc<Live>>,
    headers: HeaderMap,
    Json(request): Json<SaveRequest>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return refusal(Refusal::Unauthorized);
    };
    let digest = match validate_files(&request.files) {
        Ok(digest) => digest,
        Err(_) => return error(StatusCode::UNPROCESSABLE_ENTITY, "live_invalid"),
    };
    let meta = SaveMeta {
        attempt_id: request.attempt_id,
        generation: request.generation,
        sequence: request.sequence,
        is_final: request.is_final,
        digest,
    };
    // One save per attempt at a time: its copies are pruned under this lock.
    let attempt_lock = live.save_lock(request.attempt_id);
    let _serial = attempt_lock.lock().await;

    let (store, sitting_id, session) = {
        let mut core = live.core.lock().await;
        let now = core.now();
        let session = core
            .journal
            .active
            .as_ref()
            .and_then(|sitting| sitting.seat_session(&token).ok())
            .map(|session| session.id.clone());
        let Some(session) = session else {
            return match core.journal.farewell_save(&token, &meta, now) {
                Some(Ok(receipt)) => ok(receipt),
                Some(Err(refused)) => refusal(refused),
                None => refusal(Refusal::Unauthorized),
            };
        };
        let sitting = core.journal.active.as_ref().expect("checked above");
        match sitting.check_save(&session, &meta, now) {
            Ok(Some(receipt)) => return ok(receipt),
            Ok(None) => {}
            Err(refused) => return refusal(refused),
        }
        let Some(store) = core.store.clone() else {
            return unavailable();
        };
        (store, sitting.sitting_id(), session)
    };

    let name = format!(
        "{}-{}-{}{}",
        request.attempt_id,
        request.sequence,
        if request.is_final { "final-" } else { "" },
        random_token(6)
    );
    let aad = blob_aad(sitting_id, request.attempt_id, &meta.digest.sha256);
    let written = {
        let store = store.clone();
        let name = name.clone();
        let files = request.files;
        tokio::task::spawn_blocking(move || {
            let plain = serde_json::to_vec(&files)?;
            store.write_blob(&sitting_id.to_string(), &name, &aad, &plain)
        })
        .await
    };
    if !matches!(written, Ok(Ok(()))) {
        warn!("Live copy could not be written");
        return unavailable();
    }

    let mut core = live.core.lock().await;
    let now = core.now();
    let Some(sitting) = core
        .journal
        .active
        .as_mut()
        .filter(|sitting| sitting.sitting_id() == sitting_id)
    else {
        store.prune_blobs(&sitting_id.to_string(), &name, &[]);
        return refusal(Refusal::Conflict("not_running"));
    };
    let before = sitting.clone();
    match sitting.commit_save(&session, &meta, Some(name.clone()), now) {
        Ok(receipt) => {
            if let Err(err) = core.persist() {
                // The journal on disk may already name this copy (renamed,
                // directory not synced): keep it until a later save of this
                // attempt commits and prunes.
                warn!(error = %err, "Live journal could not be written");
                core.journal.active = Some(before);
                return unavailable();
            }
            let keep = core
                .journal
                .active
                .as_ref()
                .map(|sitting| sitting.referenced_blobs())
                .unwrap_or_default();
            drop(core);
            store.prune_blobs(
                &sitting_id.to_string(),
                &format!("{}-", request.attempt_id),
                &keep,
            );
            ok(receipt)
        }
        Err(refused) => {
            store.prune_blobs(&sitting_id.to_string(), &name, &[]);
            refusal(refused)
        }
    }
}

#[derive(Deserialize)]
struct ContextQuery {
    mac: String,
}

/// The signed EFI file's boot context: one new boot token for an approved
/// PC of a running sitting. Holding it grants nothing until staff admit the
/// session it joins.
async fn boot_context(
    State(live): State<Arc<Live>>,
    peer: Option<Extension<Peer>>,
    Query(query): Query<ContextQuery>,
) -> Response {
    let peer = peer_key(peer);
    let mac = query.mac.to_ascii_lowercase();
    if !live.allow(format!("context:{peer}"), 20) || !live.allow(format!("context-mac:{mac}"), 6) {
        return error(StatusCode::TOO_MANY_REQUESTS, "slow_down");
    }
    if !wire::is_canonical_mac(&mac) {
        return error(StatusCode::BAD_REQUEST, "live_invalid");
    }
    let mut core = live.core.lock().await;
    let now = core.now();
    let live_now = core
        .journal
        .active
        .as_ref()
        .is_some_and(|sitting| sitting.seat(&mac).is_some() && sitting.boots_live(now));
    if !live_now {
        return refusal(Refusal::NotFound);
    }
    if live.seat_ready(&core).is_err() {
        return unavailable();
    }
    let sitting = core.journal.active.as_mut().expect("checked above");
    let Some((_, token)) = sitting.issue_boot(&mac, now) else {
        return refusal(Refusal::NotFound);
    };
    if core.persist().is_err() {
        return unavailable();
    }
    match live.context_for(&core, &mac, &token) {
        Some(context) => ok(context),
        None => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::{
        custody::{StaffAction, StaffActionKind},
        tests::restarted_with_plan,
        wire::tests::file,
    };
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    const A1: &str = "02:00:00:00:00:01";

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let response = app.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            headers,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn post(app: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, _, body) = send(app, request).await;
        (status, body)
    }

    #[tokio::test]
    async fn a_seat_joins_waits_for_staff_then_saves_and_restores() {
        let (dir, config) = restarted_with_plan(-5);
        let live = Arc::new(Live::new(&config));
        let app = router(live.clone());
        let boot = {
            let mut core = live.core.lock().await;
            let now = core.now();
            let sitting = core.journal.active.as_mut().unwrap();
            sitting.issue_boot(A1, now).unwrap().1
        };
        let (status, joined) = post(&app, "/live/v1/seat/join", &boot, json!({"mac": A1})).await;
        assert_eq!(status, StatusCode::OK);
        let token = joined["token"].as_str().unwrap().to_string();
        let again = post(&app, "/live/v1/seat/join", &boot, json!({"mac": A1})).await;
        assert_eq!(
            again.0,
            StatusCode::UNAUTHORIZED,
            "a boot token is used once"
        );

        let (_, state) = post(&app, "/live/v1/seat/state", &token, json!({})).await;
        assert_eq!(
            (state["attempt_id"].clone(), state["phase"].clone()),
            (Value::Null, json!("waiting"))
        );
        {
            let contacts = live.contacts();
            let mut core = live.core.lock().await;
            let now = core.now();
            let admit = StaffAction {
                id: "admit-a1".into(),
                kind: StaffActionKind::Admit {
                    mac: A1.into(),
                    session: None,
                    pc_off: false,
                },
            };
            let sitting = core.journal.active.as_mut().unwrap();
            sitting
                .staff_action(&admit, "staff", &contacts, now)
                .unwrap();
            core.persist().unwrap();
        }
        let (_, state) = post(&app, "/live/v1/seat/state", &token, json!({})).await;
        assert_eq!(state["phase"], "running");
        assert_eq!(state["generation"], 1);
        assert!(state["policy"].is_object());
        let attempt = state["attempt_id"].as_str().unwrap().to_string();

        let files = vec![file("Exam.odt", b"my answer")];
        let save = json!({"attempt_id": attempt, "generation": 1, "sequence": 1, "is_final": false, "files": files});
        let (status, receipt) = post(&app, "/live/v1/seat/save", &token, save.clone()).await;
        assert_eq!(
            (status, receipt["sequence"].clone()),
            (StatusCode::OK, json!(1))
        );
        assert_eq!(
            post(&app, "/live/v1/seat/save", &token, save).await.1,
            receipt
        );
        let restore = json!({"attempt_id": attempt, "generation": 1});
        let (_, restored) = post(&app, "/live/v1/seat/restore", &token, restore).await;
        assert_eq!(restored["sequence"], 1);
        assert_eq!(restored["files"], json!(files));

        let mut wrong = file("Exam.odt", b"x");
        wrong.sha256 = "0".repeat(64);
        let bad = json!({"attempt_id": attempt, "generation": 1, "sequence": 2, "is_final": false, "files": [wrong]});
        assert_eq!(
            post(&app, "/live/v1/seat/save", &token, bad).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let stale = json!({"attempt_id": attempt, "generation": 2, "sequence": 2, "is_final": false, "files": []});
        let (status, refused) = post(&app, "/live/v1/seat/save", &token, stale).await;
        assert_eq!(
            (status, refused["error_code"].clone()),
            (StatusCode::CONFLICT, json!("stale_generation"))
        );
        assert_eq!(
            post(&app, "/live/v1/seat/state", &"x".repeat(43), json!({}))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        // The acknowledged save survives a restart, sealed on disk.
        let restarted = Live::new(&config);
        let core = restarted.core.lock().await;
        let sitting = core.journal.active.as_ref().unwrap();
        let kept = sitting.attempts[0].checkpoint.as_ref().unwrap();
        assert_eq!(kept.sequence, 1);
        let blobs = config
            .live
            .state_dir
            .join("blobs")
            .join(sitting.sitting_id().to_string());
        for entry in std::fs::read_dir(blobs).unwrap() {
            let raw = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!raw.windows(9).any(|w| w == b"my answer"));
        }
        drop(core);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn staff_sign_in_once_with_a_code_from_it() {
        let (dir, config) = restarted_with_plan(30);
        let code = crate::live::issue_staff_code(&config, "IT desk", 1).unwrap();
        let live = Arc::new(Live::new(&config));
        let app = router(live);
        let enroll = |marked: bool| {
            let mut request =
                Request::post("/live/staff/v1/enroll").header("content-type", "application/json");
            if marked {
                request = request.header("x-tiaris-live", "1");
            }
            request
                .body(Body::from(
                    json!({"code": code, "name": "Ms Example"}).to_string(),
                ))
                .unwrap()
        };
        assert_eq!(
            send(&app, enroll(false)).await.0,
            StatusCode::FORBIDDEN,
            "only the page itself"
        );
        let (status, headers, _) = send(&app, enroll(true)).await;
        assert_eq!(status, StatusCode::OK);
        let cookie = headers[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(
            cookie.contains("HttpOnly")
                && cookie.contains("Secure")
                && cookie.contains("SameSite=Strict")
        );
        assert_eq!(
            send(&app, enroll(true)).await.0,
            StatusCode::UNAUTHORIZED,
            "a code works once"
        );

        let session = cookie.split(';').next().unwrap().to_string();
        let overview = |cookie: Option<&str>| {
            let mut request = Request::get("/live/staff/v1/overview");
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            request.body(Body::empty()).unwrap()
        };
        assert_eq!(send(&app, overview(None)).await.0, StatusCode::UNAUTHORIZED);
        let (status, _, view) = send(&app, overview(Some(&session))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(view["sitting"]["phase"], "prepared");
        assert_eq!(view["sitting"]["seats"].as_array().unwrap().len(), 3);

        let cancel = |sitting_id: &serde_json::Value, foreign: bool| {
            let mut request = Request::post("/live/staff/v1/action")
                .header("content-type", "application/json")
                .header("x-tiaris-live", "1")
                .header(header::COOKIE, &session);
            if foreign {
                request = request.header(header::ORIGIN, "https://evil.example");
            }
            request
                .body(Body::from(
                    json!({"sitting_id": sitting_id, "id": "c1", "type": "cancel"}).to_string(),
                ))
                .unwrap()
        };
        let current = &view["sitting"]["id"];
        assert_eq!(
            send(&app, cancel(current, true)).await.0,
            StatusCode::FORBIDDEN,
            "another origin"
        );
        assert_eq!(
            send(&app, cancel(&json!(uuid::Uuid::nil()), false)).await.0,
            StatusCode::CONFLICT,
            "an older sitting still on screen cannot cancel the current sitting"
        );
        let cancel = cancel(current, false);
        let (status, _, applied) = send(&app, cancel).await;
        assert_eq!(
            (status, applied["applied"].clone()),
            (StatusCode::OK, json!(true))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
