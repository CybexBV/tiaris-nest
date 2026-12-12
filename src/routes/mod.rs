pub mod boot;
pub mod files;
pub mod usb_installer;

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower_http::trace::TraceLayer;

use crate::{AppState, netboot};

const REQUEST_BODY_LIMIT_BYTES: usize = 1024;
const CONTENT_SECURITY_POLICY: &str = concat!(
    "default-src 'none'; ",
    "base-uri 'none'; ",
    "frame-ancestors 'none'; ",
    "form-action 'self'"
);

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route(LIVENESS_PATH, get(live))
        .route("/healthz/pxe", get(crate::pxe_discovery::candidate))
        .route("/boot", get(boot::boot_root))
        .route("/boot.ipxe", get(boot::boot_root))
        .route("/boot/:mac", get(boot::boot_mac))
        .route("/boot/:mac/kexec.json", get(boot::boot_kexec))
        .route("/boot/by-serial/:serial", get(boot::boot_serial))
        .route("/boot/select/:profile_id", get(boot::boot_select_profile))
        .route("/usb-installer/v1/boot", get(usb_installer::usb_boot))
        .route("/usb-installer/v1/runtime", get(usb_installer::usb_runtime))
        .route("/files/*path", get(files::boot_file))
        .route("/cache/*path", get(files::cache_file))
        .route(
            "/netboot/:bundle_sha256/:component",
            get(netboot::serve_component),
        )
        .route(
            "/boot-session/:session_id/context.cpio",
            get(netboot::serve_context),
        )
        .route(
            "/live/v1/image/:key/:component",
            get(crate::live::serve_image),
        )
        .route(
            "/live/v1/boot/:session/context.cpio",
            get(crate::live::serve_boot_context),
        )
        .layer(DefaultBodyLimit::max(REQUEST_BODY_LIMIT_BYTES))
        .layer(middleware::from_fn(add_security_headers))
        .layer(TraceLayer::new_for_http().make_span_with(request_trace_span))
        // Outermost, so a download counts until its last byte is sent.
        .layer(middleware::from_fn(crate::activity::track))
        .with_state(state)
}

fn request_trace_span(request: &Request<Body>) -> tracing::Span {
    tracing::debug_span!(
        target: "tower_http::trace",
        "request",
        method = %request.method(),
        path = %request_trace_path(request.uri()),
        version = ?request.version(),
    )
}

fn request_trace_path(uri: &Uri) -> &str {
    if uri.path().starts_with("/boot-session/") {
        "/boot-session/:session_id/context.cpio"
    } else {
        uri.path()
    }
}

/// Answered by the server alone: no state, lock, database or other service.
/// The systemd watchdog asks it (`server_answers`).
const LIVENESS_PATH: &str = "/healthz/live";
const LIVENESS_TIMEOUT: Duration = Duration::from_secs(10);

async fn live() -> &'static str {
    "ok\n"
}

/// Whether the HTTP server at `target` answers its liveness request in time.
pub async fn server_answers(target: SocketAddr) -> bool {
    server_answers_within(target, LIVENESS_TIMEOUT).await
}

async fn server_answers_within(target: SocketAddr, timeout: Duration) -> bool {
    let request = async {
        let mut stream = tokio::net::TcpStream::connect(target).await?;
        stream
            .write_all(
                format!(
                    "GET {LIVENESS_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut head = [0_u8; 12];
        stream.read_exact(&mut head).await?;
        std::io::Result::Ok(head.starts_with(b"HTTP/1.1 200"))
    };
    matches!(tokio::time::timeout(timeout, request).await, Ok(Ok(true)))
}

#[derive(Deserialize)]
struct HealthQuery {
    tiaris_fresh: Option<String>,
    /// Leaves PXE discovery out of the answer. The updater asks this of a
    /// candidate whose predecessor did not answer network starts either
    /// (`generation_update.await_health`).
    tiaris_without_pxe: Option<String>,
}

async fn healthz(
    State(state): State<AppState>,
    Query(query): Query<HealthQuery>,
    headers: HeaderMap,
    connect: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    let fresh = matches!(query.tiaris_fresh.as_deref(), Some("1"))
        && is_direct_loopback_request(&headers, connect.map(|value| value.0));
    let readiness = if fresh {
        crate::readiness::probe_fresh(&state).await
    } else {
        crate::readiness::probe(&state).await
    };
    let discovery_ready = query.tiaris_without_pxe.as_deref() == Some("1")
        || !crate::appliance::is_managed_appliance()
        || crate::pxe_discovery::status()
            .get("status")
            .and_then(serde_json::Value::as_str)
            == Some("active");
    if readiness.ready && discovery_ready {
        ([(header::CONTENT_TYPE, "text/plain")], "ok\n").into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/plain")],
            "not ready\n",
        )
            .into_response()
    }
}

/// The address of the client nginx served. nginx sets `X-Forwarded-For` to
/// the client's own address and drops what the client sent
/// (`nixos-appliance/module.nix`), so this is known only for a request that
/// reached the daemon on loopback with that header.
pub(crate) fn forwarded_client(headers: &HeaderMap, connect: Option<SocketAddr>) -> Option<IpAddr> {
    if !connect.is_some_and(|address| address.ip().is_loopback()) {
        return None;
    }
    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())?
        .split(',')
        .rev()
        .find_map(|part| part.trim().parse::<IpAddr>().ok())
}

/// The client's own port, which nginx sets from its connection
/// (`nixos-appliance/nginx.nix`) as it does `X-Forwarded-For`.
const CLIENT_PORT_HEADER: &str = "x-tiaris-client-port";

/// The client end of the connection nginx served this request on, known only
/// as `forwarded_client` is.
pub(crate) fn forwarded_connection(
    headers: &HeaderMap,
    connect: Option<SocketAddr>,
) -> Option<SocketAddr> {
    let port = headers
        .get(CLIENT_PORT_HEADER)
        .and_then(|value| value.to_str().ok())?
        .trim()
        .parse::<u16>()
        .ok()?;
    Some(SocketAddr::new(
        forwarded_client(headers, connect)?.to_canonical(),
        port,
    ))
}

/// A request this Nest made to itself, such as its readiness check of the
/// boot URL: nginx served it to a loopback address, which no computer has.
/// Only the address decides; a marker such as `tiaris_check=1` never makes a
/// computer's request the Nest's own. A loopback request that did not pass
/// nginx says nothing about its client and is not counted as the Nest's own.
pub(crate) fn is_own_request(headers: &HeaderMap, connect: Option<SocketAddr>) -> bool {
    forwarded_client(headers, connect).is_some_and(|client| client.is_loopback())
}

fn is_direct_loopback_request(headers: &HeaderMap, connect: Option<SocketAddr>) -> bool {
    connect
        .map(|address| address.ip().is_loopback())
        .unwrap_or(false)
        && !headers.contains_key("forwarded")
        && !headers.contains_key("x-forwarded-for")
}

async fn add_security_headers(req: Request<Body>, next: Next) -> Response {
    let mut response = next.run(req).await;
    apply_security_headers(response.headers_mut());
    response
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::SocketAddr,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use axum::{
        Router,
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::{HeaderMap, HeaderValue, Request, StatusCode},
    };
    use tower::ServiceExt;

    use crate::boot_identity::uuid_fingerprint;
    use crate::models::{BootProfileType, CreateBootProfileRequest, CreateDeviceRequest};
    use crate::{AppState, config::AppConfig, db};

    use super::{
        CONTENT_SECURITY_POLICY, REQUEST_BODY_LIMIT_BYTES, apply_security_headers,
        is_direct_loopback_request, request_trace_path, router,
    };

    #[tokio::test]
    async fn liveness_needs_an_answer_from_the_server_itself() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let answering = listener.local_addr().unwrap();
        let app = Router::new().route(super::LIVENESS_PATH, axum::routing::get(super::live));
        tokio::spawn(async move { axum::serve(listener, app).await });
        assert!(super::server_answers_within(answering, Duration::from_secs(5)).await);

        // A hung server accepts the connection and never answers.
        let hung = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = hung.local_addr().unwrap();
        tokio::spawn(async move {
            let _held = hung.accept().await;
            std::future::pending::<()>().await
        });
        assert!(!super::server_answers_within(silent, Duration::from_millis(300)).await);
    }

    #[test]
    fn request_body_limit_is_explicit_and_bounded() {
        assert_eq!(REQUEST_BODY_LIMIT_BYTES, 1024);
    }

    #[test]
    fn security_headers_are_applied() {
        let mut headers = HeaderMap::new();

        apply_security_headers(&mut headers);

        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("content-security-policy").unwrap(),
            CONTENT_SECURITY_POLICY
        );
        assert!(headers.get("cache-control").is_none());
    }

    #[test]
    fn request_trace_path_omits_query_string() {
        let uri = "/boot.ipxe?mac=aa:bb:cc:dd:ee:ff&serial=sensitive"
            .parse()
            .unwrap();

        assert_eq!(request_trace_path(&uri), "/boot.ipxe");
    }

    #[test]
    fn uncached_health_probe_is_available_only_directly_from_loopback() {
        let direct: SocketAddr = "127.0.0.1:50200".parse().unwrap();
        let remote: SocketAddr = "192.0.2.55:50200".parse().unwrap();
        let mut headers = HeaderMap::new();

        assert!(is_direct_loopback_request(&headers, Some(direct)));
        assert!(!is_direct_loopback_request(&headers, Some(remote)));
        assert!(!is_direct_loopback_request(&headers, None));

        headers.insert("x-forwarded-for", HeaderValue::from_static("127.0.0.1"));
        assert!(!is_direct_loopback_request(&headers, Some(direct)));
        headers.remove("x-forwarded-for");
        headers.insert("forwarded", HeaderValue::from_static("for=127.0.0.1"));
        assert!(!is_direct_loopback_request(&headers, Some(direct)));
    }

    #[tokio::test]
    async fn managed_only_router_drops_local_management_but_keeps_boot_routes() {
        let state = test_state().await;
        let app = router(state);

        let login = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::NOT_FOUND);

        let api = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(api.status(), StatusCode::NOT_FOUND);

        let health = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let boot = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/boot.ipxe?tiaris_check=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(boot.status(), StatusCode::OK);
        let boot_body = to_bytes(boot.into_body(), 64 * 1024).await.unwrap();
        assert!(boot_body.starts_with(b"#!ipxe"));

        let file = app
            .oneshot(
                Request::builder()
                    .uri("/files/probe.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(file.status(), StatusCode::OK);
        let file_body = to_bytes(file.into_body(), 1024).await.unwrap();
        assert_eq!(&file_body[..], b"probe\n");
    }

    #[tokio::test]
    async fn trusted_loopback_self_probe_does_not_record_a_boot_event() {
        let state = test_state().await;
        let app = router(state.clone());
        let mut request = Request::builder()
            .uri("/boot.ipxe?tiaris_check=1")
            .header("x-forwarded-for", "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:50200".parse::<SocketAddr>().unwrap(),
        ));

        let response = app.oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            db::list_boot_events(&state.db, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn failed_automatic_enrollment_keeps_the_mac_fresh_for_a_safe_retry() {
        let state = test_state().await;
        db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Default Enrollment".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(true),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let app = router(state.clone());

        // The test state intentionally has no verified installer bundle. The
        // request therefore fails closed after choosing enrollment. Its
        // discovery-only row must be rolled back so a later retry can recover
        // automatically once the runtime becomes ready.
        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/boot/aa-bb-cc-dd-ee-ff")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            db::get_device_by_mac(&state.db, "aa:bb:cc:dd:ee:ff")
                .await
                .unwrap()
                .is_none()
        );

        let retry = app
            .oneshot(
                Request::builder()
                    .uri("/boot/aa-bb-cc-dd-ee-ff")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            db::get_device_by_mac(&state.db, "aa:bb:cc:dd:ee:ff")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn known_unassigned_mac_probes_local_disk_and_retains_the_menu_fallback() {
        let state = test_state().await;
        db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Default Enrollment".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(true),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        db::create_device(
            &state.db,
            CreateDeviceRequest {
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap();
        let app = router(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/boot/aa-bb-cc-dd-ee-ff")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(
            to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains(
            ":known_local_efi\nsanboot --no-describe --drive 0x80 || goto known_local_efi_handoff\ngoto end\n:known_local_efi_handoff\necho Returning control to UEFI for the next boot entry\nset tiaris-local-handoff 1\nexit 1"
        ));
        assert!(!body.contains("sanboot --drive 0"));
        assert!(body.contains("item profile_"));
        assert!(body.contains("Default Enrollment"));
    }

    async fn boot_body(app: Router, uri: &str) -> (StatusCode, String) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn default_enrollment_and_laptop(state: &AppState, serial: &str) -> i64 {
        db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Default Enrollment".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(true),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let custom = db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Assigned Script".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: Some("#!ipxe\necho assigned to laptop A\n".to_string()),
            },
        )
        .await
        .unwrap();
        db::create_device(
            &state.db,
            CreateDeviceRequest {
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                hostname: None,
                serial_number: Some(serial.to_string()),
                notes: None,
                tags: None,
                default_profile_id: Some(custom.id),
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap()
        .id
    }

    #[tokio::test]
    async fn another_laptop_on_a_shared_adapter_gets_the_menu_not_the_registered_assignment() {
        let state = test_state().await;
        let laptop_a = default_enrollment_and_laptop(&state, "5CG1234AAA").await;

        // Not the assigned script, no local-disk probe, and no automatic
        // enrollment (which fails closed in this state without a bundle).
        // autoexec.ipxe sends `${serial:hexraw}`: "5CG1234BBB".
        let (status, body) = boot_body(
            router(state.clone()),
            "/boot/aa-bb-cc-dd-ee-ff?serial_hex=35434731323334424242",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains("assigned to laptop A"));
        assert!(!body.contains("known_local"));
        assert!(body.contains("item --gap This network adapter is registered to another computer"));
        assert!(body.contains("item profile_"));
        assert!(body.contains("serial=5CG1234BBB"));

        let row = db::get_device(&state.db, laptop_a).await.unwrap();
        assert_eq!(row.serial_number.as_deref(), Some("5CG1234AAA"));
        assert!(row.last_seen_at.is_none());
        let events = db::list_boot_events(&state.db, 10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].device_id, None);
        assert!(!events[0].known_device);
        assert_eq!(events[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(events[0].serial_number.as_deref(), Some("5CG1234BBB"));
    }

    #[tokio::test]
    async fn the_registered_laptop_or_one_without_a_usable_serial_keeps_its_assignment() {
        let state = test_state().await;
        default_enrollment_and_laptop(&state, "5CG1234AAA").await;

        for uri in [
            "/boot/aa-bb-cc-dd-ee-ff?serial_hex=35636731323334616161",
            "/boot/aa-bb-cc-dd-ee-ff?serial=5cg1234aaa",
            "/boot/aa-bb-cc-dd-ee-ff?serial_hex=",
            "/boot/aa-bb-cc-dd-ee-ff?serial=",
            "/boot/aa-bb-cc-dd-ee-ff?serial=Default%20string",
            "/boot/aa-bb-cc-dd-ee-ff",
        ] {
            let (status, body) = boot_body(router(state.clone()), uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert!(body.contains("assigned to laptop A"), "{uri}");
        }
    }

    #[tokio::test]
    async fn menu_selection_by_another_laptop_is_not_recorded_on_the_registered_row() {
        let state = test_state().await;
        let laptop_a = default_enrollment_and_laptop(&state, "5CG1234AAA").await;
        let tools = db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Diagnostics".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: Some("#!ipxe\necho diagnostics\n".to_string()),
            },
        )
        .await
        .unwrap();

        let (status, body) = boot_body(
            router(state.clone()),
            &format!(
                "/boot/select/{}?mac=aa%3Abb%3Acc%3Add%3Aee%3Aff&serial=5CG1234BBB",
                tools.id
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("echo diagnostics"));

        let row = db::get_device(&state.db, laptop_a).await.unwrap();
        assert_eq!(row.last_selected_profile_id, None);
        assert!(row.last_seen_at.is_none());
        let events = db::list_boot_events(&state.db, 10).await.unwrap();
        assert_eq!(events[0].device_id, None);
        assert_eq!(events[0].selected_profile_id, Some(tools.id));
    }

    const UUID_A: &str = "4c4c4544-0042-3510-8051-b4c04f4e3732";
    const UUID_B: &str = "6a1e2f3c-9b8d-4e7f-a1b2-c3d4e5f60718";
    const UUID_INSTALLED: &str = "8f2d4c6a-1b3e-4d5f-9a7b-0c1d2e3f4a5b";
    const UUID_INSTALLING: &str = "2b4d6f8a-0c1e-4a3b-8d5f-7e9a1b2c3d4e";

    /// The dock's MAC is registered to laptop L1 (the first one through it);
    /// Manage armed a reinstall of laptop A on it and names A's UUID.
    async fn reinstall_armed_on_a_shared_dock(state: &AppState) -> (i64, i64) {
        let laptop_l1 = default_enrollment_and_laptop(state, "5CG1234AAA").await;
        let reinstall = db::create_profile(
            &state.db,
            CreateBootProfileRequest {
                name: "Tiaris workstation installer".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(true),
                raw_script: Some("#!ipxe\necho reinstall laptop A\n".to_string()),
            },
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE devices SET one_time_profile_id = ?, managed_device_id = 'dev_laptop_a',
                    reinstall_request_id = 'req-a'
             WHERE id = ?",
        )
        .bind(reinstall.id)
        .bind(laptop_l1)
        .execute(&state.db)
        .await
        .unwrap();
        let record = crate::boot_machines::Record {
            reinstalls: [(
                "req-a".to_string(),
                crate::boot_machines::ReinstallMachine {
                    fingerprints: vec![uuid_fingerprint(UUID_A)],
                    required: true,
                },
            )]
            .into(),
            machines: [
                (uuid_fingerprint(UUID_INSTALLED), true),
                (uuid_fingerprint(UUID_INSTALLING), false),
            ]
            .into(),
            machines_complete: false,
        };
        crate::boot_machines::save(&state.config.paths.data_dir, &record)
            .await
            .unwrap();
        (laptop_l1, reinstall.id)
    }

    #[tokio::test]
    async fn a_reinstall_on_a_shared_dock_starts_only_on_the_laptop_it_is_for() {
        let state = test_state().await;
        let (row, reinstall) = reinstall_armed_on_a_shared_dock(&state).await;

        // Laptop B, and a boot without a UUID even with the row's serial,
        // are not laptop A: the menu, and the reinstall stays armed.
        for uri in [
            format!("/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234BBB&uuid={UUID_B}"),
            "/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234AAA&uuid=".to_string(),
            "/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234AAA".to_string(),
        ] {
            let (status, body) = boot_body(router(state.clone()), &uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert!(!body.contains("reinstall laptop A"), "{uri}");
            assert!(!body.contains("assigned to laptop A"), "{uri}");
            assert!(body.contains("item profile_"), "{uri}");
            let device = db::get_device(&state.db, row).await.unwrap();
            assert_eq!(device.one_time_profile_id, Some(reinstall), "{uri}");
            assert_eq!(device.serial_number.as_deref(), Some("5CG1234AAA"));
        }

        // Laptop A gets its reinstall although the dock is registered to L1.
        let (status, body) = boot_body(
            router(state.clone()),
            &format!(
                "/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234CCC&uuid={}",
                UUID_A.to_uppercase()
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("reinstall laptop A"));
        let device = db::get_device(&state.db, row).await.unwrap();
        assert_eq!(device.one_time_profile_id, None);
        assert_eq!(device.last_selected_profile_id, Some(reinstall));
        assert_eq!(device.serial_number.as_deref(), Some("5CG1234AAA"));

        // Its next start never gets laptop L1's own assignment.
        let (_, again) = boot_body(
            router(state.clone()),
            &format!("/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234CCC&uuid={UUID_A}"),
        )
        .await;
        assert!(!again.contains("assigned to laptop A"));
        assert!(again.contains("known_local"));
        // Nor does a request without a MAC that names L1's serial alone get
        // the reinstall.
        sqlx::query("UPDATE devices SET one_time_profile_id = ? WHERE id = ?")
            .bind(reinstall)
            .bind(row)
            .execute(&state.db)
            .await
            .unwrap();
        let (_, macless) = boot_body(router(state.clone()), "/boot.ipxe?serial=5CG1234AAA").await;
        assert!(!macless.contains("reinstall laptop A"));
        let device = db::get_device(&state.db, row).await.unwrap();
        assert_eq!(device.one_time_profile_id, Some(reinstall));
    }

    #[tokio::test]
    async fn a_reinstall_menu_choice_by_another_laptop_is_not_recorded_on_the_dock() {
        let state = test_state().await;
        let (row, _) = reinstall_armed_on_a_shared_dock(&state).await;
        let enrollment = db::list_profiles(&state.db)
            .await
            .unwrap()
            .into_iter()
            .find(|profile| profile.name == "Assigned Script")
            .unwrap();

        let (status, _) = boot_body(
            router(state.clone()),
            &format!(
                "/boot/select/{}?mac=aa%3Abb%3Acc%3Add%3Aee%3Aff&serial=5CG1234AAA&uuid={UUID_B}",
                enrollment.id
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let device = db::get_device(&state.db, row).await.unwrap();
        assert_eq!(device.last_selected_profile_id, None);
        let events = db::list_boot_events(&state.db, 10).await.unwrap();
        assert_eq!(events[0].device_id, None);
    }

    #[tokio::test]
    async fn laptops_tiaris_knows_on_a_shared_dock_start_as_on_their_own_adapter() {
        let state = test_state().await;
        reinstall_armed_on_a_shared_dock(&state).await;
        let notice = "This network adapter is registered to another computer";

        // Installed: its local disk first, as on its own adapter.
        let (_, installed) = boot_body(
            router(state.clone()),
            &format!("/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234DDD&uuid={UUID_INSTALLED}"),
        )
        .await;
        assert!(installed.contains("known_local"));
        assert!(!installed.contains(notice));
        assert!(!installed.contains("reinstall laptop A"));

        // Being installed: the installer, not the menu. This state has no
        // verified installer runtime, so the installer fails closed.
        let (status, installing) = boot_body(
            router(state.clone()),
            &format!("/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234EEE&uuid={UUID_INSTALLING}"),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!installing.contains("item profile_"));

        // Tiaris cannot say (no system UUID): the menu with the notice.
        let (_, unknown) = boot_body(
            router(state.clone()),
            "/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234FFF",
        )
        .await;
        assert!(unknown.contains(notice));
        assert!(unknown.contains("&uuid=${uuid} ||"));
        // So does a computer the cut list does not name.
        let (_, unlisted) = boot_body(
            router(state.clone()),
            &format!("/boot/aa-bb-cc-dd-ee-ff?serial=5CG1234FFF&uuid={UUID_B}"),
        )
        .await;
        assert!(unlisted.contains(notice));
    }

    #[tokio::test]
    async fn a_laptop_this_nest_knows_from_another_adapter_gets_no_notice() {
        let state = test_state().await;
        default_enrollment_and_laptop(&state, "5CG1234AAA").await;
        db::create_device(
            &state.db,
            CreateDeviceRequest {
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                hostname: None,
                serial_number: Some("5CG1234BBB".to_string()),
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap();

        let (status, body) = boot_body(
            router(state.clone()),
            "/boot/aa-bb-cc-dd-ee-ff?serial=5cg1234bbb",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains("This network adapter is registered to another computer"));
        assert!(!body.contains("assigned to laptop A"));
        assert!(!body.contains("known_local"));
        assert!(body.contains("set menu-timeout 15000"));
    }

    #[tokio::test]
    async fn cache_route_hands_only_static_binary_cache_members_to_nginx() {
        let state = test_state().await;
        let cache_root = state.config.cache.root_dir.clone();
        let store_hash = "0".repeat(32);
        let file_hash = "1".repeat(52);
        fs::create_dir_all(cache_root.join("nar")).unwrap();
        fs::write(cache_root.join("nix-cache-info"), b"cache-info").unwrap();
        fs::write(cache_root.join(format!("{store_hash}.narinfo")), b"narinfo").unwrap();
        fs::write(
            cache_root.join(format!("nar/{file_hash}.nar.xz")),
            b"compressed-nar",
        )
        .unwrap();
        fs::write(cache_root.join("cache-priv-key.pem"), b"private-key").unwrap();
        let app = router(state);

        for (path, cache_control) in [
            ("nix-cache-info".to_string(), "public, max-age=60"),
            (format!("{store_hash}.narinfo"), "public, max-age=60"),
            (
                format!("nar/{file_hash}.nar.xz"),
                "public, max-age=31536000, immutable",
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/cache/{path}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers().get("cache-control").unwrap(),
                cache_control
            );
            assert_eq!(
                response.headers()["x-accel-redirect"],
                format!("/_tiaris/cache/{path}").as_str()
            );
            assert!(
                to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }

        for path in [
            "/cache/cache-priv-key.pem",
            "/cache/manifest.json",
            "/cache/nar/not-a-cache-member.txt",
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert!(!response.headers().contains_key("x-accel-redirect"));
        }
    }

    #[tokio::test]
    async fn cache_route_counts_served_bytes_and_misses_for_the_nest_report() {
        let state = test_state().await;
        let cache_root = state.config.cache.root_dir.clone();
        let store_hash = "2".repeat(32);
        let missing_store_hash = "3".repeat(32);
        let file_hash = "4".repeat(52);
        fs::create_dir_all(cache_root.join("nar")).unwrap();
        fs::write(
            cache_root.join(format!("{store_hash}.narinfo")),
            vec![b'n'; 300],
        )
        .unwrap();
        fs::write(
            cache_root.join(format!("nar/{file_hash}.nar.zst")),
            vec![b'z'; 1000],
        )
        .unwrap();
        fs::write(cache_root.join("manifest.json"), b"{}").unwrap();
        let app = router(state.clone());
        let get = |path: String, range: Option<&'static str>| {
            let mut builder = Request::builder().uri(path);
            if let Some(range) = range {
                builder = builder.header("range", range);
            }
            builder.body(Body::empty()).unwrap()
        };

        let full = app
            .clone()
            .oneshot(get(format!("/cache/{store_hash}.narinfo"), None))
            .await
            .unwrap();
        assert_eq!(full.status(), StatusCode::OK);
        // nginx applies the range to the file it was handed.
        let partial = app
            .clone()
            .oneshot(get(
                format!("/cache/nar/{file_hash}.nar.zst"),
                Some("bytes=100-349"),
            ))
            .await
            .unwrap();
        assert!(partial.headers().contains_key("x-accel-redirect"));
        let unsatisfiable = app
            .clone()
            .oneshot(get(
                format!("/cache/nar/{file_hash}.nar.zst"),
                Some("bytes=5000-"),
            ))
            .await
            .unwrap();
        assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let missing_member = app
            .clone()
            .oneshot(get(format!("/cache/{missing_store_hash}.narinfo"), None))
            .await
            .unwrap();
        assert_eq!(missing_member.status(), StatusCode::NOT_FOUND);
        for garbage in ["/cache/manifest.json", "/cache/nar/not-a-member.txt"] {
            let response = app
                .clone()
                .oneshot(get(garbage.to_string(), None))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{garbage}");
        }

        let snapshot = state.cache_egress.snapshot();
        assert_eq!(
            snapshot.served_bytes_total, 550,
            "full narinfo (300) plus the 250-byte range"
        );
        assert_eq!(snapshot.served_requests_total, 2);
        assert_eq!(
            snapshot.missing_requests_total, 1,
            "only the well-formed missing member is a miss; garbage paths and 416 are not counted"
        );
        assert!(
            chrono::DateTime::parse_from_rfc3339(&snapshot.counters_since).is_ok(),
            "{}",
            snapshot.counters_since
        );
    }

    async fn test_state() -> AppState {
        let root = temp_test_dir("tiaris-nest-router");
        let config_path = root.join("config.toml");
        let www = root.join("www");
        fs::create_dir_all(&www).unwrap();
        fs::write(www.join("probe.txt"), "probe\n").unwrap();
        fs::write(
            &config_path,
            format!(
                r#"
[server]
listen_addr = "127.0.0.1:8080"
public_base_url = "http://boot.example"

[paths]
data_dir = "{root}/data"
database_path = "{root}/data/tiaris-nest.sqlite"
boot_assets_dir = "{root}/www"
static_dir = "{root}/www/assets"
tftp_dir = "{root}/tftp"

[build]
work_dir = "{root}/build/work"
output_dir = "{root}/build/outputs"

[cache]
root_dir = "{root}/www/cache"
private_key_path = "{root}/cache/cache-priv-key.pem"
public_key_path = "{root}/cache/cache-pub-key.pem"

[manage]
state_path = "{root}/manage-state.json"
"#,
                root = root.display()
            ),
        )
        .unwrap();
        let config = AppConfig::load(&config_path).unwrap();
        db::ensure_directories(&config).unwrap();
        let pool = db::connect(&config).await.unwrap();
        db::migrate(&pool).await.unwrap();
        AppState::new(config, pool)
    }

    fn temp_test_dir(label: &str) -> PathBuf {
        static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        for _ in 0..100 {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("{label}-{}-{unique}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create router test directory {}: {error}", path.display()),
            }
        }
        panic!("failed to allocate a unique router test directory")
    }
}
