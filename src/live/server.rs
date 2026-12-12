//! The LAN HTTPS listener for seats and staff (`live.listen_addr`, 8443).
//! It binds once the Nest is opted in and serves with the provisioned
//! certificate; a replaced certificate applies to new connections.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, header},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, info, warn};

use super::{Live, seat};

const MAX_CONNECTIONS: usize = 256;
const HANDSHAKE_SECONDS: u64 = 10;
const HEADER_SECONDS: u64 = 15;
/// A save of 20 MiB on a slow wired link still fits.
const CONNECTION_SECONDS: u64 = 15 * 60;

pub(crate) async fn run(live: Arc<Live>) {
    let addr: SocketAddr = match live.config.listen_addr.parse() {
        Ok(addr) => addr,
        Err(_) => return,
    };
    // Bind only once the Nest is opted in: a Nest without Live opens no port.
    let listener = loop {
        if live.engaged() {
            match TcpListener::bind(addr).await {
                Ok(listener) => break listener,
                Err(error) => warn!(error = %error, %addr, "Tiaris Live cannot listen yet"),
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    info!(%addr, "Tiaris Live listens for seats and staff");
    live.listening
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let app = seat::router(live.clone()).layer(axum::middleware::map_response(security_headers));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                debug!(error = %error, "Live accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(config) = live.tls_server_config() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let acceptor = TlsAcceptor::from(config);
            let handshake = tokio::time::timeout(
                Duration::from_secs(HANDSHAKE_SECONDS),
                acceptor.accept(stream),
            );
            let Ok(Ok(tls)) = handshake.await else {
                return;
            };
            let service =
                hyper::service::service_fn(move |mut request: Request<hyper::body::Incoming>| {
                    request.extensions_mut().insert(seat::Peer(peer.ip()));
                    let app = app.clone();
                    async move { app.oneshot(request.map(Body::new)).await }
                });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(HEADER_SECONDS))
                .serve_connection(TokioIo::new(tls), service);
            let _ = tokio::time::timeout(Duration::from_secs(CONNECTION_SECONDS), connection).await;
        });
    }
}

async fn security_headers(mut response: axum::response::Response) -> axum::response::Response {
    let headers = response.headers_mut();
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    response
}
