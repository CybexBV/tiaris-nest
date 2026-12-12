//! Tiaris Live v1 on the Nest. Dormant until root stages a signed image and
//! points `<image_root>/current` at it; then the Nest takes one armed sitting
//! at a time from Manage, starts the sitting's PCs into the image, keeps their
//! work, lets local staff run the room and hands every final to Manage.
//!
//! `settings` (configuration), `wire` (Manage and seat formats), `image`
//! (signed image admission), `tls` (provisioned LAN certificate), `store`
//! (encrypted custody on disk), `custody` (the state machine), `boot` (iPXE
//! and boot context), `seat` and `staff` (LAN HTTPS API and staff page),
//! `server` (the TLS listener), `sync` (Manage).
pub mod settings;
pub(crate) mod wire;

mod boot;
mod custody;
mod image;
mod seat;
mod server;
mod staff;
mod store;
mod sync;
mod tls;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex as StdMutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;

pub use settings::LiveConfig;
pub use staff::issue_staff_code;

use crate::{AppState, config::AppConfig, maintenance::BuildLease};
use custody::Journal;
use image::AdmittedImage;
use store::Store;
use tls::TlsMaterial;

/// Updates and Nest maintenance stop this long before a sitting prepares.
const HOLD_LEAD_MINUTES: i64 = 30;
/// Free space a sitting needs before the Nest says it is ready: four copies
/// of the largest hand-in for every seat, and room for the journal.
const SPACE_NEEDED_BYTES: u64 = 4 * wire::MAX_BYTES * wire::MAX_SEATS as u64 + (1 << 30);

pub struct Live {
    config: LiveConfig,
    trusted_keys: Vec<String>,
    /// The LAN name seats and staff use (`live.public_host`, else the host
    /// of `server.public_base_url`).
    host: Option<String>,
    core: Mutex<Core>,
    /// Last `/seat/state` request per seat session, in memory only: a hand-
    /// over without one waits the full 75 s.
    contacts: StdMutex<HashMap<String, DateTime<Utc>>>,
    limits: StdMutex<HashMap<String, (Instant, u32)>>,
    save_locks: StdMutex<HashMap<Uuid, Arc<Mutex<()>>>>,
    /// Opted in, or still holding a sitting or return routes.
    engaged: AtomicBool,
    /// A sitting is held: updates wait (activity report).
    holding: AtomicBool,
    /// The LAN listener is bound.
    listening: AtomicBool,
    hold: Arc<Hold>,
    tls_config: RwLock<Option<Arc<rustls::ServerConfig>>>,
}

/// The shared maintenance barrier while a sitting is close or running.
#[derive(Default)]
struct Hold {
    lease: StdMutex<Option<BuildLease>>,
    wanted: AtomicBool,
}

#[derive(Default)]
pub(crate) struct Core {
    store: Option<Arc<Store>>,
    store_problem: Option<String>,
    /// When both the journal and the separate boot list are unreadable,
    /// all PCs must return to Windows until IT recovers the records.
    journal_unknown: bool,
    protected_macs: Option<Vec<String>>,
    journal: Journal,
    image: Option<Arc<AdmittedImage>>,
    image_problem: Option<String>,
    tls: Option<Arc<TlsMaterial>>,
    tls_problem: Option<String>,
    /// The last Manage exchange: when, and what went wrong.
    manage_at: Option<DateTime<Utc>>,
    manage_problem: Option<String>,
    floor_saved: Option<DateTime<Utc>>,
}

impl Core {
    /// Writes the journal; every acknowledgement waits for this.
    fn persist(&mut self) -> Result<()> {
        let store = self.store.as_ref().context("Live custody is not open")?;
        store.protect_boot(&self.journal)?;
        store.save_journal(&self.journal)?;
        self.floor_saved = self.journal.time_floor;
        Ok(())
    }

    /// Remember the verified plan even if the cached files later disappear.
    /// This is evidence for collection, never permission to boot missing files.
    fn record_verified_image(&mut self, id: &str) -> bool {
        if let Some(s) = &mut self.journal.active {
            if s.plan.image_id == id && !s.image_verified {
                s.image_verified = true;
                return true;
            }
        }
        false
    }

    fn now(&mut self) -> DateTime<Utc> {
        self.journal.clock(Utc::now())
    }
}

impl Live {
    pub fn new(config: &AppConfig) -> Self {
        let mut trusted_keys = config.live.trusted_public_keys.clone();
        if trusted_keys.is_empty() && !config.update.trusted_public_key.is_empty() {
            trusted_keys.push(config.update.trusted_public_key.clone());
        }
        let host = if config.live.public_host.is_empty() {
            host_of(config.public_base_url())
        } else {
            Some(config.live.public_host.clone())
        };
        let engaged = image::opted_in(&config.live.image_root) || config.live.state_dir.exists();
        // Read custody before the boot routes serve: a held room must never
        // reach the normal menu while the Nest starts.
        let mut core = Core::default();
        if config.live.state_dir.exists() {
            match Store::open(&config.live.state_dir).and_then(|store| {
                let journal = store.load_journal::<Journal>()?.loaded()?;
                Ok((store, journal))
            }) {
                Ok((store, journal)) => {
                    core.store = Some(Arc::new(store));
                    core.journal = journal;
                }
                Err(error) => {
                    warn!(error = %error, "Tiaris Live custody cannot be read");
                    core.store_problem = Some(format!("{error:#}"));
                    core.journal_unknown = true;
                    core.protected_macs = Store::protected_macs(&config.live.state_dir);
                }
            }
        }
        Self {
            config: config.live.clone(),
            trusted_keys,
            host,
            core: Mutex::new(core),
            contacts: StdMutex::default(),
            limits: StdMutex::default(),
            save_locks: StdMutex::default(),
            engaged: AtomicBool::new(engaged),
            holding: AtomicBool::new(false),
            listening: AtomicBool::new(false),
            hold: Arc::default(),
            tls_config: RwLock::new(None),
        }
    }

    /// Whether a sitting is held, for the update-window activity report.
    pub fn holds_sitting(&self) -> bool {
        self.holding.load(Ordering::SeqCst)
    }

    fn engaged(&self) -> bool {
        self.engaged.load(Ordering::SeqCst)
    }

    /// `https://host:port` of the LAN listener.
    fn origin(&self) -> Option<String> {
        let host = self.host.as_deref()?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        Some(if self.config.public_port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{}", self.config.public_port)
        })
    }

    fn staff_url(&self) -> Option<String> {
        self.origin().map(|origin| format!("{origin}/live/"))
    }

    fn touch(&self, session_id: &str, now: DateTime<Utc>) {
        if let Ok(mut contacts) = self.contacts.lock() {
            contacts.insert(session_id.to_string(), now);
        }
    }

    fn contacts(&self) -> HashMap<String, DateTime<Utc>> {
        self.contacts.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// A fixed window limit: at most `per_minute` calls per key and minute.
    fn allow(&self, key: String, per_minute: u32) -> bool {
        let Ok(mut limits) = self.limits.lock() else {
            return false;
        };
        let now = Instant::now();
        if limits.len() > 4096 {
            limits.retain(|_, (start, _)| now.duration_since(*start).as_secs() < 60);
            if limits.len() > 4096 {
                return false;
            }
        }
        let entry = limits.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= 60 {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= per_minute
    }

    fn save_lock(&self, attempt: Uuid) -> Arc<Mutex<()>> {
        let mut locks = self.save_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks.entry(attempt).or_default().clone()
    }

    pub(crate) fn tls_server_config(&self) -> Option<Arc<rustls::ServerConfig>> {
        self.tls_config.read().ok().and_then(|c| c.clone())
    }

    /// Brings custody, image, certificate, the update hold and the archive
    /// up to date. Runs every few seconds while engaged.
    pub(crate) async fn refresh(&self) {
        let opted = image::opted_in(&self.config.image_root);
        if !opted && !self.config.state_dir.exists() {
            self.engaged.store(false, Ordering::SeqCst);
            return;
        }
        self.engaged.store(true, Ordering::SeqCst);
        self.open_store().await;
        self.refresh_image().await;
        self.refresh_tls().await;
        self.housekeeping().await;
    }

    async fn open_store(&self) {
        let mut core = self.core.lock().await;
        if core.store.is_some() {
            return;
        }
        let dir = self.config.state_dir.clone();
        let opened = tokio::task::spawn_blocking(move || {
            let store = Store::open(&dir)?;
            let journal = store.load_journal::<Journal>()?.loaded()?;
            anyhow::Ok((store, journal))
        })
        .await;
        match opened {
            Ok(Ok((store, journal))) => {
                core.store = Some(Arc::new(store));
                core.store_problem = None;
                core.journal_unknown = false;
                core.journal = journal;
                info!("Tiaris Live custody is open");
            }
            Ok(Err(error)) => {
                warn!(error = %error, "Tiaris Live custody cannot open");
                core.store_problem = Some(format!("{error:#}"));
            }
            Err(error) => core.store_problem = Some(error.to_string()),
        }
    }

    /// The pinned image of the held sitting, else the current one.
    async fn refresh_image(&self) {
        let wanted = {
            let core = self.core.lock().await;
            match core.journal.active.as_ref() {
                Some(sitting) => Some(sitting.plan.image_id.clone()),
                None => {
                    match image::current_id(&self.config.image_root, self.config.image_owner_uid) {
                        Ok(id) => id,
                        Err(error) => {
                            drop(core);
                            self.set_image(None, Some(format!("{error:#}"))).await;
                            return;
                        }
                    }
                }
            }
        };
        let Some(wanted) = wanted else {
            self.set_image(None, Some("no Live image is staged".into()))
                .await;
            return;
        };
        {
            let mut core = self.core.lock().await;
            if core
                .image
                .as_ref()
                .is_some_and(|image| image.id == wanted && image.still_intact())
            {
                if core.record_verified_image(&wanted) {
                    let _ = core.persist();
                }
                return;
            }
        }
        let root = self.config.image_root.clone();
        let owner = self.config.image_owner_uid;
        let keys = self.trusted_keys.clone();
        let id = wanted.clone();
        let admitted =
            tokio::task::spawn_blocking(move || image::admit(&root, &id, owner, &keys)).await;
        match admitted {
            Ok(Ok(image)) => {
                info!(image = %image.id, "Tiaris Live image admitted");
                self.set_image(Some(Arc::new(image)), None).await;
            }
            Ok(Err(error)) => {
                warn!(image = %wanted, error = %error, "Tiaris Live image refused");
                self.set_image(None, Some(format!("image {wanted}: {error:#}")))
                    .await;
            }
            Err(error) => self.set_image(None, Some(error.to_string())).await,
        }
    }

    async fn set_image(&self, image: Option<Arc<AdmittedImage>>, problem: Option<String>) {
        let mut core = self.core.lock().await;
        if image
            .as_ref()
            .is_some_and(|img| core.record_verified_image(&img.id))
        {
            let _ = core.persist();
        }
        core.image = image;
        core.image_problem = problem;
    }

    async fn refresh_tls(&self) {
        let dir = tls::dir(&self.config.state_dir);
        let mut core = self.core.lock().await;
        let reload = core.tls.as_ref().is_none_or(|tls| !tls.unchanged(&dir));
        if reload {
            match TlsMaterial::load(&dir).and_then(|tls| Ok((tls.server_config()?, tls))) {
                Ok((server, tls)) => {
                    core.tls = Some(Arc::new(tls));
                    if let Ok(mut slot) = self.tls_config.write() {
                        *slot = Some(server);
                    }
                }
                Err(error) => {
                    core.tls = None;
                    core.tls_problem = Some(format!("LAN certificate: {error:#}"));
                    if let Ok(mut slot) = self.tls_config.write() {
                        *slot = None;
                    }
                    return;
                }
            }
        }
        core.tls_problem = match (&core.tls, &core.image, self.host.as_deref()) {
            (_, _, None) => Some("the Nest has no LAN name for Live (live.public_host)".into()),
            (Some(tls), Some(image), Some(host)) => tls
                .verify_for(&image.anchors_sha256, host)
                .err()
                .map(|error| format!("LAN certificate does not fit the image: {error:#}")),
            (Some(_), None, _) => Some("no admitted image to check the certificate against".into()),
            (None, _, _) => Some("no LAN certificate is provisioned".into()),
        };
    }

    async fn housekeeping(&self) {
        let mut core = self.core.lock().await;
        let now = core.now();
        // A release or cancellation made offline is still ours until
        // Manage accepts the terminal report and stops offering the plan.
        let want_hold = core.journal.active.as_ref().is_some_and(|sitting| {
            now >= sitting.plan.prepare_at - Duration::minutes(HOLD_LEAD_MINUTES)
                && !core.journal.ready_to_archive(now)
        });
        self.holding.store(want_hold, Ordering::SeqCst);
        self.update_hold(want_hold);

        if core.journal.ready_to_archive(now) {
            if let Some(sitting) = core.journal.archive(now, self.config.retention_days) {
                let id = sitting.sitting_id().to_string();
                let archived = core
                    .store
                    .as_ref()
                    .map(|store| store.archive(&id, &sitting));
                match archived.unwrap_or_else(|| Err(anyhow::anyhow!("custody closed"))) {
                    Ok(()) => info!(sitting = %id, "Tiaris Live sitting archived"),
                    Err(error) => {
                        warn!(sitting = %id, error = %error, "Live archive record failed")
                    }
                }
                if let Err(error) = core.persist() {
                    warn!(error = %error, "Live journal could not be written after archiving");
                }
                if let Ok(mut contacts) = self.contacts.lock() {
                    contacts.clear();
                }
            }
        }
        for sitting_id in core.journal.due_for_purge(now) {
            let id = sitting_id.to_string();
            let purged = core.store.as_ref().map(|store| {
                store.remove_sitting_blobs(&id)?;
                store.remove_archive(&id)
            });
            if matches!(purged, Some(Ok(()))) {
                core.journal.forget_archived(sitting_id);
                let _ = core.persist();
            }
        }
        core.journal.farewells.retain(|f| f.until > now);
        let routes = core.journal.returns.len();
        core.journal.returns.retain(|r| r.until > now);
        if routes != core.journal.returns.len() {
            if let Err(error) = core.persist() {
                warn!(error = %error, "Live boot return expiry could not be recorded");
            }
        }
        // The clock floor matters while a sitting is held; an idle Nest does
        // not write its disk for it.
        let floor_stale = core
            .floor_saved
            .is_none_or(|saved| now - saved > Duration::minutes(1));
        if floor_stale && core.store.is_some() && core.journal.active.is_some() {
            let _ = core.persist();
        }
        if let Ok(mut contacts) = self.contacts.lock() {
            contacts.retain(|_, last| now - *last < Duration::hours(1));
        }
    }

    /// Takes or drops the shared maintenance barrier: the root updater, Update
    /// now and generation sweeps wait while a sitting is close or running.
    fn update_hold(&self, want: bool) {
        let hold = self.hold.clone();
        if !want {
            hold.wanted.store(false, Ordering::SeqCst);
            if hold
                .lease
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .is_some()
            {
                info!("Tiaris Live released the update hold");
            }
            return;
        }
        let held = hold
            .lease
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if held || hold.wanted.swap(true, Ordering::SeqCst) {
            return;
        }
        // An update already running finishes first: the barrier waits for it.
        tokio::spawn(async move {
            match crate::maintenance::acquire_build_lease().await {
                Ok(lease) if hold.wanted.load(Ordering::SeqCst) => {
                    *hold.lease.lock().unwrap_or_else(|e| e.into_inner()) = Some(lease);
                    info!("Tiaris Live holds updates for the sitting");
                }
                Ok(_) => {}
                Err(error) => {
                    warn!(error = %error, "Tiaris Live could not hold updates");
                    hold.wanted.store(false, Ordering::SeqCst);
                }
            }
        });
    }

    fn update_held(&self) -> bool {
        self.hold.lease.lock().map(|l| l.is_some()).unwrap_or(false)
    }

    // ---- boot routing (plain HTTP, main router) ----------------------------

    /// The iPXE script for a PC of a held sitting (Live or back to Windows),
    /// or None when Live has nothing to say about `mac`.
    pub async fn boot_script(&self, mac: &str, base_url: &str) -> Option<String> {
        if !self.engaged() {
            return None;
        }
        let mut core = self.core.lock().await;
        if core.journal_unknown {
            if core
                .protected_macs
                .as_ref()
                .is_some_and(|macs| !macs.iter().any(|pc| pc == mac))
            {
                return None;
            }
            return Some(boot::windows_script(boot::WindowsReason::NotReady(
                "the Nest cannot read its Live records".into(),
            )));
        }
        let now = core.now();
        let journal = &core.journal;
        let Some(sitting) = journal.active.as_ref().filter(|s| s.seat(mac).is_some()) else {
            return journal
                .returns_to_windows(mac, now)
                .then(|| boot::windows_script(boot::WindowsReason::Finished));
        };
        if !sitting.boots_live(now) {
            let reason = match sitting.phase(now) {
                custody::Phase::Prepared => boot::WindowsReason::NotYet,
                _ => boot::WindowsReason::Finished,
            };
            return Some(boot::windows_script(reason));
        }
        let label = sitting
            .seat(mac)
            .map(|seat| seat.label.clone())
            .unwrap_or_default();
        let ready = self.seat_ready(&core);
        let image = match ready {
            Ok(image) => image,
            Err(reason) => {
                return Some(boot::windows_script(boot::WindowsReason::NotReady(reason)));
            }
        };
        if image.has_efi() {
            return Some(boot::efi_script(base_url, &image, &label));
        }
        let sitting = core.journal.active.as_mut()?;
        let (session, _) = sitting.issue_boot(mac, now)?;
        if let Err(error) = core.persist() {
            warn!(error = %error, "Live boot token could not be recorded");
            return Some(boot::windows_script(boot::WindowsReason::NotReady(
                "the Nest cannot record the start".into(),
            )));
        }
        Some(boot::live_script(base_url, &image, &session, &label))
    }

    /// The image seats may start now, or why not.
    fn seat_ready(&self, core: &Core) -> Result<Arc<AdmittedImage>, String> {
        let sitting = core.journal.active.as_ref().ok_or("no sitting")?;
        let image = core
            .image
            .clone()
            .filter(|image| image.id == sitting.plan.image_id)
            .ok_or("the exam image of this sitting is not on the Nest")?;
        if !image.still_intact() {
            return Err("the exam image changed on disk".into());
        }
        if let Some(problem) = &core.tls_problem {
            return Err(problem.clone());
        }
        if core.store.is_none() {
            return Err("custody storage is not available".into());
        }
        Ok(image)
    }

    /// `(image directory root, relative path, nginx location)` of a file a
    /// seat may load: by image ID, or `live.squashfs` by its own digest.
    pub async fn image_file(&self, key: &str, component: &str) -> Option<(PathBuf, String)> {
        if !self.engaged() || !wire::is_sha256_hex(key) {
            return None;
        }
        let core = self.core.lock().await;
        let image = core.image.clone()?;
        let pinned = core
            .journal
            .active
            .as_ref()
            .is_some_and(|sitting| sitting.plan.image_id == image.id);
        let by_digest = component == image::SQUASHFS && image.squashfs_sha256() == key;
        if !pinned || !(image.id == key || by_digest) || !image.still_intact() {
            return None;
        }
        image.component(component)?;
        Some((
            self.config.image_root.join("images"),
            format!("{}/{component}", image.id),
        ))
    }

    /// The `context.cpio` of an issued boot session.
    pub async fn boot_context_archive(&self, session: &str) -> Option<Vec<u8>> {
        if !self.engaged() {
            return None;
        }
        let mut core = self.core.lock().await;
        let now = core.now();
        let (mac, token) = core.journal.active.as_ref()?.boot_context(session, now)?;
        let context = self.context_for(&core, &mac, &token)?;
        boot::context_archive(&context, now).ok()
    }

    fn context_for(&self, core: &Core, mac: &str, token: &str) -> Option<wire::BootContext> {
        Some(wire::BootContext {
            url: self.origin()?,
            token: token.to_string(),
            mac: mac.to_string(),
            ca_pem: core.tls.as_ref()?.ca_pem.clone(),
        })
    }
}

/// The host part of `http://host[:port]/…`.
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next()?.to_string()
    } else {
        authority.split(':').next()?.to_string()
    };
    let host = host.to_ascii_lowercase();
    settings::valid_host(&host).then_some(host)
}

/// Starts the Live workers; they stay idle until an image is staged.
pub fn spawn(state: AppState) {
    let live = state.live.clone();
    tokio::spawn({
        let live = live.clone();
        async move {
            loop {
                live.refresh().await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        }
    });
    tokio::spawn(server::run(live.clone()));
    tokio::spawn(sync::run(state));
}

// ---- plain HTTP routes on the main router (port 80, behind nginx) ----------

/// `GET /live/v1/image/:key/:component`: a file of the pinned image, by the
/// image ID or (`live.squashfs`) by its own digest, handed to nginx.
pub async fn serve_image(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path((key, component)): axum::extract::Path<(String, String)>,
    headers: axum::http::HeaderMap,
) -> crate::error::AppResult<axum::response::Response> {
    let content_type = match component.as_str() {
        "bzImage" => "application/vnd.tiaris.kernel",
        "initrd" => "application/vnd.tiaris.initrd",
        image::SQUASHFS => "application/vnd.tiaris.squashfs",
        image::EFI => "application/efi",
        _ => return Err(crate::error::AppError::NotFound),
    };
    let (root, relative) = state
        .live
        .image_file(&key, &component)
        .await
        .ok_or(crate::error::AppError::NotFound)?;
    crate::assets::hand_file(
        &root,
        &relative,
        &format!("live/{relative}"),
        &headers,
        content_type,
        "no-store",
    )
    .await
}

/// `GET /live/v1/boot/:session/context.cpio`: the one-use boot context.
pub async fn serve_boot_context(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(session): axum::extract::Path<String>,
) -> crate::error::AppResult<axum::response::Response> {
    use axum::{http::header, response::IntoResponse};
    let valid = (16..=64).contains(&session.len())
        && session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(crate::error::AppError::NotFound);
    }
    let archive = state
        .live
        .boot_context_archive(&session)
        .await
        .ok_or(crate::error::AppError::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/vnd.tiaris.boot-context"),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
        ],
        archive,
    )
        .into_response())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::live::wire::{
        Plan,
        tests::{ORG, plan_value},
    };

    /// A Nest whose custody already holds the fixture plan starting in
    /// `starts_in` minutes, as a previous run of the daemon left it.
    pub(crate) fn restarted_with_plan(starts_in: i64) -> (PathBuf, AppConfig) {
        let dir = std::env::temp_dir().join(format!("live-nest-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = AppConfig::default();
        config.live.state_dir = dir.join("state");
        config.live.image_root = dir.join("images");
        config.server.public_base_url = "http://10.0.0.5".into();
        let store = Store::open(&config.live.state_dir).unwrap();
        let mut journal = Journal::new();
        let plan = Plan::parse(plan_value(starts_in), ORG).unwrap();
        assert!(journal.accept(plan, Utc::now()));
        store.protect_boot(&journal).unwrap();
        store.save_journal(&journal).unwrap();
        (dir, config)
    }

    #[tokio::test]
    async fn offline_cancellation_holds_updates_until_manage_confirms_then_boot_routes_expire() {
        let (dir, config) = restarted_with_plan(10);
        let live = Live::new(&config);
        {
            let mut core = live.core.lock().await;
            core.journal.active.as_mut().unwrap().cancelled_at = Some(Utc::now());
        }
        live.housekeeping().await;
        assert!(live.holds_sitting());
        {
            let mut core = live.core.lock().await;
            let s = core.journal.active.as_mut().unwrap();
            s.terminal_reported = true;
            s.dropped_by_manage = true;
        }
        live.housekeeping().await;
        assert!(!live.holds_sitting());
        assert_eq!(
            Store::protected_macs(&config.live.state_dir).unwrap().len(),
            3
        );
        live.core
            .lock()
            .await
            .journal
            .clock(Utc::now() + Duration::minutes(16));
        live.housekeeping().await;
        assert_eq!(Store::protected_macs(&config.live.state_dir), Some(vec![]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_held_room_never_reaches_the_boot_menu() {
        const SEAT: &str = "02:00:00:00:00:01";
        const OTHER: &str = "02:00:00:00:00:99";
        let base = "http://10.0.0.5";
        // Before preparation: the room's PCs start Windows at once after a
        // restart; other computers keep the normal flow.
        let (dir, config) = restarted_with_plan(30);
        let live = Live::new(&config);
        let script = live.boot_script(SEAT, base).await.unwrap();
        assert!(script.ends_with("set tiaris-local-handoff 1\nexit 1\n"));
        assert!(live.boot_script(OTHER, base).await.is_none());

        // Unreadable journal: unrelated installations still work when the
        // small, independent list of reserved PCs can be verified.
        std::fs::write(config.live.state_dir.join("journal.json"), b"{not json").unwrap();
        let broken = Live::new(&config);
        assert!(
            broken
                .boot_script(SEAT, base)
                .await
                .unwrap()
                .contains("cannot read its Live records")
        );
        assert!(broken.boot_script(OTHER, base).await.is_none());
        // Both records unreadable: never guess which PCs the Nest holds.
        std::fs::write(config.live.state_dir.join("boot-macs"), b"truncated").unwrap();
        let broken = Live::new(&config);
        for mac in [SEAT, OTHER] {
            let script = broken.boot_script(mac, base).await.unwrap();
            assert!(script.contains("cannot read its Live records"));
            assert!(script.ends_with("set tiaris-local-handoff 1\nexit 1\n"));
        }
        std::fs::remove_dir_all(dir).unwrap();

        // Running without the pinned image: back to Windows with the reason.
        let (dir, config) = restarted_with_plan(5);
        let live = Live::new(&config);
        let script = live.boot_script(SEAT, base).await.unwrap();
        assert!(script.contains("not on the Nest"));
        assert!(script.ends_with("set tiaris-local-handoff 1\nexit 1\n"));
        std::fs::remove_dir_all(dir).unwrap();

        // A Nest that never opted in says nothing about any computer.
        let mut config = AppConfig::default();
        config.live.state_dir = std::env::temp_dir().join(format!("absent-{}", Uuid::new_v4()));
        config.live.image_root = config.live.state_dir.clone();
        assert!(Live::new(&config).boot_script(SEAT, base).await.is_none());
    }

    #[test]
    fn the_lan_name_comes_from_the_public_address() {
        assert_eq!(host_of("http://10.0.0.5").as_deref(), Some("10.0.0.5"));
        assert_eq!(
            host_of("http://Nest.School.example:8080/x").as_deref(),
            Some("nest.school.example")
        );
        assert_eq!(host_of("http://[fd00::1]:80").as_deref(), Some("fd00::1"));
        assert_eq!(host_of("nonsense"), None);
    }
}
