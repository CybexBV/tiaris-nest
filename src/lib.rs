pub mod activity;
pub mod appliance;
pub mod assets;
mod assist_turn;
pub mod boot;
pub mod boot_identity;
pub mod boot_machines;
pub(crate) mod bounded_io;
pub mod build;
pub(crate) mod build_signed_seeds;
pub mod cache;
pub mod cache_egress;
pub(crate) mod cache_usage;
pub mod config;
pub mod console_status;
pub mod db;
pub mod disk;
pub mod error;
pub mod host;
pub mod live;
pub mod maintenance;
pub mod manage;
pub(crate) mod manage_source;
pub mod models;
pub mod netboot;
pub mod network_reconfigure;
pub(crate) mod nix_command;
pub mod nix_log;
pub(crate) mod protected_material;
pub mod provisioning;
pub(crate) mod public_status;
pub mod pxe_discovery;
pub mod readiness;
pub(crate) mod redact;
pub mod release_pin;
pub(crate) mod release_transport;
pub mod resources;
pub mod routes;
pub mod schema_evolution;
pub mod setup_failures;
pub mod site_check;
pub mod software_cache;
pub mod software_cache_upload;
pub mod software_updates;
pub(crate) mod state_files;
pub(crate) mod subprocess;
pub mod usb_installer;
pub(crate) mod verification_io;

use std::sync::{Arc, RwLock};

use axum::Router;
use cache_egress::CacheEgressCounters;
use config::AppConfig;
use sqlx::SqlitePool;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: SqlitePool,
    runtime: Arc<RwLock<RuntimeSettings>>,
    /// `/cache/*` egress totals of the persisted epoch (`cache_egress`);
    /// shared by every clone of the state so the report task sees what the
    /// file route counted.
    pub cache_egress: Arc<CacheEgressCounters>,
    pub(crate) build_admission: Arc<resources::Admission>,
    /// Tiaris Live: dormant until an image is staged (`live`).
    pub live: Arc<live::Live>,
}

impl AppState {
    pub fn new(config: AppConfig, db: SqlitePool) -> Self {
        let runtime = RuntimeSettings::from_config(&config);
        let cache_egress = Arc::new(CacheEgressCounters::restore(&config.paths.data_dir));
        let live = Arc::new(live::Live::new(&config));
        Self {
            config: Arc::new(config),
            db,
            runtime: Arc::new(RwLock::new(runtime)),
            cache_egress,
            build_admission: Arc::new(resources::Admission::default()),
            live,
        }
    }

    pub fn runtime_settings(&self) -> RuntimeSettings {
        self.runtime
            .read()
            .map(|settings| settings.clone())
            .unwrap_or_else(|_| RuntimeSettings::from_config(&self.config))
    }

    pub fn update_runtime_settings(&self, settings: RuntimeSettings) {
        if let Ok(mut current) = self.runtime.write() {
            *current = settings;
        }
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeSettings {
    pub public_base_url: String,
    pub bootloader_filename: String,
    pub menu_timeout_ms: u32,
    /// The organization's language, for the network-start menu.
    pub menu_language: boot::Language,
}

impl RuntimeSettings {
    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            public_base_url: config.public_base_url().to_string(),
            bootloader_filename: config.boot.bootloader_filename.clone(),
            menu_timeout_ms: config.boot.menu_timeout_ms,
            menu_language: boot::Language::default(),
        }
    }
}

pub fn router(state: AppState) -> Router {
    routes::router(state)
}
