mod busy;

use std::{collections::HashSet, fs, path::Path, str::FromStr, time::Duration};

use chrono::Utc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{
    FromRow, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

use crate::{
    assets::sanitize_relative_path,
    boot_identity::{same_serial, stored_by_old_menu_link, usable_serial},
    config::AppConfig,
    error::{AppError, AppResult},
    models::{
        BootEvent, BootProfile, BootProfileType, BuildJob, CacheArtifact, CreateBootProfileRequest,
        CreateBuildJobRequest, CreateCacheArtifactRequest, CreateDeviceRequest, Device,
        NewBootEvent, UpdateBootProfileRequest, UpdateDeviceRequest, clean_optional_string,
        clean_tags, normalize_mac,
    },
    protected_material,
    redact::redact_sensitive_key_values,
};

const MAX_BOOT_EVENTS_RETAINED: i64 = 10_000;
const MAX_AUTO_DISCOVERED_DEVICES_RETAINED: i64 = 2_000;
const MAX_DEVICE_HOSTNAME_CHARS: usize = 253;
const MAX_DEVICE_SERIAL_CHARS: usize = 128;
const MAX_DEVICE_NOTES_CHARS: usize = 2_000;
const MAX_DEVICE_TAGS: usize = 50;
const MAX_DEVICE_TAG_CHARS: usize = 64;
const MAX_PROFILE_DESCRIPTION_CHARS: usize = 2_000;
const MAX_PROFILE_RAW_SCRIPT_BYTES: usize = 64 * 1024;
const MAX_BUILD_LOG_BYTES: usize = 64 * 1024;
const MAX_BUILD_ERROR_CHARS: usize = 2_000;
const MAX_BUILD_PROGRESS_STAGE_CHARS: usize = 48;
const MAX_BUILD_PROGRESS_MESSAGE_CHARS: usize = 160;
const MAX_CACHE_METADATA_BYTES: usize = 1024 * 1024;
// A verified closure manifest records every reachable store path. Keep the
// tighter bound for inbound job metadata, while allowing a bounded multi-MiB
// inventory on the cache artifact that owns the manifest.
const MAX_CACHE_ARTIFACT_METADATA_BYTES: usize = 24 * 1024 * 1024;
const ALLOWED_BUILD_STATES: &[&str] = &["queued", "running", "succeeded", "failed", "cancelled"];

#[derive(Debug, FromRow)]
struct LegacyProtectedBuildJobRow {
    id: i64,
    managed_job_id: Option<String>,
    status: String,
    build_spec: String,
    cache_metadata: String,
    logs: String,
    error: String,
}

#[derive(Clone, Debug, FromRow)]
pub(crate) struct ProtectedBuildJobRemediation {
    pub job_id: i64,
    pub managed_job_id: Option<String>,
    pub output_path: String,
}

pub fn ensure_directories(config: &AppConfig) -> std::io::Result<()> {
    fs::create_dir_all(&config.paths.data_dir)?;
    set_private_dir_permissions(&config.paths.data_dir)?;
    fs::create_dir_all(&config.paths.boot_assets_dir)?;
    fs::create_dir_all(&config.paths.static_dir)?;
    fs::create_dir_all(&config.paths.tftp_dir)?;
    fs::create_dir_all(&config.build.work_dir)?;
    set_private_dir_permissions(&config.build.work_dir)?;
    fs::create_dir_all(&config.build.output_dir)?;
    set_private_dir_permissions(&config.build.output_dir)?;
    fs::create_dir_all(&config.cache.root_dir)?;
    if let Some(parent) = config.cache.private_key_path.parent() {
        fs::create_dir_all(parent)?;
        set_private_dir_permissions(parent)?;
    }
    if let Some(parent) = config.manage.state_path.parent() {
        fs::create_dir_all(parent)?;
        set_private_dir_permissions(parent)?;
    }
    Ok(())
}

pub async fn active_build_job_count(pool: &SqlitePool) -> AppResult<i64> {
    let count = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nest_build_jobs WHERE status IN ('queued', 'running')",
    )
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// Whether one of Manage's `managed_job_ids` is not a build job of this Nest
/// yet, whatever its state here.
pub async fn has_unknown_managed_build_job(
    pool: &SqlitePool,
    managed_job_ids: &[String],
) -> AppResult<bool> {
    if managed_job_ids.is_empty() {
        return Ok(false);
    }
    let unknown: Option<String> = sqlx::query_scalar(
        "SELECT listed.value FROM json_each(?) listed
         WHERE NOT EXISTS (
             SELECT 1 FROM nest_build_jobs job WHERE job.managed_job_id = listed.value
         )
         LIMIT 1",
    )
    .bind(serde_json::Value::from(managed_job_ids.to_vec()).to_string())
    .fetch_optional(pool)
    .await?;
    Ok(unknown.is_some())
}

pub async fn connect(config: &AppConfig) -> AppResult<SqlitePool> {
    if let Some(parent) = config.paths.database_path.parent() {
        fs::create_dir_all(parent)?;
        set_private_dir_permissions(parent)?;
    }

    let database_url = format!("sqlite://{}", config.paths.database_path.display());
    connect_with_url(&database_url).await
}

#[cfg(unix)]
fn set_private_dir_permissions(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_dir_permissions(_path: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

pub async fn connect_with_url(database_url: &str) -> AppResult<SqlitePool> {
    let options = SqliteConnectOptions::from_str(database_url)
        .map_err(|err| AppError::Config(err.to_string()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);

    Ok(SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?)
}

const DB_MAINTENANCE_INITIAL_DELAY: Duration = Duration::from_secs(10 * 60);
const DB_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const VACUUM_MIN_QUIET_SECONDS: i64 = 5 * 60;
const VACUUM_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;
const INCREMENTAL_VACUUM_MIN_FREELIST_PAGES: i64 = 64;
const INCREMENTAL_VACUUM_PAGES_PER_PASS: i64 = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceReport {
    pub auto_vacuum_before: i64,
    pub auto_vacuum_after: i64,
    pub vacuum_skipped: Option<String>,
}

/// Periodic SQLite maintenance: checkpoint/truncate the WAL, refresh query
/// statistics, and convert/reclaim freed pages with incremental auto-vacuum
/// when `TIARIS_STATE` has ample free space and no build, boot activity, or
/// appliance update is active.
pub fn spawn_maintenance(pool: SqlitePool, database_path: std::path::PathBuf) {
    tokio::spawn(async move {
        tokio::time::sleep(DB_MAINTENANCE_INITIAL_DELAY).await;
        loop {
            if let Err(err) = run_maintenance(&pool, &database_path).await {
                tracing::warn!(error = %err, "periodic SQLite maintenance failed");
            }
            tokio::time::sleep(DB_MAINTENANCE_INTERVAL).await;
        }
    });
}

pub async fn run_maintenance(
    pool: &SqlitePool,
    database_path: &Path,
) -> AppResult<MaintenanceReport> {
    let mut conn = pool.acquire().await?;
    let (checkpoint_busy, _, _): (i64, i64, i64) =
        sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&mut *conn)
            .await?;
    sqlx::query("PRAGMA optimize").execute(&mut *conn).await?;

    let auto_vacuum_before: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut *conn)
        .await?;
    let mut vacuum_skipped = None;
    match auto_vacuum_before {
        0 if checkpoint_busy != 0 => {
            tracing::debug!("skipping SQLite auto_vacuum conversion while WAL checkpoint is busy");
            vacuum_skipped = Some("wal checkpoint busy".to_string());
        }
        0 => match acquire_vacuum_lease_and_check(&mut conn, database_path).await? {
            Ok(_lease) => {
                sqlx::query("PRAGMA auto_vacuum = INCREMENTAL")
                    .persistent(false)
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("VACUUM")
                    .persistent(false)
                    .execute(&mut *conn)
                    .await?;
                let (post_busy, _, _): (i64, i64, i64) =
                    sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                        .persistent(false)
                        .fetch_one(&mut *conn)
                        .await?;
                if post_busy != 0 {
                    tracing::debug!("post-VACUUM WAL checkpoint reported busy readers");
                }
            }
            Err(reason) => {
                tracing::debug!(reason = %reason, "skipping SQLite auto_vacuum conversion");
                vacuum_skipped = Some(reason);
            }
        },
        2 => {
            let freelist: i64 = sqlx::query_scalar("PRAGMA freelist_count")
                .fetch_one(&mut *conn)
                .await?;
            if freelist >= INCREMENTAL_VACUUM_MIN_FREELIST_PAGES {
                sqlx::query(&format!(
                    "PRAGMA incremental_vacuum({INCREMENTAL_VACUUM_PAGES_PER_PASS})"
                ))
                .execute(&mut *conn)
                .await?;
            }
        }
        _ => {}
    }
    let auto_vacuum_after: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(&mut *conn)
        .await?;
    Ok(MaintenanceReport {
        auto_vacuum_before,
        auto_vacuum_after,
        vacuum_skipped,
    })
}

async fn acquire_vacuum_lease_and_check(
    conn: &mut sqlx::SqliteConnection,
    database_path: &Path,
) -> AppResult<Result<Option<crate::maintenance::BuildLease>, String>> {
    if !crate::activity::is_idle_for_maintenance(VACUUM_MIN_QUIET_SECONDS) {
        return Ok(Err("Nest recently served computers".to_string()));
    }
    let lease = if crate::appliance::nixos::is_nixos() {
        match crate::maintenance::try_exclusive() {
            Ok(Some(lease)) => Some(lease),
            Ok(None) => return Ok(Err("maintenance lease active".to_string())),
            Err(err) => return Ok(Err(format!("maintenance lease error: {err}"))),
        }
    } else {
        match crate::maintenance::lease_active() {
            Ok(true) => return Ok(Err("maintenance lease active".to_string())),
            Err(err) => return Ok(Err(format!("maintenance lease error: {err}"))),
            Ok(false) => None,
        }
    };
    let meta = match fs::symlink_metadata(database_path) {
        Ok(meta) => meta,
        Err(err) => return Ok(Err(format!("metadata error: {err}"))),
    };
    if !meta.is_file() {
        return Ok(Err("database path is not a regular file".to_string()));
    }
    let active_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nest_build_jobs WHERE status IN ('queued', 'running')",
    )
    .fetch_one(conn)
    .await?;
    if active_jobs > 0 {
        return Ok(Err(format!("{active_jobs} active build jobs")));
    }
    let stats = match crate::disk::stats(database_path) {
        Ok(stats) => stats,
        Err(err) => return Ok(Err(format!("statvfs error: {err}"))),
    };
    let required = meta
        .len()
        .saturating_mul(2)
        .saturating_add(VACUUM_HEADROOM_BYTES);
    if stats.available_bytes < required {
        return Ok(Err(format!(
            "insufficient free space on {}: {} < {}",
            stats.path, stats.available_bytes, required
        )));
    }
    Ok(Ok(lease))
}

/// Startup migration: this release's migrations, run alongside newer
/// declared ones a rolled-back release left (`crate::schema_evolution`).
pub async fn migrate(pool: &SqlitePool) -> AppResult<()> {
    let plan = migrate_with(
        pool,
        &crate::schema_evolution::MIGRATOR,
        &crate::schema_evolution::own_release(),
    )
    .await?;
    crate::schema_evolution::record_status(&plan);
    Ok(())
}

/// [`migrate`] with an explicit migrator and reader release (rehearsals and
/// tests of other releases' migrations).
pub async fn migrate_with(
    pool: &SqlitePool,
    migrator: &sqlx::migrate::Migrator,
    reader: &semver::Version,
) -> AppResult<crate::schema_evolution::Plan> {
    let plan = crate::schema_evolution::migrate(pool, migrator, reader)
        .await
        .map_err(|err| AppError::Config(format!("{err:#}")))?;
    quarantine_protected_build_jobs(pool).await?;
    Ok(plan)
}

/// Scrub protected legacy inputs before any worker or Tiaris report can read
/// them. The durable ledger stores only a categorical boundary rule, the
/// original BuildSpec SHA-256, and job identity/status. This is deliberately
/// implemented in Rust so it uses the same versioned boundary as new writes
/// rather than a narrower SQL substring.
pub async fn quarantine_protected_build_jobs(pool: &SqlitePool) -> AppResult<usize> {
    let rows = sqlx::query_as::<_, LegacyProtectedBuildJobRow>(
        "SELECT id, managed_job_id, status, build_spec, cache_metadata, logs, error
         FROM nest_build_jobs ORDER BY id",
    )
    .fetch_all(pool)
    .await?;
    let mut quarantined = 0usize;
    for row in rows {
        let spec: Value = serde_json::from_str(&row.build_spec)
            .map_err(|err| AppError::Config(format!("build job build_spec: {err}")))?;
        let metadata: Value = serde_json::from_str(&row.cache_metadata)
            .map_err(|err| AppError::Config(format!("build job cache_metadata: {err}")))?;
        let protected_spec = protected_material::validate_build_spec(&spec).is_err();
        let protected_metadata = protected_material::validate_cache_metadata(&metadata).is_err();
        let redacted_logs = redact_sensitive_key_values(&row.logs);
        let redacted_error = redact_sensitive_key_values(&row.error);
        if protected_spec || protected_metadata {
            let rule = match (protected_spec, protected_metadata) {
                (true, true) => "protected_build_spec_and_cache_metadata",
                (true, false) => "protected_build_spec",
                (false, true) => "protected_cache_metadata",
                (false, false) => unreachable!("protected branch requires a failed boundary"),
            };
            let build_spec_sha256 = hex::encode(Sha256::digest(row.build_spec.as_bytes()));
            let safe_spec = serde_json::to_string(&json!({
                "schema_version": 1,
                "security_quarantine": "protected reusable input removed during Nest upgrade"
            }))
            .map_err(|err| AppError::Config(err.to_string()))?;
            let safe_metadata = serde_json::to_string(&json!({
                "security_quarantine": {
                    "status": "pending_purge",
                    "reason": "protected reusable input removed during Nest upgrade",
                    "scope": "static_binary_cache",
                    "store_gc": "operator_managed"
                }
            }))
            .map_err(|err| AppError::Config(err.to_string()))?;
            let now = now_rfc3339();
            let mut tx = pool.begin().await?;
            sqlx::query(
                "INSERT INTO protected_build_job_remediations
                 (job_id, managed_job_id, original_status, rule, build_spec_sha256,
                  cache_purge_status, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, 'pending_purge', ?, ?)
                 ON CONFLICT(job_id) DO NOTHING",
            )
            .bind(row.id)
            .bind(&row.managed_job_id)
            .bind(&row.status)
            .bind(rule)
            .bind(build_spec_sha256)
            .bind(&now)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE nest_build_jobs
                 SET build_spec = ?, cache_metadata = ?, status = 'failed',
                     progress_percent = 100, progress_stage = 'failed',
                     progress_message = 'Build quarantined during Nest security upgrade',
                     logs = '', error = 'Build quarantined because reusable input failed the protected-material boundary',
                     completed_at = COALESCE(completed_at, ?), updated_at = ?
                 WHERE id = ?",
            )
            .bind(safe_spec)
            .bind(safe_metadata)
            .bind(&now)
            .bind(&now)
            .bind(row.id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            quarantined += 1;
        } else if redacted_logs != row.logs || redacted_error != row.error {
            sqlx::query(
                "UPDATE nest_build_jobs SET logs = ?, error = ?, updated_at = ? WHERE id = ?",
            )
            .bind(redacted_logs)
            .bind(redacted_error)
            .bind(now_rfc3339())
            .bind(row.id)
            .execute(pool)
            .await?;
        }
    }
    Ok(quarantined)
}

pub(crate) async fn pending_protected_build_job_remediations(
    pool: &SqlitePool,
) -> AppResult<Vec<ProtectedBuildJobRemediation>> {
    sqlx::query_as::<_, ProtectedBuildJobRemediation>(
        "SELECT remediation.job_id, remediation.managed_job_id, job.output_path
         FROM protected_build_job_remediations remediation
         JOIN nest_build_jobs job ON job.id = remediation.job_id
         WHERE remediation.cache_purge_status = 'pending_purge'
         ORDER BY remediation.job_id",
    )
    .fetch_all(pool)
    .await
    .map_err(AppError::from)
}

pub(crate) async fn protected_build_job_remediation_exists(
    pool: &SqlitePool,
    job_id: i64,
) -> AppResult<bool> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM protected_build_job_remediations WHERE job_id = ?",
    )
    .bind(job_id)
    .fetch_one(pool)
    .await?;
    Ok(count != 0)
}

/// Complete the SQLite half of a protected-artifact purge after the cache
/// mutation lock holder has unpublished and swept the filesystem. A `purged`
/// status covers withdrawal of the exported root plus sweeping members not
/// shared by retained roots; Nest deliberately leaves `/nix/store` garbage
/// collection to its separately governed policy.
pub(crate) async fn complete_protected_build_job_cache_purge(
    pool: &SqlitePool,
    remediation: &ProtectedBuildJobRemediation,
    artifact_ids: &[i64],
) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    for artifact_id in artifact_ids {
        sqlx::query("DELETE FROM nest_cache_artifacts WHERE id = ?")
            .bind(artifact_id)
            .execute(&mut *tx)
            .await?;
    }

    for artifact_id in artifact_ids {
        let remaining_by_id: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM nest_cache_artifacts WHERE id = ?")
                .bind(artifact_id)
                .fetch_one(&mut *tx)
                .await?;
        if remaining_by_id != 0 {
            return Err(AppError::Config(
                "protected build cache purge left selected artifact rows".to_string(),
            ));
        }
    }

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nest_cache_artifacts
         WHERE (? IS NOT NULL AND source_build_job_id = ?)
            OR (? <> '' AND store_path = ?)",
    )
    .bind(&remediation.managed_job_id)
    .bind(&remediation.managed_job_id)
    .bind(&remediation.output_path)
    .bind(&remediation.output_path)
    .fetch_one(&mut *tx)
    .await?;
    if remaining != 0 {
        return Err(AppError::Config(
            "protected build cache purge left associated artifact rows".to_string(),
        ));
    }

    let now = now_rfc3339();
    let safe_metadata = serde_json::to_string(&json!({
        "security_quarantine": {
            "status": "purged",
            "reason": "protected reusable input removed during Nest upgrade",
            "scope": "static_binary_cache",
            "store_gc": "operator_managed"
        }
    }))
    .map_err(|err| AppError::Config(err.to_string()))?;
    sqlx::query("UPDATE nest_build_jobs SET cache_metadata = ?, updated_at = ? WHERE id = ?")
        .bind(safe_metadata)
        .bind(&now)
        .bind(remediation.job_id)
        .execute(&mut *tx)
        .await?;
    let updated = sqlx::query(
        "UPDATE protected_build_job_remediations
         SET cache_purge_status = 'purged', purged_at = ?, updated_at = ?
         WHERE job_id = ? AND cache_purge_status = 'pending_purge'",
    )
    .bind(&now)
    .bind(&now)
    .bind(remediation.job_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(AppError::Config(
            "protected build cache purge ledger was not pending".to_string(),
        ));
    }
    tx.commit().await?;
    Ok(())
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

#[derive(Debug, FromRow)]
struct DeviceRow {
    id: i64,
    mac: String,
    hostname: Option<String>,
    serial_number: Option<String>,
    last_seen_at: Option<String>,
    last_selected_profile_id: Option<i64>,
    notes: String,
    tags: String,
    default_profile_id: Option<i64>,
    one_time_profile_id: Option<i64>,
    one_time_consumed_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl From<DeviceRow> for Device {
    fn from(row: DeviceRow) -> Self {
        let tags = serde_json::from_str(&row.tags).unwrap_or_default();
        Self {
            id: row.id,
            mac: row.mac,
            hostname: row.hostname,
            serial_number: row.serial_number,
            last_seen_at: row.last_seen_at,
            last_selected_profile_id: row.last_selected_profile_id,
            notes: row.notes,
            tags,
            default_profile_id: row.default_profile_id,
            one_time_profile_id: row.one_time_profile_id,
            one_time_consumed_at: row.one_time_consumed_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct BootProfileRow {
    id: i64,
    managed_profile_id: Option<String>,
    name: String,
    description: String,
    profile_type: String,
    enabled: i64,
    is_default: i64,
    one_time: i64,
    raw_script: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<BootProfileRow> for BootProfile {
    type Error = AppError;

    fn try_from(row: BootProfileRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            managed_profile_id: row.managed_profile_id,
            name: row.name,
            description: row.description,
            profile_type: BootProfileType::from_str(&row.profile_type)?,
            enabled: row.enabled != 0,
            is_default: row.is_default != 0,
            one_time: row.one_time != 0,
            raw_script: row.raw_script,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct BootEventRow {
    id: i64,
    device_id: Option<i64>,
    mac: Option<String>,
    serial_number: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    selected_profile_id: Option<i64>,
    selected_profile_name: Option<String>,
    known_device: i64,
    created_at: String,
}

impl From<BootEventRow> for BootEvent {
    fn from(row: BootEventRow) -> Self {
        Self {
            id: row.id,
            device_id: row.device_id,
            mac: row.mac,
            serial_number: row.serial_number,
            ip_address: row.ip_address,
            user_agent: row.user_agent,
            selected_profile_id: row.selected_profile_id,
            selected_profile_name: row.selected_profile_name,
            known_device: row.known_device != 0,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, FromRow)]
struct BuildJobRow {
    id: i64,
    managed_job_id: Option<String>,
    requested_artifact_type: String,
    build_spec: String,
    target: String,
    system: String,
    input_revision: String,
    input_config_hash: String,
    status: String,
    progress_percent: Option<i32>,
    progress_stage: Option<String>,
    progress_message: Option<String>,
    logs: String,
    error: String,
    rejection_code: String,
    output_path: String,
    output_sha256: String,
    output_size_bytes: i64,
    exit_code: Option<i64>,
    cache_metadata: String,
    started_at: Option<String>,
    completed_at: Option<String>,
    cancel_requested_at: Option<String>,
    created_at: String,
    updated_at: String,
}

impl TryFrom<BuildJobRow> for BuildJob {
    type Error = AppError;

    fn try_from(row: BuildJobRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            managed_job_id: row.managed_job_id,
            requested_artifact_type: row.requested_artifact_type,
            build_spec: metadata_from_db(&row.build_spec, "build job build_spec")?,
            target: row.target,
            system: row.system,
            input_revision: row.input_revision,
            input_config_hash: row.input_config_hash,
            status: row.status,
            progress_percent: row.progress_percent,
            progress_stage: row.progress_stage,
            progress_message: row.progress_message,
            logs: row.logs,
            error: row.error,
            rejection_code: row.rejection_code,
            output_path: row.output_path,
            output_sha256: row.output_sha256,
            output_size_bytes: row.output_size_bytes,
            exit_code: row.exit_code,
            cache_metadata: metadata_from_db(&row.cache_metadata, "build job cache_metadata")?,
            started_at: row.started_at,
            completed_at: row.completed_at,
            cancel_requested_at: row.cancel_requested_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct CacheArtifactRow {
    id: i64,
    managed_artifact_id: Option<String>,
    artifact_type: String,
    hash: String,
    size_bytes: i64,
    path: String,
    store_path: String,
    narinfo_path: String,
    nar_url: String,
    file_hash: String,
    nar_hash: String,
    nar_size_bytes: i64,
    closure_size_bytes: i64,
    closure_file_size_bytes: i64,
    compression: String,
    references_json: String,
    serving_url: String,
    source_build_job_id: Option<String>,
    cache_metadata: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<CacheArtifactRow> for CacheArtifact {
    type Error = AppError;

    fn try_from(row: CacheArtifactRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            managed_artifact_id: row.managed_artifact_id,
            artifact_type: row.artifact_type,
            hash: row.hash,
            size_bytes: row.size_bytes,
            path: row.path,
            store_path: row.store_path,
            narinfo_path: row.narinfo_path,
            nar_url: row.nar_url,
            file_hash: row.file_hash,
            nar_hash: row.nar_hash,
            nar_size_bytes: row.nar_size_bytes,
            closure_size_bytes: row.closure_size_bytes,
            closure_file_size_bytes: row.closure_file_size_bytes,
            compression: row.compression,
            references: json_from_db(&row.references_json, "cache artifact references_json")?,
            serving_url: row.serving_url,
            source_build_job_id: row.source_build_job_id,
            cache_metadata: metadata_from_db(&row.cache_metadata, "cache artifact metadata")?,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

pub async fn list_devices(pool: &SqlitePool) -> AppResult<Vec<Device>> {
    let rows = sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices ORDER BY COALESCE(last_seen_at, created_at) DESC, mac ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(Device::from).collect())
}

pub async fn get_device(pool: &SqlitePool, id: i64) -> AppResult<Device> {
    let row = sqlx::query_as::<_, DeviceRow>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(row.into())
}

pub async fn get_device_by_mac(pool: &SqlitePool, mac: &str) -> AppResult<Option<Device>> {
    let mac = normalize_mac(mac)?;
    let row = sqlx::query_as::<_, DeviceRow>("SELECT * FROM devices WHERE mac = ?")
        .bind(mac)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(Device::from))
}

pub async fn get_device_by_serial(pool: &SqlitePool, serial: &str) -> AppResult<Option<Device>> {
    let serial = serial.trim();
    if serial.is_empty() || serial.len() > 128 {
        return Ok(None);
    }
    let row = sqlx::query_as::<_, DeviceRow>("SELECT * FROM devices WHERE serial_number = ?")
        .bind(serial)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(Device::from))
}

/// The network reinstall Manage bound to this MAC's row, if any.
pub async fn reinstall_request_for_mac(pool: &SqlitePool, mac: &str) -> AppResult<Option<String>> {
    let mac = normalize_mac(mac)?;
    let request_id: Option<Option<String>> = sqlx::query_scalar(
        "SELECT reinstall_request_id FROM devices
         WHERE mac = ? AND managed_device_id IS NOT NULL",
    )
    .bind(mac)
    .fetch_optional(pool)
    .await?;
    Ok(request_id.flatten())
}

/// Some row holds this usable serial number: this Nest has seen the
/// computer, through whichever adapter. Case is ignored as in
/// `boot_identity::same_serial`.
pub async fn serial_is_registered(pool: &SqlitePool, serial: &str) -> AppResult<bool> {
    let registered: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM devices WHERE lower(serial_number) = lower(?))",
    )
    .bind(serial)
    .fetch_one(pool)
    .await?;
    Ok(registered != 0)
}

/// How a network boot request that carries a MAC address resolved.
#[derive(Debug)]
pub enum SeenDevice {
    /// The row for the MAC, and whether it existed before this request.
    Device { device: Device, known: bool },
    /// The MAC belongs to `registered`, whose usable serial number differs
    /// from the one this request reported: another computer is booting
    /// through that network adapter. The row was left untouched.
    SerialConflict { registered: Device },
}

#[cfg(test)]
impl SeenDevice {
    pub(crate) fn expect_device(self) -> (Device, bool) {
        match self {
            Self::Device { device, known } => (device, known),
            Self::SerialConflict { registered } => {
                panic!("unexpected serial conflict with device {}", registered.id)
            }
        }
    }
}

/// Find or record the computer behind a network boot request. The MAC
/// selects the row; a usable serial number only fills in a row that has none
/// and, when it differs from the row's, reports a conflict instead of
/// treating the request as that computer. A new MAC always gets its own row:
/// a serial alone never selects another computer's row.
pub async fn upsert_seen_device(
    pool: &SqlitePool,
    mac: &str,
    serial_number: Option<&str>,
) -> AppResult<SeenDevice> {
    upsert_seen_device_with_retention(
        pool,
        mac,
        serial_number,
        MAX_AUTO_DISCOVERED_DEVICES_RETAINED,
    )
    .await
}

async fn upsert_seen_device_with_retention(
    pool: &SqlitePool,
    mac: &str,
    serial_number: Option<&str>,
    max_auto_devices: i64,
) -> AppResult<SeenDevice> {
    let mac = normalize_mac(mac)?;
    let incoming = serial_number.and_then(usable_serial);
    let now = now_rfc3339();
    if let Some(existing) = get_device_by_mac(pool, &mac).await? {
        let stored = existing.serial_number.as_deref().and_then(usable_serial);
        // A row without a usable serial (every row discovered before boot
        // requests carried one) takes the first usable serial it sees, and a
        // first word stored by old menu links takes the full serial.
        let fill = match (stored.as_deref(), incoming.as_deref()) {
            (Some(stored), Some(incoming)) if same_serial(stored, incoming) => None,
            (Some(stored), Some(incoming)) if stored_by_old_menu_link(stored, incoming) => {
                Some(incoming)
            }
            (Some(_), Some(_)) => {
                return Ok(SeenDevice::SerialConflict {
                    registered: existing,
                });
            }
            (None, Some(incoming)) => Some(incoming),
            (_, None) => None,
        };
        sqlx::query("UPDATE devices SET last_seen_at = ?, updated_at = ? WHERE id = ?")
            .bind(&now)
            .bind(&now)
            .bind(existing.id)
            .execute(pool)
            .await?;
        if let Some(fill) = fill {
            // One statement, so a concurrent managed sync that moved this
            // serial or changed the row in between wins instead of turning
            // the boot into a UNIQUE failure.
            sqlx::query(
                "UPDATE devices SET serial_number = ?1
                 WHERE id = ?2 AND serial_number IS ?3
                   AND NOT EXISTS (
                       SELECT 1 FROM devices WHERE serial_number = ?1 AND id <> ?2
                   )",
            )
            .bind(fill)
            .bind(existing.id)
            .bind(&existing.serial_number)
            .execute(pool)
            .await?;
        }
        return Ok(SeenDevice::Device {
            device: get_device(pool, existing.id).await?,
            known: true,
        });
    }

    // Serial numbers are unique per Nest: a serial another row holds is not
    // copied onto the new one.
    sqlx::query(
        "INSERT INTO devices
         (mac, serial_number, last_seen_at, notes, tags, created_at, updated_at)
         SELECT ?1,
                CASE WHEN EXISTS (SELECT 1 FROM devices WHERE serial_number = ?2)
                     THEN NULL ELSE ?2 END,
                ?3, '', '[]', ?3, ?3",
    )
    .bind(&mac)
    .bind(incoming)
    .bind(&now)
    .execute(pool)
    .await?;

    let device = get_device_by_mac(pool, &mac)
        .await?
        .ok_or(AppError::NotFound)?;
    prune_auto_discovered_devices(pool, max_auto_devices).await?;
    Ok(SeenDevice::Device {
        device,
        known: false,
    })
}

async fn prune_auto_discovered_devices(pool: &SqlitePool, max_devices: i64) -> AppResult<()> {
    sqlx::query(
        "DELETE FROM devices
         WHERE managed_client_id IS NULL
           AND last_seen_at IS NOT NULL
           AND hostname IS NULL
           AND default_profile_id IS NULL
           AND one_time_profile_id IS NULL
           AND notes = ''
           AND tags = '[]'
           AND id NOT IN (
               SELECT id FROM devices
               WHERE managed_client_id IS NULL
                 AND last_seen_at IS NOT NULL
                 AND hostname IS NULL
                 AND default_profile_id IS NULL
                 AND one_time_profile_id IS NULL
                 AND notes = ''
                 AND tags = '[]'
               ORDER BY COALESCE(last_seen_at, created_at) DESC, id DESC
               LIMIT ?
           )",
    )
    .bind(max_devices.max(1))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch_device_seen(pool: &SqlitePool, device_id: i64) -> AppResult<Device> {
    let now = now_rfc3339();
    sqlx::query("UPDATE devices SET last_seen_at = ?, updated_at = ? WHERE id = ?")
        .bind(&now)
        .bind(&now)
        .bind(device_id)
        .execute(pool)
        .await?;
    get_device(pool, device_id).await
}

/// Remove a discovery-only row when the first automatic enrollment launch
/// could not be created. Every mutable ownership/assignment field is checked
/// again in SQLite so a concurrent managed sync or operator change wins and is
/// never rolled back by the request that originally discovered the MAC.
pub async fn remove_unclaimed_auto_discovered_device(
    pool: &SqlitePool,
    device_id: i64,
) -> AppResult<bool> {
    let removed = sqlx::query(
        "DELETE FROM devices
         WHERE id = ?
           AND managed_client_id IS NULL
           AND managed_device_id IS NULL
           AND reinstall_request_id IS NULL
           AND last_seen_at IS NOT NULL
           AND hostname IS NULL
           AND default_profile_id IS NULL
           AND one_time_profile_id IS NULL
           AND one_time_consumed_at IS NULL
           AND last_selected_profile_id IS NULL
           AND notes = ''
           AND tags = '[]'",
    )
    .bind(device_id)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(removed == 1)
}

pub async fn create_device(pool: &SqlitePool, input: CreateDeviceRequest) -> AppResult<Device> {
    let mac = normalize_mac(&input.mac)?;
    let now = now_rfc3339();
    let hostname = clean_optional_string(input.hostname);
    let serial_number = clean_optional_string(input.serial_number);
    let notes = input.notes.unwrap_or_default();
    let tags = clean_tags(input.tags.unwrap_or_default());
    validate_device_metadata(hostname.as_deref(), serial_number.as_deref(), &notes, &tags)?;
    validate_profile_assignment_id(pool, input.default_profile_id, "device default_profile_id")
        .await?;
    validate_profile_assignment_id(
        pool,
        input.one_time_profile_id,
        "device one_time_profile_id",
    )
    .await?;
    let tags = serde_json::to_string(&tags).map_err(|err| AppError::Validation(err.to_string()))?;

    sqlx::query(
        "INSERT INTO devices
         (mac, hostname, serial_number, notes, tags, default_profile_id, one_time_profile_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&mac)
    .bind(hostname)
    .bind(serial_number)
    .bind(notes)
    .bind(tags)
    .bind(input.default_profile_id)
    .bind(input.one_time_profile_id)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    get_device_by_mac(pool, &mac)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn update_device(
    pool: &SqlitePool,
    id: i64,
    input: UpdateDeviceRequest,
) -> AppResult<Device> {
    let current = get_device(pool, id).await?;
    let hostname = input
        .hostname
        .map(clean_optional_string)
        .unwrap_or(current.hostname);
    let serial_number = input
        .serial_number
        .map(clean_optional_string)
        .unwrap_or(current.serial_number);
    let notes = input.notes.unwrap_or(current.notes);
    let tags = input.tags.map(clean_tags).unwrap_or(current.tags);
    validate_device_metadata(hostname.as_deref(), serial_number.as_deref(), &notes, &tags)?;
    let tags_json =
        serde_json::to_string(&tags).map_err(|err| AppError::Validation(err.to_string()))?;
    let default_profile_id = input
        .default_profile_id
        .unwrap_or(current.default_profile_id);
    let one_time_profile_id = input
        .one_time_profile_id
        .unwrap_or(current.one_time_profile_id);
    validate_profile_assignment_id(pool, default_profile_id, "device default_profile_id").await?;
    validate_profile_assignment_id(pool, one_time_profile_id, "device one_time_profile_id").await?;
    let now = now_rfc3339();

    sqlx::query(
        "UPDATE devices
         SET hostname = ?, serial_number = ?, notes = ?, tags = ?,
             default_profile_id = ?, one_time_profile_id = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(hostname)
    .bind(serial_number)
    .bind(notes)
    .bind(tags_json)
    .bind(default_profile_id)
    .bind(one_time_profile_id)
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await?;

    get_device(pool, id).await
}

pub async fn delete_device(pool: &SqlitePool, id: i64) -> AppResult<()> {
    let affected = sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

pub async fn set_device_last_selected(
    pool: &SqlitePool,
    device_id: i64,
    profile_id: i64,
) -> AppResult<()> {
    let now = now_rfc3339();
    sqlx::query("UPDATE devices SET last_selected_profile_id = ?, updated_at = ? WHERE id = ?")
        .bind(profile_id)
        .bind(&now)
        .bind(device_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn consume_one_time_profile(
    pool: &SqlitePool,
    device_id: i64,
    profile_id: i64,
) -> AppResult<()> {
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE devices
         SET one_time_profile_id = NULL,
             one_time_consumed_at = ?,
             last_selected_profile_id = ?,
             updated_at = ?
         WHERE id = ? AND one_time_profile_id = ?",
    )
    .bind(&now)
    .bind(profile_id)
    .bind(&now)
    .bind(device_id)
    .bind(profile_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_profiles(pool: &SqlitePool) -> AppResult<Vec<BootProfile>> {
    profile_rows_to_models(
        sqlx::query_as::<_, BootProfileRow>("SELECT * FROM boot_profiles ORDER BY name ASC")
            .fetch_all(pool)
            .await?,
    )
}

pub async fn list_enabled_profiles(pool: &SqlitePool) -> AppResult<Vec<BootProfile>> {
    profile_rows_to_models(
        sqlx::query_as::<_, BootProfileRow>(
            "SELECT * FROM boot_profiles WHERE enabled = 1 ORDER BY is_default DESC, name ASC",
        )
        .fetch_all(pool)
        .await?,
    )
}

pub async fn get_profile(pool: &SqlitePool, id: i64) -> AppResult<BootProfile> {
    let row = sqlx::query_as::<_, BootProfileRow>("SELECT * FROM boot_profiles WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    row.try_into()
}

pub async fn create_profile(
    pool: &SqlitePool,
    input: CreateBootProfileRequest,
) -> AppResult<BootProfile> {
    validate_profile_name(&input.name)?;
    let description = input.description.unwrap_or_default();
    let enabled = input.enabled.unwrap_or(true);
    let is_default = input.is_default.unwrap_or(false);
    let one_time = input.one_time.unwrap_or(false);
    let raw_script = clean_optional_string(input.raw_script);
    validate_profile_description(Some(&description))?;
    validate_profile_raw_script(raw_script.as_deref())?;
    validate_profile_shape(input.profile_type, raw_script.as_deref())?;
    if is_default {
        validate_assignable_profile_fields(
            "default profile",
            enabled,
            input.profile_type,
            raw_script.as_deref(),
        )?;
        clear_default_profiles(pool).await?;
    }

    let now = now_rfc3339();
    let result = sqlx::query(
        "INSERT INTO boot_profiles
         (name, description, profile_type, enabled, is_default, one_time,
          raw_script, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(input.name.trim())
    .bind(description)
    .bind(input.profile_type.as_str())
    .bind(bool_to_i64(enabled))
    .bind(bool_to_i64(is_default))
    .bind(bool_to_i64(one_time))
    .bind(raw_script)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    get_profile(pool, result.last_insert_rowid()).await
}

pub async fn update_profile(
    pool: &SqlitePool,
    id: i64,
    input: UpdateBootProfileRequest,
) -> AppResult<BootProfile> {
    let current = get_profile(pool, id).await?;
    let name = input.name.unwrap_or(current.name);
    validate_profile_name(&name)?;
    let description = input.description.unwrap_or(current.description);
    let profile_type = input.profile_type.unwrap_or(current.profile_type);
    let enabled = input.enabled.unwrap_or(current.enabled);
    let is_default = input.is_default.unwrap_or(current.is_default);
    let one_time = input.one_time.unwrap_or(current.one_time);
    let raw_script = input
        .raw_script
        .map(clean_optional_string)
        .unwrap_or(current.raw_script);

    validate_profile_description(Some(&description))?;
    validate_profile_raw_script(raw_script.as_deref())?;
    validate_profile_shape(profile_type, raw_script.as_deref())?;

    if is_default {
        validate_assignable_profile_fields(
            "default profile",
            enabled,
            profile_type,
            raw_script.as_deref(),
        )?;
        clear_default_profiles(pool).await?;
    } else if !profile_fields_have_boot_action(profile_type, raw_script.as_deref()) || !enabled {
        validate_profile_has_no_device_assignments(pool, id).await?;
    }

    let now = now_rfc3339();
    sqlx::query(
        "UPDATE boot_profiles
         SET name = ?, description = ?, profile_type = ?, enabled = ?, is_default = ?,
             one_time = ?, raw_script = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(name.trim())
    .bind(description)
    .bind(profile_type.as_str())
    .bind(bool_to_i64(enabled))
    .bind(bool_to_i64(is_default))
    .bind(bool_to_i64(one_time))
    .bind(raw_script)
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await?;

    get_profile(pool, id).await
}

pub async fn delete_profile(pool: &SqlitePool, id: i64) -> AppResult<()> {
    let affected = sqlx::query("DELETE FROM boot_profiles WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected();
    if affected == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

pub async fn insert_boot_event(pool: &SqlitePool, event: NewBootEvent) -> AppResult<BootEvent> {
    insert_boot_event_with_retention(pool, event, MAX_BOOT_EVENTS_RETAINED).await
}

async fn insert_boot_event_with_retention(
    pool: &SqlitePool,
    event: NewBootEvent,
    max_events: i64,
) -> AppResult<BootEvent> {
    let now = now_rfc3339();
    let result = sqlx::query(
        "INSERT INTO boot_events
         (device_id, mac, serial_number, ip_address, user_agent,
          selected_profile_id, selected_profile_name, known_device, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(event.device_id)
    .bind(event.mac)
    .bind(event.serial_number)
    .bind(event.ip_address)
    .bind(event.user_agent)
    .bind(event.selected_profile_id)
    .bind(event.selected_profile_name)
    .bind(bool_to_i64(event.known_device))
    .bind(&now)
    .execute(pool)
    .await?;

    let event = get_boot_event(pool, result.last_insert_rowid()).await?;
    prune_boot_events(pool, max_events).await?;
    Ok(event)
}

async fn prune_boot_events(pool: &SqlitePool, max_events: i64) -> AppResult<()> {
    sqlx::query(
        "DELETE FROM boot_events
         WHERE id NOT IN (
             SELECT id
             FROM (
                 SELECT id FROM boot_events ORDER BY id DESC LIMIT ?
             )
             UNION
             SELECT id
             FROM (
                 SELECT id
                 FROM boot_events
                 WHERE known_device != 0
                   AND selected_profile_id IS NOT NULL
                 ORDER BY id DESC
                 LIMIT ?
             )
         )",
    )
    .bind(max_events.max(1))
    .bind(max_events.max(1))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_boot_events(pool: &SqlitePool, limit: i64) -> AppResult<Vec<BootEvent>> {
    let rows = sqlx::query_as::<_, BootEventRow>(
        "SELECT * FROM boot_events ORDER BY created_at DESC LIMIT ?",
    )
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(BootEvent::from).collect())
}

async fn get_boot_event(pool: &SqlitePool, id: i64) -> AppResult<BootEvent> {
    let row = sqlx::query_as::<_, BootEventRow>("SELECT * FROM boot_events WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(row.into())
}

pub async fn list_build_jobs(pool: &SqlitePool) -> AppResult<Vec<BuildJob>> {
    let rows = sqlx::query_as::<_, BuildJobRow>(
        "SELECT * FROM nest_build_jobs ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(pool)
    .await?;
    build_job_rows_to_models(rows)
}

/// Read a fair, cursor-rotated page of managed build evidence without first
/// materializing every potentially MiB-sized build specification and metadata
/// document. Local-only jobs are excluded because Tiaris cannot correlate or
/// consume them.
///
/// `settled` lists `(id, updated_at)` of terminal jobs whose result Manage
/// settled: they stay out of the page until they change.
#[allow(clippy::too_many_arguments)]
pub async fn list_build_jobs_report_page(
    pool: &SqlitePool,
    active_cursor: Option<i64>,
    rejection_cursor: Option<i64>,
    terminal_cursor: Option<i64>,
    priority_round: u8,
    settled: &[(i64, String)],
    max_items: usize,
    estimated_byte_budget: usize,
) -> AppResult<Vec<BuildJob>> {
    let max_items = max_items.max(1).min(i64::MAX as usize) as i64;
    let estimated_byte_budget = estimated_byte_budget.max(1).min(i64::MAX as usize) as i64;
    let settled = json!(settled).to_string();
    let rows = sqlx::query_as::<_, BuildJobRow>(
        r#"WITH settled AS MATERIALIZED (
               SELECT json_extract(value, '$[0]') AS id,
                      json_extract(value, '$[1]') AS updated_at
               FROM json_each(?7)
           ), classified AS (
               SELECT id,
                      CASE
                          WHEN status NOT IN ('succeeded', 'failed', 'cancelled') THEN 0
                          WHEN rejection_code <> '' THEN 1
                          ELSE 2
                      END AS report_group,
                      2048 + 4 * (
                          LENGTH(COALESCE(managed_job_id, '')) +
                          LENGTH(requested_artifact_type) + LENGTH(build_spec) +
                          LENGTH(target) + LENGTH(system) + LENGTH(input_revision) +
                          LENGTH(input_config_hash) + LENGTH(status) +
                          LENGTH(COALESCE(progress_stage, '')) +
                          LENGTH(COALESCE(progress_message, '')) + LENGTH(logs) +
                          LENGTH(error) + LENGTH(rejection_code) + LENGTH(output_path) +
                          LENGTH(output_sha256) + LENGTH(cache_metadata) +
                          LENGTH(COALESCE(started_at, '')) +
                          LENGTH(COALESCE(completed_at, '')) +
                          LENGTH(COALESCE(cancel_requested_at, '')) +
                          LENGTH(created_at) + LENGTH(updated_at)
                      ) AS estimated_bytes
               FROM nest_build_jobs
               WHERE managed_job_id IS NOT NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM settled
                     WHERE settled.id = nest_build_jobs.id
                       AND settled.updated_at = nest_build_jobs.updated_at
                 )
           ), rotated AS (
               SELECT *,
                      CASE report_group
                          WHEN 0 THEN CASE WHEN ?1 IS NULL OR id < ?1 THEN 0 ELSE 1 END
                          WHEN 1 THEN CASE WHEN ?2 IS NULL OR id < ?2 THEN 0 ELSE 1 END
                          ELSE CASE WHEN ?3 IS NULL OR id < ?3 THEN 0 ELSE 1 END
                      END AS wrap_group
               FROM classified
           ), grouped AS (
               SELECT *,
                      ROW_NUMBER() OVER (
                          PARTITION BY report_group
                          ORDER BY wrap_group, id DESC
                      ) AS group_position
               FROM rotated
           ), prioritized AS (
               SELECT *,
                      CASE (?4 % 4)
                          WHEN 0 THEN report_group
                          WHEN 1 THEN CASE report_group WHEN 2 THEN 0 WHEN 1 THEN 1 ELSE 2 END
                          WHEN 2 THEN CASE report_group WHEN 1 THEN 0 WHEN 0 THEN 1 ELSE 2 END
                          ELSE report_group
                      END AS group_priority
               FROM grouped
           ), ranked AS (
               SELECT *,
                      ROW_NUMBER() OVER (
                          ORDER BY group_position, group_priority
                      ) AS report_position,
                      SUM(estimated_bytes) OVER (
                          ORDER BY group_position, group_priority
                      ) AS cumulative_bytes
               FROM prioritized
           )
           SELECT job.*
           FROM ranked
           JOIN nest_build_jobs job ON job.id = ranked.id
           WHERE ranked.report_position = 1
              OR (ranked.report_position <= ?5 AND ranked.cumulative_bytes <= ?6)
           ORDER BY ranked.report_position"#,
    )
    .bind(active_cursor)
    .bind(rejection_cursor)
    .bind(terminal_cursor)
    .bind(i64::from(priority_round))
    .bind(max_items)
    .bind(estimated_byte_budget)
    .bind(settled)
    .fetch_all(pool)
    .await?;
    build_job_rows_to_models(rows)
}

pub async fn create_build_job(
    pool: &SqlitePool,
    input: CreateBuildJobRequest,
) -> AppResult<BuildJob> {
    let requested_artifact_type =
        normalize_artifact_type(&input.requested_artifact_type, "requested_artifact_type")?;
    let target = normalize_build_target(input.target.as_deref(), &requested_artifact_type)?;
    let system = normalize_build_system(input.system.as_deref().unwrap_or("x86_64-linux"))?;
    let input_revision = normalize_input_revision(&input.input_revision)?;
    let input_config_hash = normalize_sha256(&input.input_config_hash, "input_config_hash", false)?;
    let build_spec = build_spec_to_string(
        input.build_spec,
        &requested_artifact_type,
        &target,
        &system,
        &input_revision,
        &input_config_hash,
    )?;
    let cache_metadata = metadata_to_string(input.cache_metadata, "cache_metadata")?;
    let now = now_rfc3339();
    let result = sqlx::query(
        "INSERT INTO nest_build_jobs
         (requested_artifact_type, build_spec, target, system, input_revision, input_config_hash,
          status, progress_percent, progress_stage, progress_message, cache_metadata, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, 'queued', 'Waiting for Nest to claim the build', ?, ?, ?)",
    )
    .bind(requested_artifact_type)
    .bind(build_spec)
    .bind(target)
    .bind(system)
    .bind(input_revision)
    .bind(input_config_hash)
    .bind(cache_metadata)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    get_build_job(pool, result.last_insert_rowid()).await
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_managed_build_job(
    pool: &SqlitePool,
    managed_job_id: &str,
    requested_artifact_type: &str,
    build_spec: Option<Value>,
    target: Option<&str>,
    system: Option<&str>,
    input_revision: &str,
    input_config_hash: &str,
    cache_metadata: Option<Value>,
) -> AppResult<BuildJob> {
    let managed_job_id = normalize_managed_id(managed_job_id, "managed_job_id")?;
    let requested_artifact_type =
        normalize_artifact_type(requested_artifact_type, "requested_artifact_type")?;
    let target = normalize_build_target(target, &requested_artifact_type)?;
    let system = normalize_build_system(system.unwrap_or("x86_64-linux"))?;
    let input_revision = normalize_input_revision(input_revision)?;
    let input_config_hash = normalize_sha256(input_config_hash, "input_config_hash", false)?;
    let build_spec = build_spec_to_string(
        build_spec,
        &requested_artifact_type,
        &target,
        &system,
        &input_revision,
        &input_config_hash,
    )?;
    let cache_metadata = metadata_to_string(cache_metadata, "cache_metadata")?;
    let now = now_rfc3339();
    sqlx::query(
        "INSERT INTO nest_build_jobs
         (managed_job_id, requested_artifact_type, build_spec, target, system, input_revision,
          input_config_hash, status, progress_percent, progress_stage, progress_message,
          cache_metadata, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', 0, 'queued', 'Waiting for Nest to claim the build', ?, ?, ?)
         ON CONFLICT(managed_job_id) DO UPDATE SET
             requested_artifact_type = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.requested_artifact_type
                 ELSE nest_build_jobs.requested_artifact_type
             END,
             build_spec = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.build_spec
                 ELSE nest_build_jobs.build_spec
             END,
             target = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.target
                 ELSE nest_build_jobs.target
             END,
             system = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.system
                 ELSE nest_build_jobs.system
             END,
             input_revision = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.input_revision
                 ELSE nest_build_jobs.input_revision
             END,
             input_config_hash = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.input_config_hash
                 ELSE nest_build_jobs.input_config_hash
             END,
             progress_percent = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.progress_percent
                 ELSE nest_build_jobs.progress_percent
             END,
             progress_stage = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.progress_stage
                 ELSE nest_build_jobs.progress_stage
             END,
             progress_message = CASE
                 WHEN nest_build_jobs.status = 'queued' THEN excluded.progress_message
                 ELSE nest_build_jobs.progress_message
             END,
             cache_metadata = CASE
                 WHEN nest_build_jobs.status IN ('queued', 'running') THEN excluded.cache_metadata
                 ELSE nest_build_jobs.cache_metadata
             END,
             updated_at = excluded.updated_at",
    )
    .bind(&managed_job_id)
    .bind(requested_artifact_type)
    .bind(build_spec)
    .bind(target)
    .bind(system)
    .bind(input_revision)
    .bind(input_config_hash)
    .bind(cache_metadata)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;

    get_build_job_by_managed_id(pool, &managed_job_id).await
}

/// Persist a managed job that this Nest can never build as a terminal local
/// failure, so the reason reaches Tiaris on the next report.
///
/// [`upsert_managed_build_job`] validates before it writes, so a job Tiaris
/// considers valid but this Nest rejects leaves *no local row at all* -- and
/// the Nest report is assembled from local rows, so the job stayed `queued`
/// in Tiaris forever with no way to see why. Recording the rejection turns an
/// invisible stall into a visible failure an operator can act on.
///
/// Every field is sanitized rather than validated: this path must not be able
/// to fail for the same reason the strict path did.
///
/// The reason travels as an enumerated `rejection_code` as well as prose.
/// Tiaris screens reported free text for words like "credential" and blanks
/// the whole value when it finds one -- which is every protected-material
/// rejection -- so the prose alone reaches operators as "[redacted]".
///
/// Only a queued row takes the rejection. Any row Manage lists again changes
/// (`updated_at`), as in [`upsert_managed_build_job`]: a Manage restored from
/// a backup lists a rejected job again, and the result it settled before
/// must go again (`manage::compact_report`).
#[allow(clippy::too_many_arguments)]
pub async fn record_rejected_managed_build_job(
    pool: &SqlitePool,
    managed_job_id: &str,
    requested_artifact_type: &str,
    target: Option<&str>,
    system: Option<&str>,
    input_revision: &str,
    input_config_hash: &str,
    reason: &str,
) -> AppResult<()> {
    // The managed id is the row key, so it is the one field that still has to
    // be well formed. A malformed id is a Tiaris-side bug we cannot record
    // against any job; the caller logs and moves on.
    let managed_job_id = normalize_managed_id(managed_job_id, "managed_job_id")?;
    let error = format!("Nest rejected this build job: {reason}");
    let now = now_rfc3339();
    sqlx::query(
        "INSERT INTO nest_build_jobs
         (managed_job_id, requested_artifact_type, build_spec, target, system, input_revision,
          input_config_hash, status, progress_percent, progress_stage, progress_message,
          error, rejection_code, cache_metadata, completed_at, created_at, updated_at)
         VALUES (?, ?, '{}', ?, ?, ?, ?, 'failed', 100, 'failed', ?, ?, ?, '{}', ?, ?, ?)
         ON CONFLICT(managed_job_id) DO UPDATE SET
             status = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN 'failed' ELSE nest_build_jobs.status END,
             progress_percent = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN 100 ELSE nest_build_jobs.progress_percent END,
             progress_stage = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN 'failed' ELSE nest_build_jobs.progress_stage END,
             progress_message = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN excluded.progress_message ELSE nest_build_jobs.progress_message END,
             error = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN excluded.error ELSE nest_build_jobs.error END,
             rejection_code = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN excluded.rejection_code ELSE nest_build_jobs.rejection_code END,
             completed_at = CASE WHEN nest_build_jobs.status = 'queued'
                 THEN COALESCE(nest_build_jobs.completed_at, excluded.updated_at)
                 ELSE nest_build_jobs.completed_at END,
             updated_at = excluded.updated_at",
    )
    .bind(&managed_job_id)
    .bind(sanitize_report_field(
        requested_artifact_type,
        64,
        "unknown",
    ))
    .bind(sanitize_report_field(target.unwrap_or_default(), 64, ""))
    .bind(sanitize_report_field(
        system.unwrap_or_default(),
        64,
        "x86_64-linux",
    ))
    .bind(sanitize_report_field(input_revision, 256, ""))
    .bind(sanitize_report_field(input_config_hash, 64, ""))
    .bind(truncate_chars("Rejected by Nest validation", 256))
    .bind(truncate_chars(&error, 2048))
    .bind(classify_validation_rejection(reason))
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Map a validation reason onto a stable, enumerated rejection code.
///
/// Every reason reaching here is produced by the normalizers and the protected
/// material validator in this crate, so matching on their wording is a
/// same-repo concern -- no cross-component contract can drift out from under
/// it. Only the codes are a contract, and they are a closed set that can never
/// carry tenant data.
pub fn classify_validation_rejection(reason: &str) -> &'static str {
    const CODES: &[(&str, &str)] = &[
        ("contains protected material", "protected_material"),
        ("build_spec must be", "invalid_build_spec"),
        ("cache_metadata must be", "invalid_cache_metadata"),
        ("managed_job_id", "invalid_job_identity"),
        ("requested_artifact_type must be", "invalid_artifact_type"),
        ("target must be", "invalid_target"),
        ("system must be", "invalid_system"),
        ("input_revision", "invalid_input_revision"),
        ("input_config_hash must be", "invalid_input_config_hash"),
    ];
    CODES
        .iter()
        .find(|(needle, _)| reason.contains(needle))
        .map(|(_, code)| *code)
        // An unrecognized reason is still a real rejection; Tiaris renders a
        // generic message rather than dropping the job back into limbo.
        .unwrap_or("rejected")
}

/// Best-effort cleanup for values that are only ever echoed back to Tiaris.
/// Drops control characters, bounds the length, and falls back when empty.
fn sanitize_report_field(value: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned = value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect::<String>();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

pub async fn cancel_absent_managed_build_jobs(
    pool: &SqlitePool,
    retained_managed_job_ids: &[String],
) -> AppResult<usize> {
    let retained: HashSet<&str> = retained_managed_job_ids
        .iter()
        .map(String::as_str)
        .collect();
    let current = list_build_jobs(pool).await?;
    let now = now_rfc3339();
    let mut cancelled = 0usize;
    for job in current {
        let Some(managed_job_id) = job.managed_job_id.as_deref() else {
            continue;
        };
        if retained.contains(managed_job_id) || !matches!(job.status.as_str(), "queued" | "running")
        {
            continue;
        }
        sqlx::query(
            "UPDATE nest_build_jobs
             SET status = CASE WHEN status = 'queued' THEN 'cancelled' ELSE status END,
                 progress_percent = CASE WHEN status = 'queued' THEN 100 ELSE COALESCE(progress_percent, 5) END,
                 progress_stage = CASE WHEN status = 'queued' THEN 'cancelled' ELSE 'cancelling' END,
                 progress_message = CASE
                     WHEN status = 'queued' THEN 'Build cancelled before start'
                     ELSE 'Cancellation requested; waiting for Nest to stop the build'
                 END,
                 cancel_requested_at = CASE WHEN status = 'running' THEN ? ELSE cancel_requested_at END,
                 completed_at = CASE WHEN status = 'queued' THEN ? ELSE completed_at END,
                 updated_at = ?
             WHERE id = ?",
        )
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .bind(job.id)
        .execute(pool)
        .await?;
        cancelled += 1;
    }
    Ok(cancelled)
}

pub async fn cancel_managed_build_jobs(
    pool: &SqlitePool,
    managed_job_ids: &[String],
) -> AppResult<usize> {
    let now = now_rfc3339();
    let mut cancelled = 0usize;
    for managed_job_id in managed_job_ids {
        let managed_job_id = normalize_managed_id(managed_job_id, "managed_job_id")?;
        let affected = sqlx::query(
            "UPDATE nest_build_jobs
             SET status = CASE WHEN status = 'queued' THEN 'cancelled' ELSE status END,
                 progress_percent = CASE WHEN status = 'queued' THEN 100 ELSE COALESCE(progress_percent, 5) END,
                 progress_stage = CASE WHEN status = 'queued' THEN 'cancelled' ELSE 'cancelling' END,
                 progress_message = CASE
                     WHEN status = 'queued' THEN 'Build cancelled before start'
                     ELSE 'Cancellation requested; waiting for Nest to stop the build'
                 END,
                 cancel_requested_at = CASE WHEN status = 'running' THEN ? ELSE cancel_requested_at END,
                 completed_at = CASE WHEN status = 'queued' THEN ? ELSE completed_at END,
                 updated_at = ?
             WHERE managed_job_id = ? AND status IN ('queued', 'running')",
        )
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .bind(&managed_job_id)
        .execute(pool)
        .await?
        .rows_affected();
        cancelled += affected as usize;
    }
    Ok(cancelled)
}

pub async fn recover_running_build_jobs(pool: &SqlitePool, reason: &str) -> AppResult<usize> {
    let now = now_rfc3339();
    let error = bounded_error_text(reason);
    let affected = sqlx::query(
        "UPDATE nest_build_jobs
         SET status = 'failed',
             progress_percent = 100,
             progress_stage = 'failed',
             progress_message = 'Build interrupted by Nest restart recovery',
             error = ?,
             completed_at = ?,
             updated_at = ?
         WHERE status = 'running'",
    )
    .bind(error)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected as usize)
}

pub async fn fail_running_build_job_after_worker_error(
    pool: &SqlitePool,
    id: i64,
    reason: &str,
) -> AppResult<bool> {
    let now = now_rfc3339();
    let error = bounded_error_text(reason);
    let affected = sqlx::query(
        "UPDATE nest_build_jobs
         SET status = 'failed',
             progress_percent = 100,
             progress_stage = 'failed',
             progress_message = 'Build stopped safely after an internal worker error',
             error = ?,
             completed_at = ?,
             updated_at = ?
         WHERE id = ? AND status = 'running'",
    )
    .bind(error)
    .bind(&now)
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected > 0)
}

pub async fn claim_next_build_job(pool: &SqlitePool) -> AppResult<Option<BuildJob>> {
    let now = now_rfc3339();
    let row = sqlx::query_as::<_, BuildJobRow>(
        "UPDATE nest_build_jobs
         SET status = 'running',
             progress_percent = 5,
             progress_stage = 'claimed',
             progress_message = 'Build claimed by Nest',
             started_at = COALESCE(started_at, ?),
             cancel_requested_at = NULL,
             logs = '',
             error = '',
             updated_at = ?
         WHERE id = (
             SELECT id FROM nest_build_jobs
             WHERE status = 'queued'
             ORDER BY created_at ASC, id ASC
             LIMIT 1
         )
         RETURNING *",
    )
    .bind(&now)
    .bind(&now)
    .fetch_optional(pool)
    .await?;
    row.map(BuildJob::try_from).transpose()
}

pub async fn build_job_cancel_requested(pool: &SqlitePool, id: i64) -> AppResult<bool> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, cancel_requested_at FROM nest_build_jobs WHERE id = ?")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row
        .map(|(status, cancel_requested_at)| {
            status == "cancelled"
                || cancel_requested_at
                    .as_deref()
                    .is_some_and(|value| !value.is_empty())
        })
        .unwrap_or(true))
}

pub async fn update_build_job_logs(pool: &SqlitePool, id: i64, logs: &str) -> AppResult<()> {
    busy::publish("build-logs", busy::BRIEF, || {
        update_build_job_logs_once(pool, id, logs)
    })
    .await?;
    Ok(())
}

pub(crate) async fn update_build_job_logs_once(
    pool: &SqlitePool,
    id: i64,
    logs: &str,
) -> Result<(), sqlx::Error> {
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE nest_build_jobs
         SET logs = ?, updated_at = ?
         WHERE id = ? AND status = 'running'",
    )
    .bind(bounded_log_text(logs))
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_build_job_progress(
    pool: &SqlitePool,
    id: i64,
    progress_percent: Option<i32>,
    progress_stage: &str,
    progress_message: &str,
) -> AppResult<()> {
    busy::publish("build-progress", busy::BRIEF, || {
        update_build_job_progress_once(pool, id, progress_percent, progress_stage, progress_message)
    })
    .await?;
    Ok(())
}

pub(crate) async fn update_build_job_progress_once(
    pool: &SqlitePool,
    id: i64,
    progress_percent: Option<i32>,
    progress_stage: &str,
    progress_message: &str,
) -> Result<(), sqlx::Error> {
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE nest_build_jobs
         SET progress_percent = ?,
             progress_stage = ?,
             progress_message = ?,
             updated_at = ?
         WHERE id = ? AND status = 'running'",
    )
    .bind(normalize_build_progress_percent(
        progress_percent,
        "running",
    ))
    .bind(bounded_progress_stage(progress_stage))
    .bind(bounded_progress_message(progress_message))
    .bind(&now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn finish_build_job(
    pool: &SqlitePool,
    id: i64,
    status: &str,
    logs: &str,
    error: &str,
    output_path: &str,
    output_sha256: &str,
    output_size_bytes: i64,
    exit_code: Option<i64>,
    cache_metadata: Option<Value>,
) -> AppResult<BuildJob> {
    validate_terminal_build_status(status)?;
    let logs = bounded_log_text(logs);
    let error = bounded_error_text(error);
    let output_path = normalize_optional_absolute_path(output_path, "output_path")?;
    let output_sha256 = normalize_sha256(output_sha256, "output_sha256", true)?;
    validate_non_negative_i64(output_size_bytes, "output_size_bytes")?;
    let progress_message = terminal_build_progress_message(status, cache_metadata.as_ref());
    let cache_metadata = metadata_to_string(cache_metadata, "cache_metadata")?;
    let cancelled_metadata =
        metadata_to_string(Some(json!({"cancelled": true})), "cache_metadata")?;
    let cancel_override = i64::from(status != "cancelled");
    let progress_stage = terminal_build_progress_stage(status);
    let now = now_rfc3339();
    let statement = "UPDATE nest_build_jobs
         SET status = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN 'cancelled'
                 ELSE ?
             END,
             logs = ?,
             error = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN 'build cancelled by Tiaris'
                 ELSE ?
             END,
             output_path = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN ''
                 ELSE ?
             END,
             output_sha256 = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN ''
                 ELSE ?
             END,
             output_size_bytes = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN 0
                 ELSE ?
             END,
             exit_code = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN NULL
                 ELSE ?
             END,
             cache_metadata = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN ?
                 ELSE ?
             END,
             progress_percent = 100,
             progress_stage = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN 'cancelled'
                 ELSE ?
             END,
             progress_message = CASE
                 WHEN cancel_requested_at IS NOT NULL AND ? = 1 THEN 'Build cancelled by Tiaris'
                 ELSE ?
             END,
             completed_at = ?,
             updated_at = ?
         WHERE id = ?
           AND NOT EXISTS (
               SELECT 1 FROM protected_build_job_remediations remediation
               WHERE remediation.job_id = nest_build_jobs.id
           )";
    busy::publish("build-result", busy::OUTCOME, || {
        sqlx::query(statement)
            .bind(cancel_override)
            .bind(status)
            .bind(&logs)
            .bind(cancel_override)
            .bind(&error)
            .bind(cancel_override)
            .bind(&output_path)
            .bind(cancel_override)
            .bind(&output_sha256)
            .bind(cancel_override)
            .bind(output_size_bytes)
            .bind(cancel_override)
            .bind(exit_code)
            .bind(cancel_override)
            .bind(&cancelled_metadata)
            .bind(&cache_metadata)
            .bind(cancel_override)
            .bind(progress_stage)
            .bind(cancel_override)
            .bind(&progress_message)
            .bind(&now)
            .bind(&now)
            .bind(id)
            .execute(pool)
    })
    .await?;
    let job = get_build_job(pool, id).await?;
    if job.status == "failed" {
        let error_kind = job
            .cache_metadata
            .get("error_kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        tracing::warn!(
            job_id = job.id,
            error_kind = %bounded_error_text(error_kind),
            error = %job.error,
            "Nest build job failed"
        );
    }
    Ok(job)
}

#[allow(clippy::too_many_arguments)]
pub async fn update_build_job_report(
    pool: &SqlitePool,
    managed_job_id: &str,
    status: &str,
    progress_percent: Option<i32>,
    progress_stage: Option<&str>,
    progress_message: Option<&str>,
    logs: &str,
    error: &str,
    output_path: &str,
    output_sha256: &str,
    output_size_bytes: i64,
    started_at: Option<&str>,
    completed_at: Option<&str>,
    cache_metadata: Option<Value>,
) -> AppResult<BuildJob> {
    let managed_job_id = normalize_managed_id(managed_job_id, "managed_job_id")?;
    validate_build_status(status)?;
    let progress_percent = normalize_build_progress_percent(progress_percent, status);
    let progress_stage = progress_stage.map(bounded_progress_stage);
    let progress_message = progress_message.map(bounded_progress_message);
    let logs = bounded_log_text(logs);
    let error = bounded_error_text(error);
    let output_path = normalize_optional_absolute_path(output_path, "output_path")?;
    let output_sha256 = normalize_sha256(output_sha256, "output_sha256", true)?;
    validate_non_negative_i64(output_size_bytes, "output_size_bytes")?;
    validate_optional_timestamp(started_at, "started_at")?;
    validate_optional_timestamp(completed_at, "completed_at")?;
    let cache_metadata = metadata_to_string(cache_metadata, "cache_metadata")?;
    let now = now_rfc3339();
    sqlx::query(
        "UPDATE nest_build_jobs
         SET status = ?,
             progress_percent = ?,
             progress_stage = ?,
             progress_message = ?,
             logs = ?,
             error = ?,
             output_path = ?,
             output_sha256 = ?,
             output_size_bytes = ?,
             started_at = ?,
             completed_at = ?,
             cache_metadata = ?,
             updated_at = ?
         WHERE managed_job_id = ?
           AND NOT EXISTS (
               SELECT 1 FROM protected_build_job_remediations remediation
               WHERE remediation.job_id = nest_build_jobs.id
           )",
    )
    .bind(status)
    .bind(progress_percent)
    .bind(progress_stage)
    .bind(progress_message)
    .bind(logs)
    .bind(error)
    .bind(output_path)
    .bind(output_sha256)
    .bind(output_size_bytes)
    .bind(started_at.map(str::to_string))
    .bind(completed_at.map(str::to_string))
    .bind(cache_metadata)
    .bind(&now)
    .bind(&managed_job_id)
    .execute(pool)
    .await?;

    get_build_job_by_managed_id(pool, &managed_job_id).await
}

/// Summary paths must never deserialize multi-megabyte closure manifests.
pub async fn count_cache_artifacts(pool: &SqlitePool) -> AppResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT COUNT(*) FROM nest_cache_artifacts")
            .fetch_one(pool)
            .await?,
    )
}

#[derive(Debug, FromRow)]
pub(crate) struct CacheArtifactRoot {
    pub id: i64,
    pub artifact_type: String,
    pub hash: String,
    pub path: String,
    pub store_path: String,
    pub narinfo_path: String,
    pub nar_url: String,
    pub source_build_job_id: Option<String>,
    pub size_bytes: i64,
    pub closure_file_size_bytes: i64,
    pub created_at: String,
}

/// Only graph roots and eviction attributes; no logs or JSON metadata.
pub(crate) async fn list_cache_artifact_roots(
    pool: &SqlitePool,
) -> AppResult<Vec<CacheArtifactRoot>> {
    Ok(sqlx::query_as::<_, CacheArtifactRoot>(
        "SELECT id, artifact_type, hash, path, store_path, narinfo_path, nar_url,
                source_build_job_id, size_bytes, closure_file_size_bytes, created_at
         FROM nest_cache_artifacts ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(pool)
    .await?)
}

#[derive(FromRow)]
pub(crate) struct BuildJobRetentionState {
    pub managed_job_id: Option<String>,
    pub status: String,
}

pub(crate) async fn build_job_retention_states(
    pool: &SqlitePool,
) -> AppResult<Vec<BuildJobRetentionState>> {
    Ok(sqlx::query_as::<_, BuildJobRetentionState>(
        "SELECT managed_job_id, status FROM nest_build_jobs ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(pool)
    .await?)
}

/// One full manifest at a time during exceptional corruption cascades.
pub(crate) async fn next_cache_artifact(
    pool: &SqlitePool,
    after: i64,
) -> AppResult<Option<CacheArtifact>> {
    sqlx::query_as::<_, CacheArtifactRow>(
        "SELECT * FROM nest_cache_artifacts WHERE id > ? ORDER BY id LIMIT 1",
    )
    .bind(after)
    .fetch_optional(pool)
    .await?
    .map(CacheArtifact::try_from)
    .transpose()
}

pub async fn list_cache_artifacts(pool: &SqlitePool) -> AppResult<Vec<CacheArtifact>> {
    let rows = sqlx::query_as::<_, CacheArtifactRow>(
        "SELECT * FROM nest_cache_artifacts ORDER BY created_at DESC, id DESC",
    )
    .fetch_all(pool)
    .await?;
    cache_artifact_rows_to_models(rows)
}

/// Read a restart-safe cache inventory page for one generation without
/// materializing the entire metadata inventory first.
///
/// `estimated_byte_budget` is deliberately conservative: persisted JSON and
/// strings are charged four times plus per-row envelope headroom. This covers
/// the maximum UTF-8 width of SQLite text before JSON serialization. The caller still
/// performs exact streaming JSON measurement, but this query keeps the
/// preflight working set bounded when individual metadata documents approach
/// the 24 MiB persistence limit.
///
/// `acknowledged` lists `(id, updated_at)` of artifacts whose closure evidence
/// Manage acknowledged: unchanged since, they come without `closure_manifest`
/// (and are charged without it), which keeps a whole inventory on one page.
pub async fn list_cache_artifacts_report_page(
    pool: &SqlitePool,
    cursor: Option<i64>,
    acknowledged: &[(i64, String)],
    max_items: usize,
    estimated_byte_budget: usize,
) -> AppResult<(Vec<CacheArtifact>, bool)> {
    let max_items = max_items.max(1).min(i64::MAX as usize) as i64;
    let estimated_byte_budget = estimated_byte_budget.max(1).min(i64::MAX as usize) as i64;
    let acknowledged = json!(acknowledged).to_string();
    let rows = sqlx::query_as::<_, CacheArtifactRow>(
        r#"WITH acknowledged AS MATERIALIZED (
               SELECT json_extract(value, '$[0]') AS id,
                      json_extract(value, '$[1]') AS updated_at
               FROM json_each(?4)
           ), reported AS MATERIALIZED (
               SELECT artifact.id,
                      CASE
                          WHEN acknowledged.id IS NOT NULL
                           AND json_type(artifact.cache_metadata, '$.closure_manifest') IS NOT NULL
                          THEN json_remove(artifact.cache_metadata, '$.closure_manifest')
                          ELSE artifact.cache_metadata
                      END AS cache_metadata
               FROM nest_cache_artifacts artifact
               LEFT JOIN acknowledged
                 ON acknowledged.id = artifact.id
                AND acknowledged.updated_at = artifact.updated_at
               WHERE ?1 IS NULL OR artifact.id < ?1
           ), ranked AS (
               SELECT artifact.id,
                      ROW_NUMBER() OVER (
                          ORDER BY artifact.id DESC
                      ) AS report_position,
                      SUM(
                          2048 + 4 * (
                              LENGTH(COALESCE(artifact.managed_artifact_id, '')) +
                              LENGTH(artifact.artifact_type) + LENGTH(artifact.hash) +
                              LENGTH(artifact.path) + LENGTH(artifact.store_path) +
                              LENGTH(artifact.narinfo_path) + LENGTH(artifact.nar_url) +
                              LENGTH(artifact.file_hash) + LENGTH(artifact.nar_hash) +
                              LENGTH(artifact.compression) + LENGTH(artifact.references_json) +
                              LENGTH(artifact.serving_url) +
                              LENGTH(COALESCE(artifact.source_build_job_id, '')) +
                              LENGTH(reported.cache_metadata) + LENGTH(artifact.created_at) +
                              LENGTH(artifact.updated_at)
                          )
                      ) OVER (
                          ORDER BY artifact.id DESC
                      ) AS cumulative_bytes
               FROM reported
               JOIN nest_cache_artifacts artifact ON artifact.id = reported.id
           )
           SELECT artifact.id, artifact.managed_artifact_id, artifact.artifact_type,
                  artifact.hash, artifact.size_bytes, artifact.path, artifact.store_path,
                  artifact.narinfo_path, artifact.nar_url, artifact.file_hash,
                  artifact.nar_hash, artifact.nar_size_bytes, artifact.closure_size_bytes,
                  artifact.closure_file_size_bytes, artifact.compression,
                  artifact.references_json, artifact.serving_url,
                  artifact.source_build_job_id, reported.cache_metadata,
                  artifact.created_at, artifact.updated_at
           FROM ranked
           JOIN nest_cache_artifacts artifact ON artifact.id = ranked.id
           JOIN reported ON reported.id = ranked.id
           WHERE ranked.report_position = 1
              OR (ranked.report_position <= ?2 AND ranked.cumulative_bytes <= ?3)
           ORDER BY artifact.id DESC"#,
    )
    .bind(cursor)
    .bind(max_items)
    .bind(estimated_byte_budget)
    .bind(acknowledged)
    .fetch_all(pool)
    .await?;
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM nest_cache_artifacts WHERE ? IS NULL OR id < ?")
            .bind(cursor)
            .bind(cursor)
            .fetch_one(pool)
            .await?;
    let complete = i64::try_from(rows.len()).is_ok_and(|count| count == remaining);
    Ok((cache_artifact_rows_to_models(rows)?, complete))
}

#[derive(Clone, Debug, FromRow)]
pub struct CacheInventoryState {
    pub instance_id: String,
    pub generation: i64,
}

pub async fn cache_inventory_state(pool: &SqlitePool) -> AppResult<CacheInventoryState> {
    sqlx::query_as::<_, CacheInventoryState>(
        "SELECT instance_id, generation FROM cache_inventory_state WHERE singleton = 1",
    )
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// The inventory identity with what the report sees of each artifact: its id
/// and when its reported content last changed, read together. The integrity
/// check's own bookkeeping advances the generation but changes neither.
pub async fn cache_inventory_snapshot(
    pool: &SqlitePool,
) -> AppResult<(CacheInventoryState, Vec<(i64, String)>)> {
    let mut tx = pool.begin().await?;
    let state = sqlx::query_as::<_, CacheInventoryState>(
        "SELECT instance_id, generation FROM cache_inventory_state WHERE singleton = 1",
    )
    .fetch_one(&mut *tx)
    .await?;
    let members = sqlx::query_as::<_, (i64, String)>(
        "SELECT id, updated_at FROM nest_cache_artifacts ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((state, members))
}

pub async fn replace_managed_cache_protections(
    pool: &SqlitePool,
    keys: &[(String, String)],
    complete: bool,
) -> AppResult<()> {
    let mut normalized = Vec::with_capacity(keys.len());
    let mut desired = std::collections::BTreeSet::new();
    for (artifact_type, hash) in keys {
        let artifact_type = normalize_artifact_type(artifact_type, "artifact_type")?;
        let hash = normalize_sha256(hash, "hash", false)?;
        if desired.insert((artifact_type.clone(), hash.clone())) {
            normalized.push((artifact_type, hash));
        }
    }
    let existing: std::collections::BTreeSet<(String, String)> =
        sqlx::query_as("SELECT artifact_type, hash FROM managed_cache_protections")
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();
    if (complete && existing == desired) || (!complete && desired.is_subset(&existing)) {
        return Ok(());
    }

    let mut tx = pool.begin().await?;
    let now = now_rfc3339();
    for (artifact_type, hash) in normalized {
        sqlx::query(
            "INSERT INTO managed_cache_protections (artifact_type, hash, updated_at)
             VALUES (?, ?, ?)
             ON CONFLICT(artifact_type, hash) DO UPDATE SET updated_at = excluded.updated_at",
        )
        .bind(artifact_type)
        .bind(hash)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
    }
    if complete {
        sqlx::query("DELETE FROM managed_cache_protections WHERE updated_at <> ?")
            .bind(&now)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn list_managed_cache_protections(
    pool: &SqlitePool,
) -> AppResult<HashSet<(String, String)>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT artifact_type, hash FROM managed_cache_protections",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

pub async fn cache_artifacts_due_for_verification(
    pool: &SqlitePool,
    limit: i64,
) -> AppResult<Vec<CacheArtifact>> {
    let rows = sqlx::query_as::<_, CacheArtifactRow>(
        "SELECT * FROM nest_cache_artifacts
         WHERE last_verified_at IS NULL
            OR julianday(last_verified_at) IS NULL
            OR julianday(last_verified_at) <= julianday('now', '-1 day')
            OR julianday(last_verified_at) > julianday('now', '+5 minutes')
         ORDER BY COALESCE(last_verified_at, '') ASC, created_at ASC, id ASC
         LIMIT ?",
    )
    .bind(limit.max(1))
    .fetch_all(pool)
    .await?;
    cache_artifact_rows_to_models(rows)
}

/// Record that every member of the artifact's closure was hashed at or after
/// `verified_at` (RFC 3339) and matched.
pub async fn mark_cache_artifact_verified(
    pool: &SqlitePool,
    id: i64,
    verified_at: &str,
) -> AppResult<()> {
    busy::publish("cache-verification", busy::BRIEF, || {
        sqlx::query(
            "UPDATE nest_cache_artifacts
             SET verification_status = 'ready', last_verified_at = ?, updated_at = updated_at
             WHERE id = ?",
        )
        .bind(verified_at)
        .bind(id)
        .execute(pool)
    })
    .await?;
    Ok(())
}

pub async fn delete_cache_artifact(pool: &SqlitePool, id: i64) -> AppResult<()> {
    busy::publish("cache-retention", busy::BRIEF, || {
        sqlx::query("DELETE FROM nest_cache_artifacts WHERE id = ?")
            .bind(id)
            .execute(pool)
    })
    .await?;
    Ok(())
}

pub async fn create_cache_artifact(
    pool: &SqlitePool,
    input: CreateCacheArtifactRequest,
) -> AppResult<CacheArtifact> {
    upsert_cache_artifact(
        pool,
        None,
        &input.artifact_type,
        &input.hash,
        input.size_bytes,
        &input.path,
        input.store_path.as_deref().unwrap_or(""),
        input.narinfo_path.as_deref().unwrap_or(""),
        input.nar_url.as_deref().unwrap_or(""),
        input.file_hash.as_deref().unwrap_or(""),
        input.nar_hash.as_deref().unwrap_or(""),
        input.nar_size_bytes.unwrap_or(0),
        input.closure_size_bytes.unwrap_or(0),
        input.closure_file_size_bytes.unwrap_or(0),
        input.compression.as_deref().unwrap_or(""),
        input.references,
        input.serving_url.as_deref().unwrap_or(""),
        input.source_build_job_id.as_deref(),
        input.cache_metadata,
    )
    .await
}

/// The closure manifest an artifact of `store_path` was recorded with, from
/// the oldest such artifact that has one. A new export of the same closure
/// keeps its members' recorded provenance (`cache::ProvenanceRule`).
pub async fn recorded_closure_manifest(
    pool: &SqlitePool,
    store_path: &str,
) -> AppResult<Option<Value>> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT cache_metadata FROM nest_cache_artifacts WHERE store_path = ? ORDER BY id",
    )
    .bind(store_path)
    .fetch_all(pool)
    .await?;
    for raw in rows {
        let metadata = metadata_from_db(&raw, "cache artifact metadata")?;
        if let Some(manifest) = metadata.get("closure_manifest").filter(|m| m.is_object()) {
            return Ok(Some(manifest.clone()));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub async fn upsert_cache_artifact(
    pool: &SqlitePool,
    managed_artifact_id: Option<&str>,
    artifact_type: &str,
    hash: &str,
    size_bytes: i64,
    path: &str,
    store_path: &str,
    narinfo_path: &str,
    nar_url: &str,
    file_hash: &str,
    nar_hash: &str,
    nar_size_bytes: i64,
    closure_size_bytes: i64,
    closure_file_size_bytes: i64,
    compression: &str,
    references: Option<Value>,
    serving_url: &str,
    source_build_job_id: Option<&str>,
    cache_metadata: Option<Value>,
) -> AppResult<CacheArtifact> {
    let managed_artifact_id = managed_artifact_id
        .map(|value| normalize_managed_id(value, "managed_artifact_id"))
        .transpose()?;
    let artifact_type = normalize_artifact_type(artifact_type, "artifact_type")?;
    let hash = normalize_sha256(hash, "hash", false)?;
    validate_non_negative_i64(size_bytes, "size_bytes")?;
    let path = normalize_absolute_path(path, "path")?;
    let store_path = normalize_optional_store_path(store_path, "store_path")?;
    let narinfo_path = normalize_optional_absolute_path(narinfo_path, "narinfo_path")?;
    let nar_url = normalize_cache_relative_path(nar_url, "nar_url")?;
    let file_hash = normalize_optional_nix_hash(file_hash, "file_hash")?;
    let nar_hash = normalize_optional_nix_hash(nar_hash, "nar_hash")?;
    validate_non_negative_i64(nar_size_bytes, "nar_size_bytes")?;
    validate_non_negative_i64(closure_size_bytes, "closure_size_bytes")?;
    validate_non_negative_i64(closure_file_size_bytes, "closure_file_size_bytes")?;
    let compression = normalize_optional_cache_token(compression, "compression")?;
    let references_json = references_to_string(references)?;
    let serving_url = normalize_optional_url(serving_url, "serving_url")?;
    let source_build_job_id = source_build_job_id
        .map(|value| normalize_managed_id(value, "source_build_job_id"))
        .transpose()?;
    let cache_metadata = metadata_to_string_with_limit(
        cache_metadata,
        "cache_metadata",
        MAX_CACHE_ARTIFACT_METADATA_BYTES,
    )?;
    let now = now_rfc3339();
    let statement = "INSERT INTO nest_cache_artifacts
         (managed_artifact_id, artifact_type, hash, size_bytes, path, store_path, narinfo_path, nar_url, file_hash, nar_hash, nar_size_bytes, closure_size_bytes, closure_file_size_bytes, compression, references_json, serving_url, source_build_job_id, cache_metadata, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(artifact_type, hash) DO UPDATE SET
             managed_artifact_id = excluded.managed_artifact_id,
             size_bytes = excluded.size_bytes,
             path = excluded.path,
             store_path = excluded.store_path,
             narinfo_path = excluded.narinfo_path,
             nar_url = excluded.nar_url,
             file_hash = excluded.file_hash,
             nar_hash = excluded.nar_hash,
             nar_size_bytes = excluded.nar_size_bytes,
             closure_size_bytes = excluded.closure_size_bytes,
             closure_file_size_bytes = excluded.closure_file_size_bytes,
             compression = excluded.compression,
             references_json = excluded.references_json,
             serving_url = excluded.serving_url,
             source_build_job_id = excluded.source_build_job_id,
             cache_metadata = excluded.cache_metadata,
             updated_at = excluded.updated_at";
    busy::publish("cache-publication", busy::OUTCOME, || {
        sqlx::query(statement)
            .bind(&managed_artifact_id)
            .bind(&artifact_type)
            .bind(&hash)
            .bind(size_bytes)
            .bind(&path)
            .bind(&store_path)
            .bind(&narinfo_path)
            .bind(&nar_url)
            .bind(&file_hash)
            .bind(&nar_hash)
            .bind(nar_size_bytes)
            .bind(closure_size_bytes)
            .bind(closure_file_size_bytes)
            .bind(&compression)
            .bind(&references_json)
            .bind(&serving_url)
            .bind(&source_build_job_id)
            .bind(&cache_metadata)
            .bind(&now)
            .bind(&now)
            .execute(pool)
    })
    .await?;

    get_cache_artifact_by_key(pool, &artifact_type, &hash).await
}

pub async fn get_build_job(pool: &SqlitePool, id: i64) -> AppResult<BuildJob> {
    let row = sqlx::query_as::<_, BuildJobRow>("SELECT * FROM nest_build_jobs WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    row.try_into()
}

pub async fn get_build_job_by_managed_id(
    pool: &SqlitePool,
    managed_job_id: &str,
) -> AppResult<BuildJob> {
    let row =
        sqlx::query_as::<_, BuildJobRow>("SELECT * FROM nest_build_jobs WHERE managed_job_id = ?")
            .bind(managed_job_id)
            .fetch_optional(pool)
            .await?
            .ok_or(AppError::NotFound)?;
    row.try_into()
}

async fn get_cache_artifact_by_key(
    pool: &SqlitePool,
    artifact_type: &str,
    hash: &str,
) -> AppResult<CacheArtifact> {
    let row = sqlx::query_as::<_, CacheArtifactRow>(
        "SELECT * FROM nest_cache_artifacts WHERE artifact_type = ? AND hash = ?",
    )
    .bind(artifact_type)
    .bind(hash)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;
    row.try_into()
}

fn profile_rows_to_models(rows: Vec<BootProfileRow>) -> AppResult<Vec<BootProfile>> {
    rows.into_iter().map(BootProfile::try_from).collect()
}

fn build_job_rows_to_models(rows: Vec<BuildJobRow>) -> AppResult<Vec<BuildJob>> {
    rows.into_iter().map(BuildJob::try_from).collect()
}

fn cache_artifact_rows_to_models(rows: Vec<CacheArtifactRow>) -> AppResult<Vec<CacheArtifact>> {
    rows.into_iter().map(CacheArtifact::try_from).collect()
}

async fn clear_default_profiles(pool: &SqlitePool) -> AppResult<()> {
    sqlx::query("UPDATE boot_profiles SET is_default = 0")
        .execute(pool)
        .await?;
    Ok(())
}

async fn validate_profile_assignment_id(
    pool: &SqlitePool,
    profile_id: Option<i64>,
    field: &str,
) -> AppResult<()> {
    let Some(profile_id) = profile_id else {
        return Ok(());
    };
    let row = sqlx::query_as::<_, BootProfileRow>("SELECT * FROM boot_profiles WHERE id = ?")
        .bind(profile_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| {
            AppError::Validation(format!("{field} references an unknown boot profile"))
        })?;
    let profile = BootProfile::try_from(row)?;
    validate_assignable_profile(&profile, field)
}

fn validate_assignable_profile(profile: &BootProfile, field: &str) -> AppResult<()> {
    validate_assignable_profile_fields(
        field,
        profile.enabled,
        profile.profile_type,
        profile.raw_script.as_deref(),
    )
}

fn validate_assignable_profile_fields(
    field: &str,
    enabled: bool,
    profile_type: BootProfileType,
    raw_script: Option<&str>,
) -> AppResult<()> {
    if !enabled {
        return Err(AppError::Validation(format!(
            "{field} must target an enabled profile"
        )));
    }
    if !profile_fields_have_boot_action(profile_type, raw_script) {
        return Err(AppError::Validation(format!(
            "{field} must target a profile with a runnable boot action"
        )));
    }
    Ok(())
}

fn profile_fields_have_boot_action(
    profile_type: BootProfileType,
    raw_script: Option<&str>,
) -> bool {
    match profile_type {
        BootProfileType::LocalDisk | BootProfileType::NestInstaller => true,
        BootProfileType::CustomIpxe => raw_script
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false),
    }
}

fn validate_profile_shape(
    profile_type: BootProfileType,
    raw_script: Option<&str>,
) -> AppResult<()> {
    if profile_type != BootProfileType::CustomIpxe
        && raw_script.is_some_and(|value| !value.trim().is_empty())
    {
        return Err(AppError::Validation(
            "raw_script is only supported for custom_ipxe profiles".to_string(),
        ));
    }
    Ok(())
}

async fn validate_profile_has_no_device_assignments(
    pool: &SqlitePool,
    profile_id: i64,
) -> AppResult<()> {
    let assigned_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM devices
         WHERE default_profile_id = ? OR one_time_profile_id = ?",
    )
    .bind(profile_id)
    .bind(profile_id)
    .fetch_one(pool)
    .await?;
    if assigned_count > 0 {
        return Err(AppError::Validation(
            "assigned profile must remain enabled and runnable".to_string(),
        ));
    }
    Ok(())
}

fn validate_profile_name(name: &str) -> AppResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation("profile name is required".to_string()));
    }
    if trimmed.len() > 120 {
        return Err(AppError::Validation(
            "profile name must be 120 characters or fewer".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "profile name must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_profile_description(value: Option<&str>) -> AppResult<()> {
    if value
        .map(|value| value.chars().count() > MAX_PROFILE_DESCRIPTION_CHARS)
        .unwrap_or(false)
    {
        return Err(AppError::Validation(format!(
            "profile description must be {MAX_PROFILE_DESCRIPTION_CHARS} characters or fewer"
        )));
    }
    Ok(())
}

fn validate_profile_raw_script(value: Option<&str>) -> AppResult<()> {
    if value
        .map(|value| value.trim().len() > MAX_PROFILE_RAW_SCRIPT_BYTES)
        .unwrap_or(false)
    {
        return Err(AppError::Validation(format!(
            "profile raw_script must be {MAX_PROFILE_RAW_SCRIPT_BYTES} bytes or fewer"
        )));
    }
    Ok(())
}

fn validate_device_metadata(
    hostname: Option<&str>,
    serial_number: Option<&str>,
    notes: &str,
    tags: &[String],
) -> AppResult<()> {
    validate_limited_optional_text(
        hostname,
        "device hostname",
        MAX_DEVICE_HOSTNAME_CHARS,
        false,
    )?;
    validate_limited_optional_text(
        serial_number,
        "device serial number",
        MAX_DEVICE_SERIAL_CHARS,
        false,
    )?;
    validate_limited_text(notes, "device notes", MAX_DEVICE_NOTES_CHARS, true)?;
    validate_device_tags(tags)?;
    Ok(())
}

fn validate_device_tags(tags: &[String]) -> AppResult<()> {
    if tags.len() > MAX_DEVICE_TAGS {
        return Err(AppError::Validation(format!(
            "device tags must include {MAX_DEVICE_TAGS} entries or fewer"
        )));
    }
    for tag in tags {
        validate_limited_text(tag, "device tag", MAX_DEVICE_TAG_CHARS, false)?;
    }
    Ok(())
}

fn validate_limited_optional_text(
    value: Option<&str>,
    field: &str,
    max_chars: usize,
    allow_control: bool,
) -> AppResult<()> {
    if let Some(value) = value {
        validate_limited_text(value, field, max_chars, allow_control)?;
    }
    Ok(())
}

fn validate_limited_text(
    value: &str,
    field: &str,
    max_chars: usize,
    allow_control: bool,
) -> AppResult<()> {
    if value.chars().count() > max_chars {
        return Err(AppError::Validation(format!(
            "{field} must be {max_chars} characters or fewer"
        )));
    }
    if !allow_control && value.chars().any(char::is_control) {
        return Err(AppError::Validation(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn normalize_artifact_type(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim().to_ascii_lowercase();
    if !matches!(
        value.as_str(),
        "nixos_closure" | "netboot_artifact" | "desktop_image" | "system_generation"
    ) {
        return Err(AppError::Validation(format!(
            "{field} must be one of nixos_closure, netboot_artifact, desktop_image, system_generation"
        )));
    }
    Ok(value)
}

fn normalize_input_revision(value: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Validation(
            "input_revision is required".to_string(),
        ));
    }
    if value.chars().count() > 256 || value.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "input_revision must be 256 characters or fewer and must not contain control characters"
                .to_string(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_build_target(value: Option<&str>, default: &str) -> AppResult<String> {
    let value = value.unwrap_or(default).trim().to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 64
        || value.starts_with(['-', '.', '_'])
        || value.ends_with(['-', '.', '_'])
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(AppError::Validation(
            "target must be a safe build target identifier".to_string(),
        ));
    }
    Ok(value)
}

fn normalize_build_system(value: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > 64
        || value.starts_with('-')
        || value.ends_with('-')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(AppError::Validation(
            "system must be a safe Nix system name such as x86_64-linux".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn build_spec_to_string(
    value: Option<Value>,
    requested_artifact_type: &str,
    target: &str,
    system: &str,
    input_revision: &str,
    input_config_hash: &str,
) -> AppResult<String> {
    let mut value = value.unwrap_or_else(|| {
        json!({
            "schema_version": 1,
            "artifact_type": requested_artifact_type,
            "target": target,
            "system": system,
            "input_revision": input_revision,
            "input_config_hash": input_config_hash
        })
    });
    let object = value
        .as_object_mut()
        .ok_or_else(|| AppError::Validation("build_spec must be a JSON object".to_string()))?;
    object.insert("artifact_type".to_string(), json!(requested_artifact_type));
    object.insert("target".to_string(), json!(target));
    object.insert("system".to_string(), json!(system));
    object.insert("input_revision".to_string(), json!(input_revision));
    object.insert("input_config_hash".to_string(), json!(input_config_hash));
    protected_material::validate_build_spec(&value)
        .map_err(|err| AppError::Validation(err.to_string()))?;
    let encoded =
        serde_json::to_string(&value).map_err(|err| AppError::Validation(err.to_string()))?;
    if encoded.len() > MAX_CACHE_METADATA_BYTES {
        return Err(AppError::Validation(format!(
            "build_spec must be {MAX_CACHE_METADATA_BYTES} bytes or fewer"
        )));
    }
    Ok(encoded)
}

fn normalize_sha256(value: &str, field: &str, allow_empty: bool) -> AppResult<String> {
    let value = value.trim();
    if allow_empty && value.is_empty() {
        return Ok(String::new());
    }
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AppError::Validation(format!(
            "{field} must be a 64-character SHA-256 hex digest"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

fn normalize_managed_id(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Validation(format!("{field} is required")));
    }
    if value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(AppError::Validation(format!(
            "{field} must be a safe identifier of 128 characters or fewer"
        )));
    }
    Ok(value.to_string())
}

fn validate_build_status(status: &str) -> AppResult<()> {
    if ALLOWED_BUILD_STATES.contains(&status) {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "status must be one of {}",
            ALLOWED_BUILD_STATES.join(", ")
        )))
    }
}

fn validate_terminal_build_status(status: &str) -> AppResult<()> {
    if matches!(status, "succeeded" | "failed" | "cancelled") {
        Ok(())
    } else {
        Err(AppError::Validation(
            "terminal build status must be succeeded, failed, or cancelled".to_string(),
        ))
    }
}

fn bounded_log_text(value: &str) -> String {
    bounded_bytes(&redact_sensitive_key_values(value), MAX_BUILD_LOG_BYTES)
}

fn bounded_error_text(value: &str) -> String {
    redact_sensitive_key_values(value)
        .chars()
        .take(MAX_BUILD_ERROR_CHARS)
        .collect()
}

fn normalize_build_progress_percent(value: Option<i32>, status: &str) -> Option<i32> {
    match value {
        Some(value) => Some(value.clamp(0, 100)),
        None if matches!(status, "succeeded" | "failed" | "cancelled") => Some(100),
        None if status == "queued" => Some(0),
        None => None,
    }
}

fn bounded_progress_stage(value: &str) -> String {
    let mut normalized = String::new();
    let mut last_was_separator = false;
    for byte in value.trim().bytes() {
        let next = if byte.is_ascii_alphanumeric() {
            Some(byte.to_ascii_lowercase() as char)
        } else if matches!(byte, b' ' | b'-' | b'_' | b'.' | b'/') {
            Some('_')
        } else {
            None
        };
        let Some(ch) = next else {
            continue;
        };
        if ch == '_' {
            if normalized.is_empty() || last_was_separator {
                continue;
            }
            last_was_separator = true;
        } else {
            last_was_separator = false;
        }
        normalized.push(ch);
        if normalized.chars().count() >= MAX_BUILD_PROGRESS_STAGE_CHARS {
            break;
        }
    }
    let normalized = normalized.trim_matches('_').to_string();
    if normalized.is_empty() {
        "running".to_string()
    } else {
        normalized
    }
}

fn bounded_progress_message(value: &str) -> String {
    let compact = value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_BUILD_PROGRESS_MESSAGE_CHARS)
        .collect::<String>();
    if compact.is_empty() {
        "Build progress updated".to_string()
    } else {
        compact
    }
}

fn terminal_build_progress_stage(status: &str) -> &'static str {
    match status {
        "succeeded" => "succeeded",
        "cancelled" => "cancelled",
        _ => "failed",
    }
}

fn terminal_build_progress_message(status: &str, metadata: Option<&Value>) -> String {
    let object = metadata.and_then(Value::as_object);
    let first_failed_package = object
        .and_then(|object| object.get("failed_packages"))
        .and_then(Value::as_array)
        .and_then(|names| names.first())
        .and_then(Value::as_str);
    match status {
        "succeeded" => "Build completed and cached".to_string(),
        "cancelled" => "Build cancelled by Tiaris".to_string(),
        _ => match object
            .and_then(|object| object.get("error_kind"))
            .and_then(Value::as_str)
        {
            Some("package_build_failed") if first_failed_package.is_some() => {
                format!(
                    "{} failed to build",
                    first_failed_package.unwrap_or_default()
                )
            }
            Some("out_of_memory") => "Build ran out of memory".to_string(),
            Some("insufficient_memory") => "Nest memory is below the required minimum".to_string(),
            Some("insufficient_swap") => "Nest swap is below the required minimum".to_string(),
            Some("insufficient_disk_space") => "Nest disk space is insufficient".to_string(),
            Some("package_build_failed") => "A package failed to build".to_string(),
            Some("nix_daemon_unavailable") => "Nix daemon is unavailable".to_string(),
            Some("network_unavailable") => "Nest could not reach the network".to_string(),
            Some("evaluation_failed") => "The configuration could not be evaluated".to_string(),
            Some("build_timeout") => "Build timed out".to_string(),
            _ => "Build failed".to_string(),
        },
    }
}

fn bounded_bytes(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in value.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    value[..end].to_string()
}

fn metadata_to_string(value: Option<Value>, field: &str) -> AppResult<String> {
    metadata_to_string_with_limit(value, field, MAX_CACHE_METADATA_BYTES)
}

fn metadata_to_string_with_limit(
    value: Option<Value>,
    field: &str,
    max_bytes: usize,
) -> AppResult<String> {
    let value = value.unwrap_or_else(|| json!({}));
    if !value.is_object() {
        return Err(AppError::Validation(format!(
            "{field} must be a JSON object"
        )));
    }
    protected_material::validate_cache_metadata(&value)
        .map_err(|err| AppError::Validation(format!("{field}: {err}")))?;
    let encoded =
        serde_json::to_string(&value).map_err(|err| AppError::Validation(err.to_string()))?;
    if encoded.len() > max_bytes {
        return Err(AppError::Validation(format!(
            "{field} must be {max_bytes} bytes or fewer"
        )));
    }
    Ok(encoded)
}

fn metadata_from_db(value: &str, field: &str) -> AppResult<Value> {
    let value: Value =
        serde_json::from_str(value).map_err(|err| AppError::Config(format!("{field}: {err}")))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(AppError::Config(format!("{field} must be a JSON object")))
    }
}

fn json_from_db(value: &str, field: &str) -> AppResult<Value> {
    serde_json::from_str(value).map_err(|err| AppError::Config(format!("{field}: {err}")))
}

fn validate_non_negative_i64(value: i64, field: &str) -> AppResult<()> {
    if value < 0 {
        Err(AppError::Validation(format!(
            "{field} must be zero or greater"
        )))
    } else {
        Ok(())
    }
}

fn normalize_absolute_path(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::Validation(format!("{field} is required")));
    }
    validate_absolute_path(value, field)?;
    Ok(value.to_string())
}

fn normalize_optional_absolute_path(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    validate_absolute_path(value, field)?;
    Ok(value.to_string())
}

fn validate_absolute_path(value: &str, field: &str) -> AppResult<()> {
    if value.len() > 4096
        || value
            .chars()
            .any(|ch| ch.is_control() || ch == '"' || ch == '\\')
    {
        return Err(AppError::Validation(format!(
            "{field} contains unsupported characters"
        )));
    }
    let path = Path::new(value);
    if !path.is_absolute() || value == "/" {
        return Err(AppError::Validation(format!(
            "{field} must be an absolute normalized path"
        )));
    }
    for component in path.components() {
        if matches!(
            component,
            std::path::Component::CurDir | std::path::Component::ParentDir
        ) {
            return Err(AppError::Validation(format!(
                "{field} must be an absolute normalized path"
            )));
        }
    }
    Ok(())
}

fn normalize_optional_url(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 2048
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_ascii_whitespace())
    {
        return Err(AppError::Validation(format!(
            "{field} contains unsupported characters"
        )));
    }
    if !(value.starts_with("http://") || value.starts_with("https://")) {
        return Err(AppError::Validation(format!(
            "{field} must be an http or https URL"
        )));
    }
    Ok(value.trim_end_matches('/').to_string())
}

fn normalize_optional_store_path(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    validate_absolute_path(value, field)?;
    if !value.starts_with("/nix/store/") {
        return Err(AppError::Validation(format!(
            "{field} must be a /nix/store path"
        )));
    }
    Ok(value.to_string())
}

fn normalize_cache_relative_path(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    sanitize_relative_path(value).map_err(|_| {
        AppError::Validation(format!(
            "{field} must be a relative cache path without traversal"
        ))
    })?;
    Ok(value.to_string())
}

fn normalize_optional_nix_hash(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 160
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'='))
        })
    {
        return Err(AppError::Validation(format!(
            "{field} is not a safe Nix hash"
        )));
    }
    Ok(value.to_string())
}

fn normalize_optional_cache_token(value: &str, field: &str) -> AppResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.len() > 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(AppError::Validation(format!("{field} is invalid")));
    }
    Ok(value.to_string())
}

fn references_to_string(value: Option<Value>) -> AppResult<String> {
    let value = value.unwrap_or_else(|| json!([]));
    let array = value
        .as_array()
        .ok_or_else(|| AppError::Validation("references must be a JSON array".to_string()))?;
    if array.len() > 10_000 {
        return Err(AppError::Validation(
            "references must contain 10000 entries or fewer".to_string(),
        ));
    }
    for item in array {
        let Some(reference) = item.as_str() else {
            return Err(AppError::Validation(
                "references must contain strings only".to_string(),
            ));
        };
        normalize_optional_store_path(reference, "reference")?;
    }
    serde_json::to_string(&value).map_err(|err| AppError::Validation(err.to_string()))
}

fn validate_optional_timestamp(value: Option<&str>, field: &str) -> AppResult<()> {
    if let Some(value) = value {
        if value.chars().count() > 64 || value.chars().any(char::is_control) {
            return Err(AppError::Validation(format!("{field} is invalid")));
        }
    }
    Ok(())
}

fn bool_to_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use crate::models::{
        CreateBootProfileRequest, CreateBuildJobRequest, CreateCacheArtifactRequest,
        CreateDeviceRequest, UpdateBootProfileRequest, UpdateDeviceRequest,
    };

    use super::*;
    use serde_json::json;

    async fn test_pool() -> SqlitePool {
        let pool = connect_with_url("sqlite::memory:").await.unwrap();
        migrate(&pool).await.unwrap();
        pool
    }

    fn installer_target_public_local_account_spec() -> Value {
        let revision = uuid::Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        let profile_generation = "b".repeat(64);
        let secret_ref = crate::protected_material::local_account_secret_ref(
            revision,
            &profile_generation,
            "student",
        );
        json!({
            "schema_version": 1,
            "target": "installer_target",
            "blueprint_revision_id": revision,
            "build_input": {
                "kind": "installer_target_nixos_module",
                "generated_nix": crate::protected_material::installer_target_test_generated_nix(&[(
                    "student",
                    "Shared Student",
                    false,
                    &["audio", "networkmanager", "video"],
                    &secret_ref,
                )]),
                "expected_state": {
                    "schema": "tiaris.blueprint.expected-state.v2",
                    "compiler_version": 2,
                    "deployment": {
                        "blueprint_revision_id": revision,
                        "local_account_profile_generation_sha256": profile_generation,
                    },
                    "checks": [{
                        "id": "identity.local-account.inventory",
                        "kind": "local-account-inventory",
                        "expected": {
                            "accounts": [{
                                "username": "student",
                                "display_name": "Shared Student",
                                "admin": false,
                                "groups": ["audio", "networkmanager", "video"],
                            }],
                        },
                    }, {
                        "id": "identity.local-account.student.password",
                        "kind": "local-account-password-hash",
                        "expected": {
                            "username": "student",
                            "password_secret_ref": secret_ref,
                        },
                    }],
                },
            },
        })
    }

    #[tokio::test]
    async fn cache_summary_and_cleanup_ignore_large_or_malformed_metadata() {
        let pool = connect_with_url("sqlite::memory:").await.unwrap();
        migrate(&pool).await.unwrap();
        // The summary and graph roots must remain usable without decoding any
        // metadata. This also detects accidentally reverting to SELECT *.
        sqlx::query("INSERT INTO nest_cache_artifacts (artifact_type, hash, path, created_at, updated_at, cache_metadata, references_json) VALUES ('nixos_closure', ?, '/cache/root', '2026-09-30', '2026-09-30', ?, 'malformed')")
            .bind("a".repeat(64)).bind("x".repeat(16 * 1024 * 1024)).execute(&pool).await.unwrap();
        assert_eq!(count_cache_artifacts(&pool).await.unwrap(), 1);
        let roots = list_cache_artifact_roots(&pool).await.unwrap();
        assert_eq!(roots[0].path, "/cache/root");
        assert!(list_cache_artifacts(&pool).await.is_err());
    }

    #[tokio::test]
    async fn migrations_preserve_the_deployed_multicast_state_on_restart() {
        let pool = test_pool().await;
        sqlx::query("UPDATE workstation_multicast_policy SET generation = 7, policy_sha256 = 'retained', lane_authorized = 1")
            .execute(&pool)
            .await
            .unwrap();
        // The .19 dev appliances already applied this migration. Removing it
        // from a later release makes sqlx reject their database on startup.
        // Multicast is retired and nothing reads these tables any more, but a
        // Nest update refuses any migration, so they stay unused.
        migrate(&pool).await.unwrap();
        let historical_migration_applied: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20260829000000 AND success = 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let retained: (i64, String, i64) = sqlx::query_as(
            "SELECT generation, policy_sha256, lane_authorized FROM workstation_multicast_policy WHERE singleton_id = 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(historical_migration_applied, 1);
        assert_eq!(retained, (7, "retained".into(), 1));
    }

    #[tokio::test]
    async fn migrations_forward_drop_retired_system_release_schema() {
        let pool = test_pool().await;
        let historical_migration_applied: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _sqlx_migrations
             WHERE version = 20260716000001 AND success = 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let obsolete_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name = 'managed_system_release_closure_uploads'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(historical_migration_applied, 1);
        assert_eq!(obsolete_tables, 0);
    }

    #[tokio::test]
    async fn sqlite_busy_timeout_waits_for_a_transient_writer() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tiaris-nest-sqlite-busy-test-{}-{unique}.sqlite",
            std::process::id()
        ));
        let url = format!("sqlite://{}", path.display());
        let writer_pool = connect_with_url(&url).await.unwrap();
        let waiting_pool = connect_with_url(&url).await.unwrap();
        sqlx::query("CREATE TABLE lock_probe (value INTEGER NOT NULL)")
            .execute(&writer_pool)
            .await
            .unwrap();

        let mut transaction = writer_pool.begin().await.unwrap();
        sqlx::query("INSERT INTO lock_probe (value) VALUES (1)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let waiter = tokio::spawn(async move {
            sqlx::query("INSERT INTO lock_probe (value) VALUES (2)")
                .execute(&waiting_pool)
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished());

        transaction.commit().await.unwrap();
        waiter.await.unwrap().unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM lock_probe")
            .fetch_one(&writer_pool)
            .await
            .unwrap();
        assert_eq!(count, 2);

        writer_pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn private_dir_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "tiaris-nest-private-dir-{}-{unique}",
            std::process::id()
        ));

        std::fs::create_dir_all(&path).unwrap();
        set_private_dir_permissions(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        std::fs::remove_dir_all(&path).unwrap();

        assert_eq!(mode, 0o700);
    }

    #[tokio::test]
    async fn consume_one_time_profile_clears_assignment_and_sets_last_selected() {
        let pool = test_pool().await;
        let profile = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(true),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let device = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: Some(profile.id),
            },
        )
        .await
        .unwrap();

        consume_one_time_profile(&pool, device.id, profile.id)
            .await
            .unwrap();
        let updated = get_device(&pool, device.id).await.unwrap();

        assert_eq!(updated.one_time_profile_id, None);
        assert_eq!(updated.last_selected_profile_id, Some(profile.id));
        assert!(updated.one_time_consumed_at.is_some());

        update_device(
            &pool,
            device.id,
            UpdateDeviceRequest {
                notes: Some("ready".to_string()),
                ..UpdateDeviceRequest::default()
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn consume_one_time_profile_preserves_newer_assignment() {
        let pool = test_pool().await;
        let stale = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Stale installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(true),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let current = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Current installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(true),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let device = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "aa:bb:cc:dd:ee:10".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: Some(current.id),
            },
        )
        .await
        .unwrap();

        consume_one_time_profile(&pool, device.id, stale.id)
            .await
            .unwrap();
        let updated = get_device(&pool, device.id).await.unwrap();

        assert_eq!(updated.one_time_profile_id, Some(current.id));
        assert_eq!(updated.last_selected_profile_id, None);
        assert_eq!(updated.one_time_consumed_at, None);
    }

    #[tokio::test]
    async fn boot_event_retention_preserves_known_selected_profile_events() {
        let pool = test_pool().await;
        let profile = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        insert_boot_event_with_retention(
            &pool,
            NewBootEvent {
                device_id: None,
                mac: Some("02:00:00:00:30:00".to_string()),
                serial_number: None,
                ip_address: None,
                user_agent: Some("critical".to_string()),
                selected_profile_id: Some(profile.id),
                selected_profile_name: Some("Installer".to_string()),
                known_device: true,
            },
            2,
        )
        .await
        .unwrap();
        for idx in 0..3 {
            insert_boot_event_with_retention(
                &pool,
                NewBootEvent {
                    device_id: None,
                    mac: None,
                    serial_number: Some(format!("noise-{idx}")),
                    ip_address: None,
                    user_agent: Some(format!("noise-{idx}")),
                    selected_profile_id: None,
                    selected_profile_name: None,
                    known_device: false,
                },
                2,
            )
            .await
            .unwrap();
        }

        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT user_agent FROM boot_events ORDER BY id ASC")
                .fetch_all(&pool)
                .await
                .unwrap();
        let user_agents = rows
            .into_iter()
            .map(|(user_agent,)| user_agent)
            .collect::<Vec<_>>();

        assert_eq!(user_agents, vec!["critical", "noise-1", "noise-2"]);
    }

    #[tokio::test]
    async fn boot_event_insert_prunes_oldest_rows() {
        let pool = test_pool().await;

        for idx in 0..3 {
            insert_boot_event_with_retention(
                &pool,
                NewBootEvent {
                    device_id: None,
                    mac: None,
                    serial_number: Some(format!("serial-{idx}")),
                    ip_address: Some("192.0.2.10".to_string()),
                    user_agent: Some(format!("agent-{idx}")),
                    selected_profile_id: None,
                    selected_profile_name: None,
                    known_device: false,
                },
                2,
            )
            .await
            .unwrap();
        }

        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT user_agent FROM boot_events ORDER BY id ASC")
                .fetch_all(&pool)
                .await
                .unwrap();
        let user_agents = rows
            .into_iter()
            .map(|(user_agent,)| user_agent)
            .collect::<Vec<_>>();

        assert_eq!(user_agents, vec!["agent-1", "agent-2"]);
    }

    #[tokio::test]
    async fn auto_discovered_device_insert_prunes_oldest_unmanaged_rows() {
        let pool = test_pool().await;

        for idx in 0..3 {
            let mac = format!("02:00:00:00:00:{idx:02x}");
            upsert_seen_device_with_retention(&pool, &mac, None, 2)
                .await
                .unwrap();
        }

        let rows: Vec<(String,)> = sqlx::query_as("SELECT mac FROM devices ORDER BY id ASC")
            .fetch_all(&pool)
            .await
            .unwrap();
        let macs = rows.into_iter().map(|(mac,)| mac).collect::<Vec<_>>();

        assert_eq!(macs, vec!["02:00:00:00:00:01", "02:00:00:00:00:02"]);
    }

    #[tokio::test]
    async fn failed_auto_enrollment_cleanup_preserves_claimed_and_curated_rows() {
        let pool = test_pool().await;
        let (fresh, was_known) =
            upsert_seen_device(&pool, "02:00:00:00:10:01", Some("fresh-serial"))
                .await
                .unwrap()
                .expect_device();
        assert!(!was_known);
        assert!(
            remove_unclaimed_auto_discovered_device(&pool, fresh.id)
                .await
                .unwrap()
        );
        assert!(
            get_device_by_mac(&pool, "02:00:00:00:10:01")
                .await
                .unwrap()
                .is_none()
        );

        let (claimed, was_known) = upsert_seen_device(&pool, "02:00:00:00:10:02", None)
            .await
            .unwrap()
            .expect_device();
        assert!(!was_known);
        sqlx::query("UPDATE devices SET managed_client_id = 'managed-client' WHERE id = ?")
            .bind(claimed.id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            !remove_unclaimed_auto_discovered_device(&pool, claimed.id)
                .await
                .unwrap()
        );

        let curated = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:10:03".to_string(),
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
        assert!(
            !remove_unclaimed_auto_discovered_device(&pool, curated.id)
                .await
                .unwrap()
        );
        assert!(get_device(&pool, claimed.id).await.is_ok());
        assert!(get_device(&pool, curated.id).await.is_ok());
    }

    fn seen_device_request(mac: &str, serial: Option<&str>) -> CreateDeviceRequest {
        CreateDeviceRequest {
            mac: mac.to_string(),
            hostname: None,
            serial_number: serial.map(str::to_string),
            notes: None,
            tags: None,
            default_profile_id: None,
            one_time_profile_id: None,
        }
    }

    #[tokio::test]
    async fn seen_device_new_mac_never_takes_another_rows_serial() {
        let pool = test_pool().await;
        let known = create_device(
            &pool,
            seen_device_request("02:00:00:00:03:00", Some("serial-known")),
        )
        .await
        .unwrap();

        let (seen, was_known) =
            upsert_seen_device_with_retention(&pool, "02:00:00:00:03:99", Some("serial-known"), 10)
                .await
                .unwrap()
                .expect_device();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();

        assert!(!was_known);
        assert_ne!(seen.id, known.id);
        assert_eq!(seen.mac, "02:00:00:00:03:99");
        assert_eq!(seen.serial_number, None);
        assert_eq!(rows, 2);
    }

    #[tokio::test]
    async fn seen_device_with_another_usable_serial_is_a_conflict_and_leaves_the_row() {
        let pool = test_pool().await;
        let laptop_a = create_device(
            &pool,
            seen_device_request("02:00:00:00:05:00", Some("5CG1234AAA")),
        )
        .await
        .unwrap();

        let outcome =
            upsert_seen_device_with_retention(&pool, "02:00:00:00:05:00", Some("5CG1234BBB"), 10)
                .await
                .unwrap();
        let after = get_device(&pool, laptop_a.id).await.unwrap();

        assert!(matches!(
            outcome,
            SeenDevice::SerialConflict { ref registered }
                if registered.id == laptop_a.id
                    && registered.serial_number.as_deref() == Some("5CG1234AAA")
        ));
        assert_eq!(after.serial_number.as_deref(), Some("5CG1234AAA"));
        assert!(after.last_seen_at.is_none());
        assert_eq!(after.updated_at, laptop_a.updated_at);
    }

    #[tokio::test]
    async fn seen_device_with_the_same_serial_in_another_case_is_known() {
        let pool = test_pool().await;
        let laptop = create_device(
            &pool,
            seen_device_request("02:00:00:00:06:00", Some("5cg1234aaa")),
        )
        .await
        .unwrap();

        let (seen, was_known) =
            upsert_seen_device_with_retention(&pool, "02:00:00:00:06:00", Some("5CG1234AAA"), 10)
                .await
                .unwrap()
                .expect_device();

        assert!(was_known);
        assert_eq!(seen.id, laptop.id);
        assert_eq!(seen.serial_number.as_deref(), Some("5cg1234aaa"));
    }

    #[tokio::test]
    async fn seen_device_without_a_usable_serial_on_either_side_stays_known() {
        let pool = test_pool().await;
        let placeholder = create_device(
            &pool,
            seen_device_request("02:00:00:00:07:00", Some("Default string")),
        )
        .await
        .unwrap();
        let unserialed = create_device(&pool, seen_device_request("02:00:00:00:07:01", None))
            .await
            .unwrap();

        for (mac, serial, id) in [
            (
                "02:00:00:00:07:00",
                Some("To Be Filled By O.E.M."),
                placeholder.id,
            ),
            ("02:00:00:00:07:00", None, placeholder.id),
            ("02:00:00:00:07:01", Some("00000000"), unserialed.id),
            ("02:00:00:00:07:01", None, unserialed.id),
        ] {
            let (seen, was_known) = upsert_seen_device_with_retention(&pool, mac, serial, 10)
                .await
                .unwrap()
                .expect_device();
            assert!(was_known, "{mac} {serial:?}");
            assert_eq!(seen.id, id);
        }
        assert_eq!(
            get_device(&pool, placeholder.id)
                .await
                .unwrap()
                .serial_number
                .as_deref(),
            Some("Default string")
        );
        assert_eq!(
            get_device(&pool, unserialed.id)
                .await
                .unwrap()
                .serial_number,
            None
        );
    }

    #[tokio::test]
    async fn seen_device_replaces_a_stored_placeholder_with_a_usable_serial() {
        let pool = test_pool().await;
        let device = create_device(
            &pool,
            seen_device_request("02:00:00:00:08:00", Some("System Serial Number")),
        )
        .await
        .unwrap();

        let (seen, was_known) =
            upsert_seen_device_with_retention(&pool, "02:00:00:00:08:00", Some(" PF2ABCDE "), 10)
                .await
                .unwrap()
                .expect_device();

        assert!(was_known);
        assert_eq!(seen.id, device.id);
        assert_eq!(seen.serial_number.as_deref(), Some("PF2ABCDE"));
    }

    #[tokio::test]
    async fn seen_device_takes_the_full_serial_over_a_first_word_from_old_menu_links() {
        let pool = test_pool().await;
        let vm = create_device(
            &pool,
            seen_device_request("02:00:00:00:0a:00", Some("VMware-56")),
        )
        .await
        .unwrap();

        let (seen, was_known) = upsert_seen_device_with_retention(
            &pool,
            "02:00:00:00:0a:00",
            Some("VMware-56 4d 1a 2b"),
            10,
        )
        .await
        .unwrap()
        .expect_device();

        assert!(was_known);
        assert_eq!(seen.id, vm.id);
        assert_eq!(seen.serial_number.as_deref(), Some("VMware-56 4d 1a 2b"));
    }

    #[tokio::test]
    async fn seen_device_never_matches_or_stores_a_placeholder_serial() {
        let pool = test_pool().await;
        let first = create_device(
            &pool,
            seen_device_request("02:00:00:00:09:00", Some("Default string")),
        )
        .await
        .unwrap();

        let (seen, was_known) = upsert_seen_device_with_retention(
            &pool,
            "02:00:00:00:09:01",
            Some("Default string"),
            10,
        )
        .await
        .unwrap()
        .expect_device();

        assert!(!was_known);
        assert_ne!(seen.id, first.id);
        assert_eq!(seen.serial_number, None);
    }

    #[tokio::test]
    async fn seen_device_does_not_attach_serial_from_another_mac() {
        let pool = test_pool().await;
        create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:04:00".to_string(),
                hostname: None,
                serial_number: Some("serial-owned".to_string()),
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap();
        let known_mac = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:04:99".to_string(),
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

        let (seen, was_known) =
            upsert_seen_device_with_retention(&pool, "02:00:00:00:04:99", Some("serial-owned"), 10)
                .await
                .unwrap()
                .expect_device();

        assert!(was_known);
        assert_eq!(seen.id, known_mac.id);
        assert_eq!(seen.serial_number, None);
    }

    #[tokio::test]
    async fn auto_discovered_device_pruning_preserves_curated_rows() {
        let pool = test_pool().await;
        let (curated, _) = upsert_seen_device_with_retention(&pool, "02:00:00:00:01:00", None, 10)
            .await
            .unwrap()
            .expect_device();
        update_device(
            &pool,
            curated.id,
            UpdateDeviceRequest {
                notes: Some("keep".to_string()),
                ..UpdateDeviceRequest::default()
            },
        )
        .await
        .unwrap();

        for idx in 1..=3 {
            let mac = format!("02:00:00:00:01:{idx:02x}");
            upsert_seen_device_with_retention(&pool, &mac, None, 2)
                .await
                .unwrap();
        }

        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT mac, notes FROM devices ORDER BY id ASC")
                .fetch_all(&pool)
                .await
                .unwrap();

        assert_eq!(
            rows,
            vec![
                ("02:00:00:00:01:00".to_string(), "keep".to_string()),
                ("02:00:00:00:01:02".to_string(), String::new()),
                ("02:00:00:00:01:03".to_string(), String::new()),
            ]
        );
    }

    #[tokio::test]
    async fn auto_discovered_device_pruning_preserves_manual_blank_rows() {
        let pool = test_pool().await;
        create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:02:00".to_string(),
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

        for idx in 1..=3 {
            let mac = format!("02:00:00:00:02:{idx:02x}");
            upsert_seen_device_with_retention(&pool, &mac, None, 2)
                .await
                .unwrap();
        }

        let rows: Vec<(String,)> = sqlx::query_as("SELECT mac FROM devices ORDER BY id ASC")
            .fetch_all(&pool)
            .await
            .unwrap();
        let macs = rows.into_iter().map(|(mac,)| mac).collect::<Vec<_>>();

        assert_eq!(
            macs,
            vec![
                "02:00:00:00:02:00",
                "02:00:00:00:02:02",
                "02:00:00:00:02:03",
            ]
        );
    }

    #[tokio::test]
    async fn profile_name_rejects_control_characters() {
        let pool = test_pool().await;
        let err = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Installer\nshell".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("profile name"));
    }

    #[tokio::test]
    async fn profile_description_rejects_oversized_values() {
        let pool = test_pool().await;
        let err = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Installer".to_string(),
                description: Some("x".repeat(MAX_PROFILE_DESCRIPTION_CHARS + 1)),
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("description"));
    }

    #[tokio::test]
    async fn profile_raw_script_rejects_oversized_values() {
        let pool = test_pool().await;
        let err = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Custom".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: Some("echo x\n".repeat((MAX_PROFILE_RAW_SCRIPT_BYTES / 7) + 1)),
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("raw_script"));
    }

    #[tokio::test]
    async fn default_profile_must_be_enabled_and_runnable() {
        let pool = test_pool().await;
        let before_defaults: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM boot_profiles WHERE is_default = 1")
                .fetch_one(&pool)
                .await
                .unwrap();

        let err = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Broken default".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(true),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap_err();
        let after_defaults: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM boot_profiles WHERE is_default = 1")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert!(err.to_string().contains("runnable boot action"));
        assert_eq!(after_defaults, before_defaults);
    }

    #[tokio::test]
    async fn current_default_profile_cannot_be_disabled() {
        let pool = test_pool().await;
        let default_id: i64 =
            sqlx::query_scalar("SELECT id FROM boot_profiles WHERE is_default = 1")
                .fetch_one(&pool)
                .await
                .unwrap();

        let err = update_profile(
            &pool,
            default_id,
            UpdateBootProfileRequest {
                enabled: Some(false),
                ..UpdateBootProfileRequest::default()
            },
        )
        .await
        .unwrap_err();
        let unchanged = get_profile(&pool, default_id).await.unwrap();

        assert!(err.to_string().contains("enabled profile"));
        assert!(unchanged.enabled);
        assert!(unchanged.is_default);
    }

    #[tokio::test]
    async fn device_assignments_must_target_enabled_runnable_profiles() {
        let pool = test_pool().await;
        let non_runnable = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "No assets".to_string(),
                description: None,
                profile_type: BootProfileType::CustomIpxe,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        let disabled = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Disabled installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(false),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();

        let non_runnable_err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:05:00".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: Some(non_runnable.id),
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();
        let disabled_err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:05:01".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: Some(disabled.id),
            },
        )
        .await
        .unwrap_err();

        assert!(
            non_runnable_err
                .to_string()
                .contains("runnable boot action")
        );
        assert!(disabled_err.to_string().contains("enabled profile"));
    }

    #[tokio::test]
    async fn assigned_profile_cannot_be_updated_to_non_runnable() {
        let pool = test_pool().await;
        let profile = create_profile(
            &pool,
            CreateBootProfileRequest {
                name: "Assigned installer".to_string(),
                description: None,
                profile_type: BootProfileType::NestInstaller,
                enabled: Some(true),
                is_default: Some(false),
                one_time: Some(false),
                raw_script: None,
            },
        )
        .await
        .unwrap();
        create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:05:02".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: Some(profile.id),
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap();

        let err = update_profile(
            &pool,
            profile.id,
            UpdateBootProfileRequest {
                profile_type: Some(BootProfileType::CustomIpxe),
                ..UpdateBootProfileRequest::default()
            },
        )
        .await
        .unwrap_err();
        let unchanged = get_profile(&pool, profile.id).await.unwrap();

        assert!(err.to_string().contains("assigned profile"));
        assert_eq!(unchanged.profile_type, BootProfileType::NestInstaller);
    }

    #[tokio::test]
    async fn build_job_state_helpers_claim_and_finish_jobs() {
        let pool = test_pool().await;
        let job = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("desktop_experience".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "desktop-blueprint-1".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: Some(json!({"signing": "pending"})),
            },
        )
        .await
        .unwrap();

        assert_eq!(job.status, "queued");
        assert_eq!(job.progress_percent, Some(0));
        assert_eq!(job.progress_stage.as_deref(), Some("queued"));
        assert_eq!(job.target, "desktop_experience");
        assert_eq!(job.system, "x86_64-linux");
        assert_eq!(job.build_spec["artifact_type"], "nixos_closure");

        let claimed = claim_next_build_job(&pool).await.unwrap().unwrap();
        assert_eq!(claimed.id, job.id);
        assert_eq!(claimed.status, "running");
        assert_eq!(claimed.progress_percent, Some(5));
        assert_eq!(claimed.progress_stage.as_deref(), Some("claimed"));
        assert!(claimed.started_at.is_some());

        update_build_job_progress(&pool, job.id, Some(42), "cache/export", "Exporting cache")
            .await
            .unwrap();

        update_build_job_logs(&pool, job.id, &"x".repeat(MAX_BUILD_LOG_BYTES + 100))
            .await
            .unwrap();
        let running = get_build_job(&pool, job.id).await.unwrap();
        assert!(running.logs.len() <= MAX_BUILD_LOG_BYTES);
        assert_eq!(running.progress_percent, Some(42));
        assert_eq!(running.progress_stage.as_deref(), Some("cache_export"));
        assert_eq!(running.progress_message.as_deref(), Some("Exporting cache"));

        finish_build_job(
            &pool,
            job.id,
            "succeeded",
            "done",
            "",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output",
            &"b".repeat(64),
            42,
            Some(0),
            Some(json!({"cache": "exported"})),
        )
        .await
        .unwrap();
        let updated = get_build_job(&pool, job.id).await.unwrap();

        assert_eq!(updated.status, "succeeded");
        assert_eq!(updated.progress_percent, Some(100));
        assert_eq!(updated.progress_stage.as_deref(), Some("succeeded"));
        assert_eq!(updated.output_size_bytes, 42);
        assert_eq!(updated.exit_code, Some(0));
        assert!(updated.completed_at.is_some());
    }

    #[tokio::test]
    async fn worker_error_recovery_marks_a_running_job_failed() {
        let pool = test_pool().await;
        let job = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("desktop_experience".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "worker-recovery".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        claim_next_build_job(&pool).await.unwrap().unwrap();
        update_build_job_logs(&pool, job.id, "partial build output")
            .await
            .unwrap();

        let recovered = fail_running_build_job_after_worker_error(
            &pool,
            job.id,
            "Nest stopped the build safely after an internal worker error; retry the build.",
        )
        .await
        .unwrap();
        assert!(recovered);

        let updated = get_build_job(&pool, job.id).await.unwrap();
        assert_eq!(updated.status, "failed");
        assert_eq!(updated.progress_percent, Some(100));
        assert_eq!(updated.progress_stage.as_deref(), Some("failed"));
        assert_eq!(
            updated.progress_message.as_deref(),
            Some("Build stopped safely after an internal worker error")
        );
        assert_eq!(updated.logs, "partial build output");
        assert!(updated.error.contains("retry the build"));
        assert!(updated.completed_at.is_some());
        assert!(
            !fail_running_build_job_after_worker_error(&pool, job.id, "ignored")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn rejected_managed_build_job_is_recorded_so_manage_can_see_it() {
        let pool = test_pool().await;
        // A spec this Nest refuses: upsert leaves no row, so before the
        // rejection is recorded there is nothing to report and Tiaris sees the
        // job sit in `queued` forever.
        let rejected_spec = json!({
            "build_input": { "desktop_module_nix": "services.example.password = \"literal\";" }
        });
        let error = upsert_managed_build_job(
            &pool,
            "managed-rejected-1",
            "nixos_closure",
            Some(rejected_spec),
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-rejected",
            &"a".repeat(64),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, AppError::Validation(_)));
        assert!(
            get_build_job_by_managed_id(&pool, "managed-rejected-1")
                .await
                .is_err()
        );

        record_rejected_managed_build_job(
            &pool,
            "managed-rejected-1",
            "nixos_closure",
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-rejected",
            &"a".repeat(64),
            "build_spec contains protected material",
        )
        .await
        .unwrap();

        let recorded = get_build_job_by_managed_id(&pool, "managed-rejected-1")
            .await
            .unwrap();
        assert_eq!(recorded.status, "failed");
        assert_eq!(recorded.progress_percent, Some(100));
        assert!(recorded.error.contains("protected material"));
        // The prose may be redacted in transit; the code is what Tiaris renders.
        assert_eq!(recorded.rejection_code, "protected_material");
        assert!(recorded.completed_at.is_some());
        // The rejected spec itself is never persisted.
        assert_eq!(recorded.build_spec, json!({}));

        // Manage settled the rejection, then a restored Manage lists the job
        // again: the result goes again, with the reason first recorded.
        let settled = [(recorded.id, recorded.updated_at.clone())];
        let page = list_build_jobs_report_page(&pool, None, None, None, 1, &settled, 8, 1_000_000)
            .await
            .unwrap();
        assert!(page.is_empty());
        record_rejected_managed_build_job(
            &pool,
            "managed-rejected-1",
            "nixos_closure",
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-rejected",
            &"a".repeat(64),
            "a different reason",
        )
        .await
        .unwrap();
        let page = list_build_jobs_report_page(&pool, None, None, None, 1, &settled, 8, 1_000_000)
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].status, "failed");
        assert!(page[0].error.contains("protected material"));
        assert_eq!(page[0].completed_at, recorded.completed_at);
    }

    #[test]
    fn validation_reasons_classify_to_stable_rejection_codes() {
        // Drive the classifier from the real normalizers rather than from
        // hand-copied strings, so rewording a message fails this test instead
        // of silently degrading every rejection to the generic code.
        let cases: Vec<(AppError, &str)> = vec![
            (
                normalize_artifact_type("nope", "requested_artifact_type").unwrap_err(),
                "invalid_artifact_type",
            ),
            (
                normalize_build_target(Some("Not A Target"), "nixos_closure").unwrap_err(),
                "invalid_target",
            ),
            (
                normalize_build_system("bad system").unwrap_err(),
                "invalid_system",
            ),
            (
                normalize_input_revision("").unwrap_err(),
                "invalid_input_revision",
            ),
            (
                normalize_sha256("short", "input_config_hash", false).unwrap_err(),
                "invalid_input_config_hash",
            ),
            (
                normalize_managed_id("", "managed_job_id").unwrap_err(),
                "invalid_job_identity",
            ),
        ];
        for (error, expected) in cases {
            let AppError::Validation(reason) = error else {
                panic!("expected a validation error");
            };
            assert_eq!(classify_validation_rejection(&reason), expected, "{reason}");
        }

        let protected = build_spec_to_string(
            Some(json!({"build_input": {"generated_nix": "apiKey = \"literal\";"}})),
            "nixos_closure",
            "blueprint",
            "x86_64-linux",
            "rev",
            &"a".repeat(64),
        )
        .unwrap_err();
        let AppError::Validation(reason) = protected else {
            panic!("expected a validation error");
        };
        assert_eq!(classify_validation_rejection(&reason), "protected_material");

        assert_eq!(classify_validation_rejection("something new"), "rejected");
    }

    #[tokio::test]
    async fn queued_work_is_new_only_when_this_nest_never_took_it() {
        let pool = test_pool().await;
        upsert_managed_build_job(
            &pool,
            "managed-taken-1",
            "nixos_closure",
            None,
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-taken",
            &"a".repeat(64),
            None,
        )
        .await
        .unwrap();
        let taken = ["managed-taken-1".to_string()];
        assert!(!has_unknown_managed_build_job(&pool, &taken).await.unwrap());
        assert!(!has_unknown_managed_build_job(&pool, &[]).await.unwrap());
        let with_new = [taken[0].clone(), "managed-new-1".to_string()];
        assert!(
            has_unknown_managed_build_job(&pool, &with_new)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn recording_a_rejection_never_disturbs_a_live_build() {
        let pool = test_pool().await;
        let job = upsert_managed_build_job(
            &pool,
            "managed-live-1",
            "nixos_closure",
            None,
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-live",
            &"a".repeat(64),
            None,
        )
        .await
        .unwrap();
        let claimed = claim_next_build_job(&pool).await.unwrap().unwrap();
        assert_eq!(claimed.id, job.id);

        record_rejected_managed_build_job(
            &pool,
            "managed-live-1",
            "nixos_closure",
            Some("blueprint"),
            Some("x86_64-linux"),
            "rev-live",
            &"a".repeat(64),
            "should not apply to a running build",
        )
        .await
        .unwrap();

        let still_running = get_build_job_by_managed_id(&pool, "managed-live-1")
            .await
            .unwrap();
        assert_eq!(still_running.status, "running");
        assert!(still_running.error.is_empty());
    }

    #[tokio::test]
    async fn finish_build_job_preserves_running_cancellation_request() {
        let pool = test_pool().await;
        let job = upsert_managed_build_job(
            &pool,
            "managed-cancel-1",
            "nixos_closure",
            None,
            Some("desktop_experience"),
            Some("x86_64-linux"),
            "rev-cancel",
            &"a".repeat(64),
            None,
        )
        .await
        .unwrap();
        let claimed = claim_next_build_job(&pool).await.unwrap().unwrap();
        assert_eq!(claimed.id, job.id);

        let cancelled = cancel_managed_build_jobs(&pool, &["managed-cancel-1".to_string()])
            .await
            .unwrap();
        assert_eq!(cancelled, 1);

        let updated = finish_build_job(
            &pool,
            job.id,
            "succeeded",
            "done",
            "",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output",
            &"b".repeat(64),
            42,
            Some(0),
            Some(json!({"cache": "exported"})),
        )
        .await
        .unwrap();

        assert_eq!(updated.status, "cancelled");
        assert_eq!(updated.progress_percent, Some(100));
        assert_eq!(updated.progress_stage.as_deref(), Some("cancelled"));
        assert_eq!(updated.error, "build cancelled by Tiaris");
        assert_eq!(updated.output_path, "");
        assert_eq!(updated.output_sha256, "");
        assert_eq!(updated.output_size_bytes, 0);
        assert_eq!(updated.exit_code, None);
        assert_eq!(updated.cache_metadata["cancelled"], true);
        assert!(updated.cancel_requested_at.is_some());
        assert!(updated.completed_at.is_some());
    }

    #[tokio::test]
    async fn managed_build_job_upsert_does_not_mutate_claimed_build_identity() {
        let pool = test_pool().await;
        let job = upsert_managed_build_job(
            &pool,
            "managed-immutable-1",
            "nixos_closure",
            None,
            Some("desktop_experience"),
            Some("x86_64-linux"),
            "rev-1",
            &"a".repeat(64),
            Some(json!({"desired": "old"})),
        )
        .await
        .unwrap();
        let claimed = claim_next_build_job(&pool).await.unwrap().unwrap();
        assert_eq!(claimed.id, job.id);

        let updated = upsert_managed_build_job(
            &pool,
            "managed-immutable-1",
            "desktop_image",
            None,
            Some("image_target"),
            Some("aarch64-linux"),
            "rev-2",
            &"b".repeat(64),
            Some(json!({"desired": "new"})),
        )
        .await
        .unwrap();

        assert_eq!(updated.requested_artifact_type, "nixos_closure");
        assert_eq!(updated.target, "desktop_experience");
        assert_eq!(updated.system, "x86_64-linux");
        assert_eq!(updated.input_revision, "rev-1");
        assert_eq!(updated.input_config_hash, "a".repeat(64));
        assert_eq!(updated.build_spec["artifact_type"], "nixos_closure");
        assert_eq!(updated.build_spec["target"], "desktop_experience");
        assert_eq!(updated.build_spec["system"], "x86_64-linux");
        assert_eq!(updated.cache_metadata["desired"], "new");

        let finished = finish_build_job(
            &pool,
            job.id,
            "failed",
            "bounded log",
            "package failed",
            "",
            "",
            0,
            Some(1),
            Some(json!({"desired": "new", "error_kind": "package_build_failed"})),
        )
        .await
        .unwrap();
        assert_eq!(
            finished.cache_metadata["error_kind"],
            "package_build_failed"
        );

        let reported_again = upsert_managed_build_job(
            &pool,
            "managed-immutable-1",
            "nixos_closure",
            None,
            Some("desktop_experience"),
            Some("x86_64-linux"),
            "rev-1",
            &"a".repeat(64),
            Some(json!({"desired": "request-only"})),
        )
        .await
        .unwrap();
        assert_eq!(
            reported_again.cache_metadata["error_kind"],
            "package_build_failed"
        );
        assert_eq!(reported_again.cache_metadata["desired"], "new");
    }

    #[test]
    fn a_failed_build_names_its_package_in_the_progress_message() {
        let named = json!({
            "error_kind": "package_build_failed",
            "failed_packages": ["firefox-esr-128.5.0esr", "vlc-3.0.21"],
        });
        assert_eq!(
            terminal_build_progress_message("failed", Some(&named)),
            "firefox-esr-128.5.0esr failed to build"
        );
        let unnamed = json!({"error_kind": "package_build_failed"});
        assert_eq!(
            terminal_build_progress_message("failed", Some(&unnamed)),
            "A package failed to build"
        );
        for (kind, message) in [
            ("network_unavailable", "Nest could not reach the network"),
            (
                "evaluation_failed",
                "The configuration could not be evaluated",
            ),
            ("insufficient_disk_space", "Nest disk space is insufficient"),
            ("out_of_memory", "Build ran out of memory"),
        ] {
            assert_eq!(
                terminal_build_progress_message("failed", Some(&json!({"error_kind": kind}))),
                message
            );
        }
    }

    #[tokio::test]
    async fn build_job_recovery_and_cancellation_are_transactional() {
        let pool = test_pool().await;
        let first = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("desktop_experience".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "rev-1".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        let second = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("desktop_experience".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "rev-2".to_string(),
                input_config_hash: "b".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();

        claim_next_build_job(&pool).await.unwrap().unwrap();
        assert!(!build_job_cancel_requested(&pool, first.id).await.unwrap());

        cancel_managed_build_jobs(&pool, &[]).await.unwrap();
        let recovered = recover_running_build_jobs(&pool, "restart recovery")
            .await
            .unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(
            get_build_job(&pool, first.id).await.unwrap().status,
            "failed"
        );
        assert_eq!(
            get_build_job(&pool, first.id)
                .await
                .unwrap()
                .progress_percent,
            Some(100)
        );

        sqlx::query("UPDATE nest_build_jobs SET managed_job_id = ? WHERE id = ?")
            .bind("managed-job-2")
            .bind(second.id)
            .execute(&pool)
            .await
            .unwrap();
        claim_next_build_job(&pool).await.unwrap().unwrap();
        cancel_managed_build_jobs(&pool, &["managed-job-2".to_string()])
            .await
            .unwrap();
        assert!(build_job_cancel_requested(&pool, second.id).await.unwrap());
    }

    #[tokio::test]
    async fn build_job_validation_rejects_unsafe_inputs() {
        let pool = test_pool().await;
        let err = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "NixOS Closure".to_string(),
                build_spec: None,
                target: None,
                system: None,
                input_revision: "rev".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("requested_artifact_type"));

        let err = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: None,
                system: None,
                input_revision: "rev".to_string(),
                input_config_hash: "not-a-sha".to_string(),
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("input_config_hash"));
    }

    #[tokio::test]
    async fn protected_build_material_is_rejected_before_database_persistence() {
        let sentinel = "TIARIS_NEST_PROTECTED_SENTINEL_7f922a";
        let password_hash = "$6$rounds=5000$abcdefghijklmnop$uHL2DmwkR2iK6s.wDbxLW3GxvjJT7qW2rEHemZz3oMlKlfj8JwHc99.FNZrTO4drUslZ0MRyYkBDumQxKdL8q/";
        let pool = test_pool().await;
        let error = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: Some(json!({
                    "schema_version": 1,
                    "nixpkgs_commit": "c".repeat(40),
                    "source_lock_sha256": "d".repeat(64),
                    "build_input": {
                        "kind": "blueprint_nixos_module",
                        "generated_nix": format!(
                            "{{ ... }}: {{ environment.etc.probe.text = \"{password_hash}\"; }}"
                        )
                    }
                })),
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "protected-revision".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(!error.contains(password_hash));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM nest_build_jobs")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );

        let error = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: Some(json!({
                    "schema_version": 1,
                    "api_token": sentinel,
                })),
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "protected-unknown-field".to_string(),
                input_config_hash: "e".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(!error.contains(sentinel));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM nest_build_jobs")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );

        let error = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "protected-metadata".to_string(),
                input_config_hash: "b".repeat(64),
                cache_metadata: Some(json!({"builder": {"access_token": sentinel}})),
            },
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(!error.contains(sentinel));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM nest_build_jobs")
                .fetch_one(&pool)
                .await
                .unwrap(),
            0
        );

        let job = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "redacted-log".to_string(),
                input_config_hash: "c".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        let claimed = claim_next_build_job(&pool).await.unwrap().unwrap();
        assert_eq!(claimed.id, job.id);
        update_build_job_logs(
            &pool,
            job.id,
            &format!("users.users.alice.hashedPassword = \"{sentinel}\"; bare {password_hash}"),
        )
        .await
        .unwrap();
        let stored = get_build_job(&pool, job.id).await.unwrap().logs;
        assert!(stored.contains("[REDACTED]"));
        assert!(!stored.contains(sentinel));
        assert!(!stored.contains(password_hash));
    }

    #[tokio::test]
    async fn installer_target_public_secret_refs_survive_persistence_and_upgrade_validation() {
        let pool = test_pool().await;
        let spec = installer_target_public_local_account_spec();
        let persisted = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: Some(spec.clone()),
                target: Some("installer_target".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "installer-target-device-state".to_string(),
                input_config_hash: "b".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            persisted.build_spec["build_input"]["expected_state"],
            spec["build_input"]["expected_state"]
        );

        let legacy = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("nixos_closure".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "installer-target-upgrade".to_string(),
                input_config_hash: "c".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        let encoded = serde_json::to_string(&spec).unwrap();
        // Simulate an installer-target row written before the target/kind
        // boundary was enforced at every persistence entry point.
        sqlx::query(
            "UPDATE nest_build_jobs
             SET target = 'installer_target', build_spec = ?
             WHERE id = ?",
        )
        .bind(&encoded)
        .bind(legacy.id)
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(quarantine_protected_build_jobs(&pool).await.unwrap(), 0);
        let stored: String =
            sqlx::query_scalar("SELECT build_spec FROM nest_build_jobs WHERE id = ?")
                .bind(legacy.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, encoded);
    }

    #[tokio::test]
    async fn upgrade_quarantine_scrubs_legacy_build_inputs_before_reporting() {
        let sentinel = "$6$rounds=5000$abcdefghijklmnop$uHL2DmwkR2iK6s.wDbxLW3GxvjJT7qW2rEHemZz3oMlKlfj8JwHc99.FNZrTO4drUslZ0MRyYkBDumQxKdL8q/";
        let pool = test_pool().await;
        let job = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "legacy-protected".to_string(),
                input_config_hash: "f".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        let unsafe_spec = json!({
            "schema_version": 1,
            "build_input": {
                "kind": "blueprint_nixos_module",
                "generated_nix": format!(
                    "{{ ... }}: {{ users.users.alice.hashedPassword = \"{sentinel}\"; }}"
                )
            }
        });
        let encoded_unsafe_spec = serde_json::to_string(&unsafe_spec).unwrap();
        sqlx::query(
            "UPDATE nest_build_jobs
             SET build_spec = ?, status = 'succeeded', logs = ?, error = ? WHERE id = ?",
        )
        .bind(&encoded_unsafe_spec)
        .bind(format!("legacy log {sentinel}"))
        .bind(format!("legacy error {sentinel}"))
        .bind(job.id)
        .execute(&pool)
        .await
        .unwrap();

        let running = create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: None,
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "legacy-protected-running".to_string(),
                input_config_hash: "e".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE nest_build_jobs
             SET status = 'running', cache_metadata = ?, logs = ?, error = ? WHERE id = ?",
        )
        .bind(serde_json::to_string(&json!({"api_token": sentinel})).unwrap())
        .bind(format!("running log {sentinel}"))
        .bind(format!("running error {sentinel}"))
        .bind(running.id)
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(quarantine_protected_build_jobs(&pool).await.unwrap(), 2);
        let stored: (String, String, String, String, String) = sqlx::query_as(
            "SELECT build_spec, cache_metadata, status, logs, error
             FROM nest_build_jobs WHERE id = ?",
        )
        .bind(job.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!stored.0.contains(sentinel));
        assert!(!stored.1.contains(sentinel));
        assert_eq!(stored.2, "failed");
        assert!(stored.3.is_empty());
        assert!(!stored.4.contains(sentinel));
        let running_stored: (String, String, String, String) = sqlx::query_as(
            "SELECT cache_metadata, status, logs, error FROM nest_build_jobs WHERE id = ?",
        )
        .bind(running.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!format!("{running_stored:?}").contains(sentinel));
        assert_eq!(running_stored.1, "failed");
        assert!(running_stored.2.is_empty());

        let late_worker = finish_build_job(
            &pool,
            job.id,
            "succeeded",
            "late worker output",
            "",
            "",
            "",
            0,
            Some(0),
            Some(json!({"late_worker": true})),
        )
        .await
        .unwrap();
        assert_eq!(late_worker.status, "failed");
        assert!(late_worker.logs.is_empty());
        assert_eq!(
            late_worker
                .cache_metadata
                .pointer("/security_quarantine/status")
                .and_then(Value::as_str),
            Some("pending_purge")
        );

        let ledgers: Vec<(i64, String, String, String, String)> = sqlx::query_as(
            "SELECT job_id, original_status, rule, build_spec_sha256, cache_purge_status
             FROM protected_build_job_remediations ORDER BY job_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(ledgers.len(), 2);
        assert_eq!(ledgers[0].1, "succeeded");
        assert_eq!(ledgers[0].2, "protected_build_spec");
        assert_eq!(
            ledgers[0].3,
            hex::encode(Sha256::digest(encoded_unsafe_spec.as_bytes()))
        );
        assert_eq!(ledgers[1].1, "running");
        assert_eq!(ledgers[1].2, "protected_cache_metadata");
        assert!(ledgers.iter().all(|row| row.4 == "pending_purge"));
        assert!(!format!("{ledgers:?}").contains(sentinel));
        assert_eq!(quarantine_protected_build_jobs(&pool).await.unwrap(), 0);
    }

    #[test]
    fn closure_artifact_metadata_has_a_separate_bounded_manifest_budget() {
        let metadata = json!({
            "closure_manifest": {
                "padding": "x".repeat(MAX_CACHE_METADATA_BYTES + 1)
            }
        });

        assert!(metadata_to_string(Some(metadata.clone()), "cache_metadata").is_err());
        assert!(
            metadata_to_string_with_limit(
                Some(metadata),
                "cache_metadata",
                MAX_CACHE_ARTIFACT_METADATA_BYTES,
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn cache_artifact_validation_rejects_bad_hashes_and_paths() {
        let pool = test_pool().await;
        let err = create_cache_artifact(
            &pool,
            CreateCacheArtifactRequest {
                artifact_type: "nixos_closure".to_string(),
                hash: "not-a-sha".to_string(),
                size_bytes: 1,
                path: "/srv/tiaris-nest/cache/artifact".to_string(),
                store_path: None,
                narinfo_path: None,
                nar_url: None,
                file_hash: None,
                nar_hash: None,
                nar_size_bytes: None,
                closure_size_bytes: None,
                closure_file_size_bytes: None,
                compression: None,
                references: None,
                serving_url: Some("http://nest.example/cache/artifact".to_string()),
                source_build_job_id: None,
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("hash"));

        let err = create_cache_artifact(
            &pool,
            CreateCacheArtifactRequest {
                artifact_type: "nixos_closure".to_string(),
                hash: "b".repeat(64),
                size_bytes: 1,
                path: "../artifact".to_string(),
                store_path: None,
                narinfo_path: None,
                nar_url: None,
                file_hash: None,
                nar_hash: None,
                nar_size_bytes: None,
                closure_size_bytes: None,
                closure_file_size_bytes: None,
                compression: None,
                references: None,
                serving_url: Some("http://nest.example/cache/artifact".to_string()),
                source_build_job_id: None,
                cache_metadata: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("path"));

        let artifact = create_cache_artifact(
            &pool,
            CreateCacheArtifactRequest {
                artifact_type: "nixos_closure".to_string(),
                hash: "c".repeat(64),
                size_bytes: 4096,
                path: "/srv/tiaris-nest/cache/artifact".to_string(),
                store_path: Some("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output".to_string()),
                narinfo_path: Some(
                    "/srv/tiaris-nest/www/cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"
                        .to_string(),
                ),
                nar_url: Some("nar/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar.xz".to_string()),
                file_hash: Some("sha256:abc".to_string()),
                nar_hash: Some("sha256:def".to_string()),
                nar_size_bytes: Some(2048),
                closure_size_bytes: Some(4096),
                closure_file_size_bytes: None,
                compression: Some("xz".to_string()),
                references: Some(json!([
                    "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output"
                ])),
                serving_url: Some("http://nest.example/cache/artifact".to_string()),
                source_build_job_id: Some("job-1".to_string()),
                cache_metadata: Some(json!({"nix_cache_signing": "pending"})),
            },
        )
        .await
        .unwrap();

        assert_eq!(artifact.hash, "c".repeat(64));
        assert_eq!(
            artifact.store_path,
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-output"
        );
        assert_eq!(artifact.nar_size_bytes, 2048);
        assert_eq!(artifact.source_build_job_id.as_deref(), Some("job-1"));
        assert_eq!(artifact.cache_metadata["nix_cache_signing"], "pending");
    }

    #[tokio::test]
    async fn cache_artifact_upsert_returns_matching_artifact_type_for_shared_hash() {
        let pool = test_pool().await;
        let shared_hash = "d".repeat(64);

        let closure = create_cache_artifact(
            &pool,
            CreateCacheArtifactRequest {
                artifact_type: "nixos_closure".to_string(),
                hash: shared_hash.clone(),
                size_bytes: 1024,
                path: "/srv/tiaris-nest/cache/closure.nar".to_string(),
                store_path: Some("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure".to_string()),
                narinfo_path: None,
                nar_url: None,
                file_hash: None,
                nar_hash: None,
                nar_size_bytes: None,
                closure_size_bytes: None,
                closure_file_size_bytes: None,
                compression: None,
                references: None,
                serving_url: Some("http://nest.example/cache/closure.nar".to_string()),
                source_build_job_id: None,
                cache_metadata: Some(json!({"kind": "closure"})),
            },
        )
        .await
        .unwrap();
        let netboot = create_cache_artifact(
            &pool,
            CreateCacheArtifactRequest {
                artifact_type: "netboot_artifact".to_string(),
                hash: shared_hash.clone(),
                size_bytes: 2048,
                path: "/srv/tiaris-nest/cache/netboot.nar".to_string(),
                store_path: Some("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-netboot".to_string()),
                narinfo_path: None,
                nar_url: None,
                file_hash: None,
                nar_hash: None,
                nar_size_bytes: None,
                closure_size_bytes: None,
                closure_file_size_bytes: None,
                compression: None,
                references: None,
                serving_url: Some("http://nest.example/cache/netboot.nar".to_string()),
                source_build_job_id: None,
                cache_metadata: Some(json!({"kind": "netboot"})),
            },
        )
        .await
        .unwrap();

        assert_ne!(closure.id, netboot.id);
        assert_eq!(netboot.artifact_type, "netboot_artifact");
        assert_eq!(netboot.path, "/srv/tiaris-nest/cache/netboot.nar");
        assert_eq!(netboot.cache_metadata["kind"], "netboot");

        let artifacts = list_cache_artifacts(&pool).await.unwrap();
        assert_eq!(artifacts.len(), 2);
        assert!(artifacts.iter().any(|artifact| {
            artifact.artifact_type == "nixos_closure" && artifact.hash == shared_hash
        }));
        assert!(artifacts.iter().any(|artifact| {
            artifact.artifact_type == "netboot_artifact" && artifact.hash == shared_hash
        }));
    }

    #[tokio::test]
    async fn device_metadata_rejects_oversized_values() {
        let pool = test_pool().await;
        let err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:20:00".to_string(),
                hostname: Some("x".repeat(MAX_DEVICE_HOSTNAME_CHARS + 1)),
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("hostname"));

        let err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:20:01".to_string(),
                hostname: None,
                serial_number: Some("x".repeat(MAX_DEVICE_SERIAL_CHARS + 1)),
                notes: None,
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("serial"));

        let err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:20:02".to_string(),
                hostname: None,
                serial_number: None,
                notes: Some("x".repeat(MAX_DEVICE_NOTES_CHARS + 1)),
                tags: None,
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("notes"));
    }

    #[tokio::test]
    async fn device_tags_reject_oversized_or_control_character_values() {
        let pool = test_pool().await;
        let err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:21:00".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: Some(
                    (0..=MAX_DEVICE_TAGS)
                        .map(|idx| format!("tag-{idx}"))
                        .collect(),
                ),
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("tags"));

        let err = create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:21:01".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: Some(vec!["rack\n1".to_string()]),
                default_profile_id: None,
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("tag"));
    }

    #[tokio::test]
    async fn cache_inventory_generation_and_protections_are_durable() {
        let pool = test_pool().await;
        let initial = cache_inventory_state(&pool).await.unwrap();
        assert!(!initial.instance_id.is_empty());
        assert_eq!(initial.generation, 0);

        let artifact = upsert_cache_artifact(
            &pool,
            None,
            "nixos_closure",
            &"a".repeat(64),
            1,
            "/cache/nar/a.nar.zst",
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-example",
            "/cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            "nar/a.nar.zst",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            1,
            1,
            1,
            "zstd",
            Some(json!([])),
            "https://nest.test/cache/nar/a.nar.zst",
            None,
            None,
        )
        .await
        .unwrap();
        let inserted = cache_inventory_state(&pool).await.unwrap();
        assert_eq!(inserted.instance_id, initial.instance_id);
        assert!(inserted.generation > initial.generation);
        assert_eq!(
            cache_artifacts_due_for_verification(&pool, 8)
                .await
                .unwrap()
                .len(),
            1
        );
        mark_cache_artifact_verified(&pool, artifact.id, &now_rfc3339())
            .await
            .unwrap();
        assert!(
            cache_artifacts_due_for_verification(&pool, 8)
                .await
                .unwrap()
                .is_empty()
        );
        sqlx::query(
            "UPDATE nest_cache_artifacts SET last_verified_at = '2000-01-01T00:00:00Z' WHERE id = ?",
        )
        .bind(artifact.id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            cache_artifacts_due_for_verification(&pool, 8)
                .await
                .unwrap()
                .len(),
            1
        );

        replace_managed_cache_protections(&pool, &[("nixos_closure".into(), "a".repeat(64))], true)
            .await
            .unwrap();
        assert!(
            list_managed_cache_protections(&pool)
                .await
                .unwrap()
                .contains(&("nixos_closure".into(), "a".repeat(64)))
        );
        // Repeating the identical protection snapshot skips the write transaction.
        sqlx::query("UPDATE managed_cache_protections SET updated_at = '2000-01-01T00:00:00Z'")
            .execute(&pool)
            .await
            .unwrap();
        replace_managed_cache_protections(&pool, &[("nixos_closure".into(), "a".repeat(64))], true)
            .await
            .unwrap();
        let unchanged_at: String = sqlx::query_scalar(
            "SELECT updated_at FROM managed_cache_protections WHERE artifact_type = 'nixos_closure'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unchanged_at, "2000-01-01T00:00:00Z");

        delete_cache_artifact(&pool, artifact.id).await.unwrap();
        let deleted = cache_inventory_state(&pool).await.unwrap();
        assert!(deleted.generation > inserted.generation);
        replace_managed_cache_protections(&pool, &[], true)
            .await
            .unwrap();
        assert!(
            list_managed_cache_protections(&pool)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn cache_report_pages_converge_across_oversized_inventory_and_deletion() {
        let pool = test_pool().await;
        for index in 1..=4 {
            let hash = format!("{index:x}").repeat(64);
            upsert_cache_artifact(
                &pool,
                None,
                "nixos_closure",
                &hash,
                1,
                &format!("/cache/nar/{index}.nar.zst"),
                &format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{index}-example"),
                &format!("/cache/{index}.narinfo"),
                &format!("nar/{index}.nar.zst"),
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                1,
                1,
                1,
                "zstd",
                Some(json!([])),
                &format!("https://nest.test/cache/nar/{index}.nar.zst"),
                None,
                Some(json!({"padding": "x".repeat(4096)})),
            )
            .await
            .unwrap();
        }

        let initial_inventory = cache_inventory_state(&pool).await.unwrap();
        let mut cursor = None;
        let mut first_traversal = Vec::new();
        let mut first_complete = false;
        for _ in 0..10 {
            let (page, complete) = list_cache_artifacts_report_page(&pool, cursor, &[], 10, 20_000)
                .await
                .unwrap();
            assert_eq!(page.len(), 1, "the byte budget must bound each page");
            first_traversal.push(page[0].id);
            cursor = Some(page[0].id);
            if complete {
                first_complete = true;
                break;
            }
        }
        assert!(
            first_complete,
            "the final page must complete the generation"
        );
        assert_eq!(first_traversal.len(), 4);

        let deleted_cursor = first_traversal[0];
        delete_cache_artifact(&pool, deleted_cursor).await.unwrap();
        let mutated_inventory = cache_inventory_state(&pool).await.unwrap();
        assert_eq!(mutated_inventory.instance_id, initial_inventory.instance_id);
        assert!(mutated_inventory.generation > initial_inventory.generation);

        // The id is a monotonic watermark rather than a foreign-key-like
        // cursor, so losing the exact row never resets a page to the newest
        // prefix.
        let (after_deleted_cursor, _) =
            list_cache_artifacts_report_page(&pool, Some(deleted_cursor), &[], 10, 20_000)
                .await
                .unwrap();
        assert_eq!(after_deleted_cursor.len(), 1);
        assert!(after_deleted_cursor[0].id < deleted_cursor);

        // Production resets the cursor when the inventory generation changes.
        // A fresh traversal of that generation must again reach a completing
        // page, and the deleted artifact must be absent from every page. That
        // completing receipt is what lets Tiaris remove its stale row.
        cursor = None;
        let mut second_traversal = Vec::new();
        let mut second_complete = false;
        for _ in 0..10 {
            let (page, complete) = list_cache_artifacts_report_page(&pool, cursor, &[], 10, 20_000)
                .await
                .unwrap();
            assert!(!page.is_empty());
            second_traversal.extend(page.iter().map(|artifact| artifact.id));
            cursor = page.last().map(|artifact| artifact.id);
            if complete {
                second_complete = true;
                break;
            }
        }
        assert!(second_complete);
        assert_eq!(second_traversal.len(), 3);
        assert!(!second_traversal.contains(&deleted_cursor));
    }

    #[tokio::test]
    async fn managed_build_report_page_is_bounded_fair_and_excludes_local_jobs() {
        let pool = test_pool().await;
        let mut managed = Vec::new();
        for suffix in [1, 2, 3] {
            managed.push(
                upsert_managed_build_job(
                    &pool,
                    &format!("00000000-0000-0000-0000-{suffix:012}"),
                    "nixos_closure",
                    Some(json!({"padding": "x".repeat(4096)})),
                    Some("blueprint"),
                    Some("x86_64-linux"),
                    &format!("revision-{suffix}"),
                    &format!("{suffix:x}").repeat(64),
                    Some(json!({"padding": "y".repeat(4096)})),
                )
                .await
                .unwrap(),
            );
        }
        sqlx::query(
            "UPDATE nest_build_jobs SET status = 'failed', rejection_code = 'protected_material'
             WHERE id = ?",
        )
        .bind(managed[1].id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE nest_build_jobs SET status = 'succeeded' WHERE id = ?")
            .bind(managed[2].id)
            .execute(&pool)
            .await
            .unwrap();
        create_build_job(
            &pool,
            CreateBuildJobRequest {
                requested_artifact_type: "nixos_closure".to_string(),
                build_spec: Some(json!({"padding": "local-only"})),
                target: Some("blueprint".to_string()),
                system: Some("x86_64-linux".to_string()),
                input_revision: "local-only".to_string(),
                input_config_hash: "a".repeat(64),
                cache_metadata: None,
            },
        )
        .await
        .unwrap();

        let active = list_build_jobs_report_page(&pool, None, None, None, 0, &[], 1, 1_000_000)
            .await
            .unwrap();
        let terminal = list_build_jobs_report_page(&pool, None, None, None, 1, &[], 1, 1_000_000)
            .await
            .unwrap();
        let rejected = list_build_jobs_report_page(&pool, None, None, None, 2, &[], 1, 1_000_000)
            .await
            .unwrap();
        let cache_round =
            list_build_jobs_report_page(&pool, None, None, None, 3, &[], 1, 1_000_000)
                .await
                .unwrap();

        assert_eq!(active.len(), 1);
        assert_eq!(active[0].status, "queued");
        assert!(active[0].managed_job_id.is_some());
        assert_eq!(terminal.len(), 1);
        assert_eq!(terminal[0].status, "succeeded");
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].rejection_code, "protected_material");
        assert_eq!(cache_round.len(), 1);
        assert_eq!(cache_round[0].status, "queued");

        // A terminal result Manage settled stays out until the job changes.
        let settled = [(managed[2].id, terminal[0].updated_at.clone())];
        let page = list_build_jobs_report_page(&pool, None, None, None, 1, &settled, 8, 1_000_000)
            .await
            .unwrap();
        assert_eq!(page.len(), 2);
        assert!(page.iter().all(|job| job.id != managed[2].id));
        sqlx::query("UPDATE nest_build_jobs SET updated_at = ? WHERE id = ?")
            .bind(now_rfc3339())
            .bind(managed[2].id)
            .execute(&pool)
            .await
            .unwrap();
        let page = list_build_jobs_report_page(&pool, None, None, None, 1, &settled, 8, 1_000_000)
            .await
            .unwrap();
        assert!(page.iter().any(|job| job.id == managed[2].id));
    }

    #[tokio::test]
    async fn acknowledged_artifacts_are_listed_without_their_closure_manifest() {
        let pool = test_pool().await;
        for index in 1..=4 {
            let hash = format!("{index:x}").repeat(64);
            upsert_cache_artifact(
                &pool,
                None,
                "nixos_closure",
                &hash,
                1,
                &format!("/cache/nar/{index}.nar.zst"),
                &format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{index}-example"),
                &format!("/cache/{index}.narinfo"),
                &format!("nar/{index}.nar.zst"),
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                1,
                1,
                1,
                "zstd",
                Some(json!([])),
                &format!("https://nest.test/cache/nar/{index}.nar.zst"),
                None,
                Some(json!({
                    "closure_manifest": {"padding": "x".repeat(16_384)},
                    "closure_manifest_sha256": hash,
                })),
            )
            .await
            .unwrap();
        }
        let (_, members) = cache_inventory_snapshot(&pool).await.unwrap();
        assert_eq!(members.len(), 4);
        // With its manifests each artifact needs a page of its own; without,
        // the whole inventory completes on one.
        let (page, complete) = list_cache_artifacts_report_page(&pool, None, &[], 10, 20_000)
            .await
            .unwrap();
        assert_eq!((page.len(), complete), (1, false));
        let (page, complete) = list_cache_artifacts_report_page(&pool, None, &members, 10, 20_000)
            .await
            .unwrap();
        assert_eq!((page.len(), complete), (4, true));
        assert!(page.iter().all(|artifact| {
            artifact.cache_metadata.get("closure_manifest").is_none()
                && artifact.cache_metadata["closure_manifest_sha256"] == json!(artifact.hash)
        }));
        // An artifact that changed since Manage acknowledged it comes whole.
        let mut changed = members.clone();
        changed[0].1 = "before it changed".into();
        let (page, _) = list_cache_artifacts_report_page(&pool, None, &changed, 10, 1_000_000)
            .await
            .unwrap();
        let whole: Vec<i64> = page
            .iter()
            .filter(|artifact| artifact.cache_metadata.get("closure_manifest").is_some())
            .map(|artifact| artifact.id)
            .collect();
        assert_eq!(whole, vec![members[0].0]);
    }

    #[tokio::test]
    async fn maintenance_enables_incremental_auto_vacuum_and_stays_rollback_compatible() {
        let dir =
            std::env::temp_dir().join(format!("tiaris-nest-db-maint-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("nest.sqlite");
        let url = format!("sqlite://{}", db_path.display());
        let pool = connect_with_url(&url).await.unwrap();
        migrate(&pool).await.unwrap();

        let before: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, 0);

        let report = run_maintenance(&pool, &db_path).await.unwrap();
        assert_eq!(
            report.vacuum_skipped, None,
            "unexpected vacuum skip: {report:?}"
        );
        assert_eq!(report.auto_vacuum_after, 2);

        // Second pass runs incremental vacuum path cleanly without error.
        let second = run_maintenance(&pool, &db_path).await.unwrap();
        assert_eq!(second.auto_vacuum_before, 2);
        assert_eq!(second.auto_vacuum_after, 2);

        pool.close().await;
        let fresh = connect_with_url(&url).await.unwrap();
        let persisted: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&fresh)
            .await
            .unwrap();
        assert_eq!(persisted, 2);
        fresh.close().await;

        crate::schema_evolution::verify_rollback_target(&db_path)
            .await
            .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
