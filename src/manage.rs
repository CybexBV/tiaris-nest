#[cfg(unix)]
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use rand::{RngCore, rngs::OsRng};
use reqwest::{Client, Method, header::CONTENT_TYPE};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Sqlite, SqlitePool, Transaction};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::{
    AppState, RuntimeSettings,
    boot_identity::usable_serial,
    config::{
        AppConfig, ManageConfig, normalize_bootloader_filename, normalize_http_url,
        validate_menu_timeout_ms,
    },
    db,
    error::AppError,
    models::{BootProfileType, BuildJob, CacheArtifact, clean_tags, normalize_mac},
    redact::redact_sensitive_key_values,
};

mod compact_report;
mod findings_ack;

const CAPABILITY_BOOT_V1: &str = "boot_v1";
const CAPABILITY_BUILDER_V1: &str = "builder_v1";
const CAPABILITY_BLUEPRINT_BUILDER_V2: &str = "blueprint_builder_v2";
const CAPABILITY_BLUEPRINT_WALLPAPER_V1: &str = "blueprint_wallpaper_v1";
const CAPABILITY_CACHE_V1: &str = "cache_v1";
const CAPABILITY_INSTALLER_TARGET_BUILD_V2: &str = "installer_target_build_v2";
const CAPABILITY_INSTALLER_TARGET_BUILD_V3: &str = "installer_target_build_v3";
/// This Nest copies verified exact closures from an approved sibling cache
/// (`closure_source` in a build spec) instead of rebuilding them.
const CAPABILITY_CACHE_REPLICA_V1: &str = "cache_replica_v1";
const CAPABILITY_WORKSTATION_NETBOOT_TRANSPORT_V1: &str = "workstation_netboot_transport_v1";
const CAPABILITY_WORKSTATION_NETBOOT_V1: &str = "workstation_netboot_v1";
const CAPABILITY_NEST_BOOT_GRANT_V1: &str = "nest_boot_grant_v1";
const CAPABILITY_APPLIANCE_UPDATE_V1: &str = crate::appliance::APPLIANCE_UPDATE_CAPABILITY;
const CAPABILITY_APPLIANCE_UPDATE_QUALIFICATION_TRANSPORT_V1: &str =
    crate::appliance::APPLIANCE_UPDATE_QUALIFICATION_TRANSPORT_CAPABILITY;
const TIARIS_COMPONENT_PROTOCOL_VERSION: u32 = 4;
/// Nest reports additionally speak protocol 5 (`detected_nixpkgs_commits`)
/// to a Tiaris that accepts it; protocol 4 stays the baseline.
const TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION: u32 = 5;
const TIARIS_MINIMUM_MANAGE_PROTOCOL_VERSION: u32 = 4;
const TIARIS_MAXIMUM_MANAGE_PROTOCOL_VERSION: u32 = 4;
const MAX_MANAGED_PROFILES: usize = 1_000;
const MAX_DELETED_MANAGED_PROFILES: usize = 2_000;
const MAX_MANAGED_CLIENTS: usize = 2_000;
const MAX_DELETED_MANAGED_CLIENTS: usize = 2_000;
const MAX_MANAGED_BUILD_JOBS: usize = 500;
const MAX_REPORT_CLIENTS: usize = 2_000;
const MAX_REPORT_EVENTS: i64 = 500;
const MAX_REPORT_BUILD_JOBS: usize = 500;
const MAX_REPORT_CACHE_ARTIFACTS: usize = 2_000;
const MAX_MANAGED_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_NEST_REPORT_WARNING_RECEIPTS: usize = 32;
const MAX_BOOT_REPORT_BODY_BYTES: usize = 3 * 1024 * 1024;
// Closure-bearing cache metadata is bounded to 24 MiB. Leave
// room for the remainder of the authenticated node report so a verified
// manifest is never silently dropped solely because the transport cap is
// smaller than the persistence contract.
const MAX_NEST_REPORT_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_DEVICE_HOSTNAME_CHARS: usize = 253;
const MAX_DEVICE_SERIAL_CHARS: usize = 128;
const MAX_DEVICE_NOTES_CHARS: usize = 2_000;
const MAX_DEVICE_TAGS: usize = 50;
const MAX_DEVICE_TAG_CHARS: usize = 64;
const MAX_PROFILE_DESCRIPTION_CHARS: usize = 2_000;
const MAX_PROFILE_RAW_SCRIPT_BYTES: usize = 64 * 1024;
// Root-produced appliance health evidence belongs to the generation-local,
// Nest-readable status boundary.  Keeping it out of the persistent agent
// mount ensures it can never become a privileged trust input.
const RELIABILITY_STATE_PATH: &str = "/var/lib/tiaris-nest/status/reliability-state.json";
const MAX_RELIABILITY_STATE_BYTES: usize = 16 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct ManagedState {
    private_key_b64: Option<String>,
    public_key_b64: Option<String>,
    public_key_fingerprint: Option<String>,
    device_id: Option<String>,
    last_reported_event_id: Option<i64>,
    nest_active_report_cursor: Option<i64>,
    nest_terminal_report_cursor: Option<i64>,
    nest_rejection_report_cursor: Option<i64>,
    nest_cache_artifact_report_cursor: Option<i64>,
    nest_cache_report_instance_id: Option<String>,
    nest_cache_report_generation: Option<i64>,
    nest_report_rotation_round: u8,
    nest_report_warning_fingerprint: Option<String>,
    /// What Manage last said it supports. A failed configuration fetch (Manage restarting, a dropped connection)
    /// reports with these instead of with nothing, so one bad fetch never withdraws capabilities such as the update
    /// schedule ("Update now") from Manage's record of this Nest. Kept for PEER_CONTRACT_MAX_AGE_SECONDS only.
    last_peer_contract: Option<PeerContract>,
    /// When Manage confirmed `last_peer_contract` (Unix seconds).
    last_peer_contract_at: Option<i64>,
    /// The cache inventory the report sees and the generation it was first
    /// seen at (`compact_report`). Saved in their own file
    /// ([`compact_report::Inventories`]).
    #[serde(skip)]
    nest_cache_content: Option<compact_report::CacheInventoryContent>,
    /// The cache inventory Manage last acknowledged complete.
    #[serde(skip)]
    nest_cache_acknowledged: Option<compact_report::CacheInventoryContent>,
}

/// How long a confirmed contract outlives failing configuration fetches. Long enough for a Manage deploy or outage,
/// short enough that a Manage rolled back to an older release is not offered newer capabilities for days.
const PEER_CONTRACT_MAX_AGE_SECONDS: i64 = 24 * 60 * 60;
/// Coalesce unchanged peer-contract timestamp refreshes so idle 30-second
/// syncs do not dirty and fsync `manage-state.json` every round while still
/// keeping >=23 hours of cross-reboot fallback headroom.
const PEER_CONTRACT_REFRESH_INTERVAL_SECONDS: i64 = 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct PeerContract {
    supports_scheduling: bool,
    accepts_uploads: bool,
    /// Retired with the per-Nest USB stick: always false. Still written so
    /// an older Nest that rolls back can load this saved contract.
    #[serde(default)]
    accepts_usb_installer: bool,
    #[serde(default)]
    accepts_when_idle: bool,
    /// Manage accepts the site check lane (`site_check`).
    #[serde(default)]
    accepts_site_check: bool,
    #[serde(default)]
    accepts_assist_turn: bool,
    /// Manage accepts `network_reconfigure_v1` and the report's `network_reconfigure` lane.
    #[serde(default)]
    accepts_network_reconfigure: bool,
    /// Manage accepts `boot_machine_identity_v1` (`boot_machines`).
    #[serde(default)]
    accepts_boot_machine_identity: bool,
    /// Manage accepts `appliance_update_replace_v1`.
    #[serde(default)]
    accepts_update_replace: bool,
    /// Manage acknowledges what it holds and accepts compact reports.
    #[serde(default)]
    accepts_compact_report: bool,
    runtime_epoch: bool,
    report_protocol: u32,
}

#[derive(Debug, Deserialize)]
struct ComponentCompatibilityContract {
    protocol_version: u32,
    minimum_nest_protocol: u32,
    maximum_nest_protocol: u32,
    manage_version: String,
    manage_release: String,
    #[serde(default)]
    workstation_runtime_epoch: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct AgentBootConfigResponse {
    #[serde(default)]
    pxe_discovery: Option<crate::pxe_discovery::Desired>,
    #[serde(default)]
    compatibility: Option<ComponentCompatibilityContract>,
    settings: ManagedBootSettings,
    profiles: Vec<ManagedBootProfile>,
    #[serde(default)]
    profiles_complete: bool,
    #[serde(default)]
    deleted_profile_ids: Vec<String>,
    clients: Vec<ManagedBootClient>,
    #[serde(default)]
    deleted_client_ids: Vec<String>,
    #[serde(default)]
    clients_complete: bool,
    /// The computers Tiaris knows, by hardware fingerprint (`boot_machines`).
    #[serde(default)]
    machines: Vec<ManagedBootMachine>,
    /// `machines` names every computer Tiaris knows.
    #[serde(default)]
    machines_complete: bool,
    /// The organization's language (`nl` or `en`), for the network-start
    /// menu. A Manage from before it sends none: English.
    #[serde(default)]
    language: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManagedBootMachine {
    fingerprint: String,
    #[serde(default)]
    installed: bool,
}

#[derive(Debug, Deserialize)]
struct AgentNestConfigResponse {
    #[serde(default)]
    compatibility: Option<ComponentCompatibilityContract>,
    #[serde(default)]
    build_jobs: Vec<ManagedBuildJob>,
    #[serde(default)]
    deleted_build_job_ids: Vec<String>,
    #[serde(default)]
    build_jobs_complete: bool,
    #[serde(default)]
    deleted_cache_artifacts: Vec<ManagedDeletedCacheArtifact>,
    #[serde(default)]
    protected_cache_artifacts: Vec<ManagedProtectedCacheArtifact>,
    #[serde(default)]
    protected_cache_artifacts_complete: bool,
    #[serde(default)]
    appliance_update: Option<
        crate::appliance::ManagedApplianceUpdate<crate::appliance::release_v3::ReleaseDescriptor>,
    >,
    #[serde(default)]
    update_schedule_supported: bool,
    /// Manage accepts `appliance_update_when_idle_v1`; older Manage rejects
    /// a report that lists an unknown capability.
    #[serde(default)]
    update_when_idle_supported: bool,
    #[serde(default)]
    update_schedule: Option<Value>,
    #[serde(default)]
    workstation_netboot: Option<Value>,
    /// The runtime of the `appliance_update` release, to prepare before the
    /// restart (`netboot::prepare`); an older Manage sends none.
    #[serde(default)]
    workstation_netboot_prepare: Option<Value>,
    #[serde(default)]
    software_cache: Option<Value>,
    /// Manage accepts `software_cache_upload_v1` in reports; until it says
    /// so, Nest does not advertise it (an older Manage rejects the report).
    #[serde(default)]
    software_cache_upload_supported: bool,
    #[serde(default)]
    software_update_channel: Option<Value>,
    #[serde(default)]
    software_update_check_requested_at: Option<Value>,
    /// Manage accepts `site_check_v1` and the report's `site_check` lane;
    /// until it says so, Nest sends neither (an older Manage rejects the
    /// report).
    #[serde(default)]
    site_check_supported: bool,
    #[serde(default)]
    assist_turn_supported: bool,
    #[serde(default)]
    assist_turn: Option<crate::assist_turn::Desired>,
    #[serde(default)]
    network_reconfigure_supported: bool,
    #[serde(default)]
    network_reconfigure: Option<crate::network_reconfigure::Desired>,
    /// What the site check also tests and "Check again" (`site_check`).
    #[serde(default)]
    site_check: Option<Value>,
    /// Manage accepts `boot_machine_identity_v1`; until it says so, Nest does
    /// not advertise it (an older Manage rejects the report).
    #[serde(default)]
    boot_machine_identity_supported: bool,
    /// Manage accepts `appliance_update_replace_v1`, the same way.
    #[serde(default)]
    appliance_update_replace_supported: bool,
    /// Manage answers `nest/build-work`; an older Manage does not have it.
    #[serde(default)]
    build_work_probe_supported: bool,
    /// Manage acknowledges cache inventories and settled build results and
    /// accepts compact cache entries (`compact_report`).
    #[serde(default)]
    compact_report_supported: bool,
}

#[derive(Debug, Deserialize)]
struct NestReportResponse {
    status: String,
    #[serde(default)]
    workstation_netboot: Option<WorkstationNetbootReportReceipt>,
    #[serde(default)]
    warnings: NestReportWarnings,
    /// Read leniently in `compact_report`: an answer it cannot read
    /// acknowledges nothing.
    #[serde(default)]
    cache_inventory_acknowledged: Option<Value>,
    #[serde(default)]
    cache_evidence_required: Option<Value>,
    #[serde(default)]
    build_jobs_settled: Option<Value>,
    /// The findings digest Manage holds (`findings_ack`).
    #[serde(default)]
    software_update_findings_acknowledged: Option<Value>,
}

#[derive(Debug, Default)]
struct NestReportWarnings {
    codes: Vec<NestReportWarningCode>,
    truncated: bool,
}

impl<'de> Deserialize<'de> for NestReportWarnings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Warning receipts are additive advisory data. Decode them through a
        // generic JSON value so null, future envelopes, malformed entries and
        // non-string codes can never reject an otherwise accepted report.
        // The HTTP response itself is already bounded to 8 MiB.
        let value = Value::deserialize(deserializer)?;
        let Some(receipts) = value.as_array() else {
            return Ok(Self::default());
        };
        Ok(Self {
            codes: receipts
                .iter()
                .take(MAX_NEST_REPORT_WARNING_RECEIPTS)
                .map(|receipt| {
                    NestReportWarningCode::from_untrusted(
                        receipt.get("diagnostic_code").and_then(Value::as_str),
                    )
                })
                .collect(),
            truncated: receipts.len() > MAX_NEST_REPORT_WARNING_RECEIPTS,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum NestReportWarningCode {
    NestApplianceReportInvalid,
    NestArtifactReportConflict,
    NestArtifactReportInvalid,
    NestBuildReportConflict,
    NestBuildReportInvalid,
    NestCacheReportInvalid,
    NestDiskReportInvalid,
    NestHostReportInvalid,
    NestReleaseJobIdentityMismatch,
    NestReleaseSourceContainsProtectedMaterial,
    NestReleaseSourceIdentityMismatch,
    NestReleaseSourceLockMissing,
    #[default]
    Unknown,
}

impl NestReportWarningCode {
    fn from_untrusted(value: Option<&str>) -> Self {
        match value {
            Some("nest_appliance_report_invalid") => Self::NestApplianceReportInvalid,
            Some("nest_artifact_report_conflict") => Self::NestArtifactReportConflict,
            Some("nest_artifact_report_invalid") => Self::NestArtifactReportInvalid,
            Some("nest_build_report_conflict") => Self::NestBuildReportConflict,
            Some("nest_build_report_invalid") => Self::NestBuildReportInvalid,
            Some("nest_cache_report_invalid") => Self::NestCacheReportInvalid,
            Some("nest_disk_report_invalid") => Self::NestDiskReportInvalid,
            Some("nest_host_report_invalid") => Self::NestHostReportInvalid,
            Some("nest_release_job_identity_mismatch") => Self::NestReleaseJobIdentityMismatch,
            Some("nest_release_source_contains_protected_material") => {
                Self::NestReleaseSourceContainsProtectedMaterial
            }
            Some("nest_release_source_identity_mismatch") => {
                Self::NestReleaseSourceIdentityMismatch
            }
            Some("nest_release_source_lock_missing") => Self::NestReleaseSourceLockMissing,
            _ => Self::Unknown,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::NestApplianceReportInvalid => "nest_appliance_report_invalid",
            Self::NestArtifactReportConflict => "nest_artifact_report_conflict",
            Self::NestArtifactReportInvalid => "nest_artifact_report_invalid",
            Self::NestBuildReportConflict => "nest_build_report_conflict",
            Self::NestBuildReportInvalid => "nest_build_report_invalid",
            Self::NestCacheReportInvalid => "nest_cache_report_invalid",
            Self::NestDiskReportInvalid => "nest_disk_report_invalid",
            Self::NestHostReportInvalid => "nest_host_report_invalid",
            Self::NestReleaseJobIdentityMismatch => "nest_release_job_identity_mismatch",
            Self::NestReleaseSourceContainsProtectedMaterial => {
                "nest_release_source_contains_protected_material"
            }
            Self::NestReleaseSourceIdentityMismatch => "nest_release_source_identity_mismatch",
            Self::NestReleaseSourceLockMissing => "nest_release_source_lock_missing",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Deserialize)]
struct WorkstationNetbootReportReceipt {
    state: WorkstationNetbootReportReceiptState,
    #[serde(default)]
    error_code: Option<WorkstationNetbootReportReceiptErrorCode>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum WorkstationNetbootReportReceiptState {
    Accepted,
    Rejected,
    Unavailable,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
enum WorkstationNetbootReportReceiptErrorCode {
    #[serde(rename = "runtime_report_missing")]
    Missing,
    #[serde(rename = "runtime_report_invalid")]
    Invalid,
    #[serde(rename = "runtime_report_stale")]
    Stale,
    #[serde(rename = "runtime_report_storage_unavailable")]
    StorageUnavailable,
    #[serde(other)]
    Unknown,
}

impl WorkstationNetbootReportReceiptErrorCode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "runtime_report_missing",
            Self::Invalid => "runtime_report_invalid",
            Self::Stale => "runtime_report_stale",
            Self::StorageUnavailable => "runtime_report_storage_unavailable",
            Self::Unknown => "runtime_report_receipt_invalid",
        }
    }
}

#[derive(Debug, Deserialize)]
struct ManagedDeletedCacheArtifact {
    artifact_type: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
struct ManagedProtectedCacheArtifact {
    artifact_type: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
struct ManagedBuildJob {
    id: String,
    requested_artifact_type: String,
    #[serde(default)]
    build_spec: Option<Value>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    system: Option<String>,
    input_revision: String,
    input_config_hash: String,
    #[serde(default)]
    cache_metadata: Option<Value>,
    /// For an update-only candidate, the release it was prepared from
    /// (`{"release_blueprint_revision_id": …}`); the scan compares the two.
    #[serde(default)]
    software_update: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct ManagedBootSettings {
    #[serde(default)]
    public_base_url: String,
    #[serde(default)]
    #[allow(dead_code)]
    listen_addr: String,
    #[serde(default)]
    #[allow(dead_code)]
    tftp_root: String,
    #[serde(default)]
    #[allow(dead_code)]
    http_root: String,
    #[serde(default)]
    bootloader_filename: String,
    #[serde(default)]
    menu_timeout_ms: u32,
}

#[derive(Debug, Deserialize)]
struct ManagedBootProfile {
    id: String,
    name: String,
    description: String,
    profile_type: String,
    enabled: bool,
    is_default: bool,
    one_time: bool,
    raw_script: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManagedBootClient {
    id: String,
    mac: String,
    hostname: Option<String>,
    serial_number: Option<String>,
    last_seen_at: Option<String>,
    default_profile_id: Option<String>,
    one_time_profile_id: Option<String>,
    #[serde(default)]
    managed_device_id: Option<String>,
    #[serde(default)]
    reinstall_request_id: Option<String>,
    /// The computer the reinstall is for (`boot_machines`).
    #[serde(default)]
    reinstall_machine: Option<ManagedReinstallMachine>,
    notes: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ManagedReinstallMachine {
    #[serde(default)]
    fingerprints: Vec<String>,
    #[serde(default)]
    required: bool,
}

#[derive(Clone, Debug, Serialize)]
struct BootAgentReportRequest {
    protocol_version: u32,
    settings: BootAgentSettingsReport,
    clients: Vec<BootAgentClientReport>,
    events: Vec<BootAgentEventReport>,
}

#[derive(Clone, Debug, Serialize)]
struct BootAgentSettingsReport {
    public_base_url: String,
    listen_addr: String,
    tftp_root: String,
    http_root: String,
    bootloader_filename: String,
    menu_timeout_ms: u32,
    version: String,
    status: String,
    state: Value,
}

#[derive(Clone, Debug, Serialize)]
struct BootAgentClientReport {
    mac: String,
    hostname: Option<String>,
    serial_number: Option<String>,
    last_seen_at: Option<String>,
    notes: String,
    tags: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
struct BootAgentEventReport {
    source_event_id: i64,
    mac: Option<String>,
    serial_number: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    selected_profile_id: Option<String>,
    selected_profile_name: Option<String>,
    known_client: bool,
    created_at: String,
}

#[derive(Clone, Debug, Serialize)]
struct NestAgentReportRequest {
    protocol_version: u32,
    capabilities: Vec<&'static str>,
    cache: crate::cache::CacheStatusReport,
    build_jobs: Vec<NestBuildJobReport>,
    cache_artifacts: Vec<NestCacheArtifactReport>,
    cache_inventory_instance_id: String,
    cache_inventory_generation: i64,
    cache_artifacts_complete: bool,
    disk: Option<crate::disk::DiskStats>,
    host: Option<crate::host::HostStats>,
    workstation_netboot: Option<crate::netboot::WorkstationNetbootReport>,
    appliance: Option<crate::appliance::ApplianceReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    appliance_report_error: Option<&'static str>,
    /// To a Manage that accepts `software_cache_upload_v1`: the state of each
    /// upload grant this Nest holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    software_cache_uploads: Option<Vec<crate::software_cache_upload::UploadReport>>,
    /// Workstation software bases (nixpkgs commits) this Nest can build.
    workstation_nixpkgs_commits: Vec<String>,
    /// Protocol 5: NixOS channel commits this Nest checked, newest first.
    #[serde(skip_serializing_if = "Option::is_none")]
    detected_nixpkgs_commits: Option<Vec<crate::software_updates::DetectedCommitReport>>,
    /// Protocol 5: when the channel check last completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    software_update_checked_at: Option<String>,
    /// Protocol 5: what each built update candidate fixes, and the status of
    /// its App List packages at the candidate's commit.
    #[serde(skip_serializing_if = "Option::is_none")]
    software_update_findings: Option<Vec<crate::software_updates::findings::FindingReport>>,
    /// The SHA-256 of the findings lane, also when it is left out because
    /// Manage acknowledged it (`findings_ack`).
    #[serde(skip_serializing_if = "Option::is_none")]
    software_update_findings_sha256: Option<String>,
    /// To a Manage that accepts `site_check_v1`: the latest site check.
    #[serde(skip_serializing_if = "Option::is_none")]
    site_check: Option<crate::site_check::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assist_turn: Option<crate::assist_turn::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_reconfigure: Option<crate::network_reconfigure::Report>,
}

#[derive(Clone, Debug, Serialize)]
struct NestBuildJobReport {
    local_id: i64,
    managed_job_id: Option<String>,
    requested_artifact_type: String,
    build_spec: Value,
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
    /// Enumerated rejection reason, explicitly null when the job was not
    /// refused. Current Tiaris documents this canonical shape while retaining
    /// additive compatibility with older Nest versions that omitted `None`.
    ///
    /// Tiaris screens reported prose for credential-shaped words and blanks
    /// the whole field, so the reason has to travel as a code to survive.
    rejection_code: Option<String>,
    output_path: String,
    output_sha256: String,
    output_size_bytes: i64,
    exit_code: Option<i64>,
    cache_metadata: Value,
    started_at: Option<String>,
    completed_at: Option<String>,
    cancel_requested_at: Option<String>,
    created_at: String,
    updated_at: String,
}

#[derive(Clone, Debug, Serialize)]
struct NestCacheArtifactReport {
    local_id: i64,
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
    references: Value,
    serving_url: String,
    source_build_job_id: Option<String>,
    cache_metadata: Value,
    created_at: String,
    updated_at: String,
    /// Compact entry: Manage acknowledged this exact closure manifest, which
    /// `cache_metadata` therefore leaves out.
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_closure_manifest_sha256: Option<String>,
}

impl From<BuildJob> for NestBuildJobReport {
    fn from(job: BuildJob) -> Self {
        Self {
            local_id: job.id,
            managed_job_id: optional_report_uuid(job.managed_job_id),
            requested_artifact_type: job.requested_artifact_type,
            build_spec: job.build_spec,
            target: job.target,
            system: job.system,
            input_revision: job.input_revision,
            input_config_hash: job.input_config_hash,
            status: job.status,
            progress_percent: job.progress_percent,
            progress_stage: job.progress_stage,
            progress_message: job.progress_message,
            logs: job.logs,
            error: job.error,
            rejection_code: (!job.rejection_code.is_empty()).then_some(job.rejection_code),
            output_path: job.output_path,
            output_sha256: job.output_sha256,
            output_size_bytes: job.output_size_bytes,
            exit_code: job.exit_code,
            cache_metadata: job.cache_metadata,
            started_at: job.started_at,
            completed_at: job.completed_at,
            cancel_requested_at: job.cancel_requested_at,
            created_at: job.created_at,
            updated_at: job.updated_at,
        }
    }
}

impl From<CacheArtifact> for NestCacheArtifactReport {
    fn from(artifact: CacheArtifact) -> Self {
        Self {
            local_id: artifact.id,
            managed_artifact_id: optional_report_uuid(artifact.managed_artifact_id),
            artifact_type: artifact.artifact_type,
            hash: artifact.hash,
            size_bytes: artifact.size_bytes,
            path: artifact.path,
            store_path: artifact.store_path,
            narinfo_path: artifact.narinfo_path,
            nar_url: artifact.nar_url,
            file_hash: artifact.file_hash,
            nar_hash: artifact.nar_hash,
            nar_size_bytes: artifact.nar_size_bytes,
            closure_size_bytes: artifact.closure_size_bytes,
            closure_file_size_bytes: artifact.closure_file_size_bytes,
            compression: artifact.compression,
            references: artifact.references,
            serving_url: artifact.serving_url,
            source_build_job_id: optional_report_uuid(artifact.source_build_job_id),
            cache_metadata: artifact.cache_metadata,
            created_at: artifact.created_at,
            updated_at: artifact.updated_at,
            acknowledged_closure_manifest_sha256: None,
        }
    }
}

#[derive(Debug, FromRow)]
struct BootEventReportRow {
    id: i64,
    mac: Option<String>,
    serial_number: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    selected_profile_id: Option<String>,
    selected_profile_name: Option<String>,
    known_device: i64,
    created_at: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOnceDisposition {
    Synced,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SyncOnceReport {
    pub schema: &'static str,
    pub outcome: SyncOnceDisposition,
    /// True only after Tiaris accepted and returned JSON for the signed Nest
    /// report. Boot reports are intentionally not counted here.
    pub report_posted: bool,
}

impl SyncOnceReport {
    fn synced(_receipt: NestReportReceipt) -> Self {
        Self {
            schema: "tiaris.nest.sync-once.v1",
            outcome: SyncOnceDisposition::Synced,
            report_posted: true,
        }
    }
}

#[derive(Debug)]
struct NestReportReceipt;

#[derive(Clone, Debug)]
struct NormalizedManagedSettings {
    public_base_url: String,
    bootloader_filename: String,
    menu_timeout_ms: u32,
}

/// How the background sync loop is doing, for `local_health.sync`: a Nest
/// that still reports while another subsystem keeps failing is not healthy.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SyncHealth {
    /// The last cycle in which every subsystem synced (RFC 3339).
    pub last_success_at: Option<String>,
    /// Failed cycles since then.
    pub consecutive_failures: u32,
    /// The first subsystem that failed in the last failed cycle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failing_subsystem: Option<&'static str>,
}

static SYNC_HEALTH: std::sync::Mutex<SyncHealth> = std::sync::Mutex::new(SyncHealth {
    last_success_at: None,
    consecutive_failures: 0,
    failing_subsystem: None,
});
static CYCLE_FAILURE: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

/// Manage's last configuration said it answers `nest/build-work`.
static BUILD_WORK_PROBE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// How often an idle Nest asks Manage whether a build job waits for it. A
/// job Manage queues right after a sync no longer waits for the next one.
const BUILD_WORK_PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Wakes the sync loop: a build ended, so Manage hears of it at once.
static SYNC_NOW: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// The appliance update attempt the last configuration handed over. A probe
/// that names another one syncs at once (`new_build_work`).
static KNOWN_APPLIANCE_UPDATE: std::sync::Mutex<Option<Uuid>> = std::sync::Mutex::new(None);

/// Sync with Manage now instead of at the next interval. A request while a
/// sync runs makes the next one start right after it.
pub fn request_sync() {
    SYNC_NOW.notify_one();
}

pub fn sync_health() -> SyncHealth {
    SYNC_HEALTH
        .lock()
        .map(|health| health.clone())
        .unwrap_or_default()
}

fn record_sync_cycle(succeeded: bool) {
    let subsystem = CYCLE_FAILURE.lock().ok().and_then(|mut first| first.take());
    if let Ok(mut health) = SYNC_HEALTH.lock() {
        if succeeded {
            health.last_success_at = Some(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
            health.consecutive_failures = 0;
            health.failing_subsystem = None;
        } else {
            health.consecutive_failures = health.consecutive_failures.saturating_add(1);
            health.failing_subsystem = subsystem.or(Some("managed sync"));
        }
    }
}

/// Start the reports to Manage. They list the detected commits, so they
/// start only after the ready commits of older Nests were taken over.
pub fn spawn(state: AppState, _: crate::software_updates::OlderNestsCommitsTakenOver) {
    tokio::spawn(async move {
        let mut consecutive_failures: u32 = 0;
        loop {
            let outcome = sync_once_with_outcome(&state).await;
            record_sync_cycle(outcome.is_ok());
            // Only after a sync that took every listed job: a job Manage
            // names is then one that was queued since.
            let probe =
                outcome.is_ok() && BUILD_WORK_PROBE.load(std::sync::atomic::Ordering::Relaxed);
            let interval = match outcome {
                Ok(report) => {
                    consecutive_failures = 0;
                    let normal_interval =
                        managed_sync_interval_seconds(&state.config.manage, report.outcome);
                    match db::active_build_job_count(&state.db).await {
                        Ok(active_builds) => {
                            active_managed_sync_interval_seconds(normal_interval, active_builds > 0)
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to inspect active Nest builds for managed sync cadence");
                            normal_interval
                        }
                    }
                }
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let interval =
                        failed_sync_interval_seconds(&state.config.manage, consecutive_failures);
                    warn!(
                        error = %safe_error(&err),
                        consecutive_failures,
                        retry_in_seconds = interval,
                        "managed sync failed"
                    );
                    interval
                }
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(interval);
            wait_for_next_sync(deadline, probe, &SYNC_NOW, || new_build_work(&state)).await;
        }
    });
}

/// Waits until `deadline`, until `wake` (`request_sync`), or, with `probe`,
/// until Manage names a queued build job this Nest does not have, asking
/// every `BUILD_WORK_PROBE_INTERVAL`.
async fn wait_for_next_sync<F, Fut>(
    deadline: tokio::time::Instant,
    probe: bool,
    wake: &tokio::sync::Notify,
    mut new_work: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    loop {
        let next = if probe {
            (tokio::time::Instant::now() + BUILD_WORK_PROBE_INTERVAL).min(deadline)
        } else {
            deadline
        };
        tokio::select! {
            () = wake.notified() => return,
            () = tokio::time::sleep_until(next) => {}
        }
        if tokio::time::Instant::now() >= deadline || new_work().await {
            return;
        }
    }
}

/// Whether Manage names a queued build job this Nest does not have yet, or
/// an appliance update its last configuration did not hand over. An
/// unanswered question is no work: the regular sync still comes.
async fn new_build_work(state: &AppState) -> bool {
    // A question that hangs never holds back the regular sync for long.
    let work = match tokio::time::timeout(BUILD_WORK_PROBE_INTERVAL, probe_build_work(state)).await
    {
        Ok(Ok(work)) => work,
        Ok(Err(error)) => {
            debug!(error = %safe_error(&error), "could not ask Tiaris for queued build work");
            return false;
        }
        Err(_) => return false,
    };
    if new_appliance_update(work.appliance_update_attempt_id) {
        return true;
    }
    match db::has_unknown_managed_build_job(&state.db, &work.queued_build_job_ids).await {
        Ok(unknown) => unknown,
        Err(error) => {
            warn!(error = %error, "could not compare queued build work with this Nest's builds");
            false
        }
    }
}

/// Whether the probe names an appliance update the last configuration did
/// not hand over (a Manage before 0.2.183's names none).
fn new_appliance_update(named: Option<Uuid>) -> bool {
    named.is_some()
        && named
            != *KNOWN_APPLIANCE_UPDATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, Deserialize)]
struct BuildWorkResponse {
    queued_build_job_ids: Vec<String>,
    /// The appliance update attempt Manage's configuration hands over.
    #[serde(default)]
    appliance_update_attempt_id: Option<Uuid>,
}

async fn probe_build_work(state: &AppState) -> Result<BuildWorkResponse> {
    let managed = load_managed_identity_from_config(&state.config)?;
    let device_id = managed_device_id(&managed)?;
    let path = format!("/v1/agent/devices/{device_id}/nest/build-work");
    let response = signed_request(state, &managed, Method::GET, &path, Vec::new())
        .await?
        .send()
        .await
        .context("ask for queued build work request failed")?;
    let work: BuildWorkResponse = parse_success_json(response, "ask for queued build work").await?;
    if work.queued_build_job_ids.len() > MAX_MANAGED_BUILD_JOBS {
        bail!("Tiaris named more than {MAX_MANAGED_BUILD_JOBS} queued build jobs");
    }
    Ok(work)
}

pub async fn sync_once(state: &AppState) -> Result<SyncOnceReport> {
    sync_once_with_outcome(state).await
}

async fn sync_once_with_outcome(state: &AppState) -> Result<SyncOnceReport> {
    ensure_manage_enabled(state)?;
    let _state_lock = acquire_managed_state_lock(&state.config)?;
    let mut managed = load_managed_state(state)?;
    require_activated_identity(&managed)?;

    let mut first_failure = None;
    if let Err(error) = sync_boot_foundation(state, &mut managed).await {
        retain_sync_failure(&mut first_failure, "boot configuration and report", error);
    }
    let nest_report = match sync_nest_foundation(state, &mut managed).await {
        Ok(report) => Some(report),
        Err(error) => {
            retain_sync_failure(&mut first_failure, "Nest configuration and report", error);
            None
        }
    };
    if let Err(error) = save_managed_state_async(state, &managed).await {
        retain_sync_failure(&mut first_failure, "managed state persistence", error);
    }
    if let Some(error) = first_failure {
        return Err(error);
    }
    Ok(SyncOnceReport::synced(
        nest_report.expect("successful Nest sync returns its report receipt"),
    ))
}

async fn sync_boot_foundation(state: &AppState, managed: &mut ManagedState) -> Result<()> {
    let mut first_failure = None;
    match has_unreported_known_profile_events(&state.db, managed.last_reported_event_id).await {
        Ok(true) => match report_boot_state(state, managed).await {
            Ok(()) => {
                if let Err(error) = save_managed_state_async(state, managed).await {
                    retain_sync_failure(&mut first_failure, "boot event cursor save", error);
                }
            }
            Err(error) => retain_sync_failure(&mut first_failure, "boot event pre-report", error),
        },
        Ok(false) => {}
        Err(error) => retain_sync_failure(&mut first_failure, "boot event discovery", error),
    }
    {
        let mut newest = BOOT_CONFIG_SYNC.lock().await;
        let started = Instant::now();
        match fetch_boot_config(state, managed).await {
            Ok(config) => match apply_boot_config(state, &config).await {
                Ok(()) => *newest = Some(started),
                Err(error) => {
                    retain_sync_failure(&mut first_failure, "boot desired configuration", error)
                }
            },
            Err(error) => {
                // A retired Nest is refused, so no document can withdraw its
                // network starts: the refusal itself does.
                if crate::console_status::current_retirement().is_some() {
                    if let Err(error) = crate::assist_turn::withdraw(&state.config.paths.data_dir) {
                        warn!(error = %safe_error(&error), "could not withdraw TURN from a retired Nest");
                    }
                    if let Err(error) = crate::pxe_discovery::withdraw_async(state).await {
                        warn!(error = %safe_error(&error), "could not withdraw PXE discovery of a retired Nest");
                    }
                }
                retain_sync_failure(
                    &mut first_failure,
                    "boot desired configuration fetch",
                    error,
                )
            }
        }
    }
    match report_boot_state(state, managed).await {
        Ok(()) => {
            if let Err(error) = save_managed_state_async(state, managed).await {
                retain_sync_failure(&mut first_failure, "boot event cursor save", error);
            }
        }
        Err(error) => retain_sync_failure(&mut first_failure, "boot state report", error),
    }
    first_failure.map_or(Ok(()), Err)
}

/// One fetch-and-apply of Manage's boot configuration at a time, so an older
/// answer never replaces a newer one. Holds when the newest applied answer
/// was asked for.
static BOOT_CONFIG_SYNC: tokio::sync::Mutex<Option<Instant>> = tokio::sync::Mutex::const_new(None);
const BOOT_CONFIG_REFRESH_WAIT: Duration = Duration::from_secs(5);

/// Bring Manage's boot configuration up to date now, for a network boot that
/// is about to be answered from the list of installed computers. A computer
/// that just finished installing restarts within seconds, sooner than the
/// regular sync. Returns whether the configuration is at least as new as
/// this call; a network boot waits at most a few seconds for it.
pub async fn refresh_boot_config(state: &AppState) -> bool {
    if ensure_manage_enabled(state).is_err() {
        return false;
    }
    let asked = Instant::now();
    let deadline = asked + BOOT_CONFIG_REFRESH_WAIT;
    let state = state.clone();
    // Run the lock-guarded fetch and blocking state writes in a spawned task so
    // dropping the HTTP request future (client disconnect or caller timeout)
    // cannot release `BOOT_CONFIG_SYNC` while `boot_machines` or
    // `pxe_discovery` is still writing.
    let handle = tokio::spawn(async move {
        let lock_wait = deadline.saturating_duration_since(Instant::now());
        let Ok(mut newest) = tokio::time::timeout(lock_wait, BOOT_CONFIG_SYNC.lock()).await else {
            return false;
        };
        // Another boot, or the regular sync, asked after this one arrived.
        if newest.is_some_and(|started| started >= asked) {
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let Ok(managed) = load_managed_identity_from_config(&state.config) else {
            return false;
        };
        if require_activated_identity(&managed).is_err() {
            return false;
        }
        let started = Instant::now();
        let config = match tokio::time::timeout(remaining, fetch_boot_config(&state, &managed))
            .await
        {
            Ok(Ok(config)) => config,
            Ok(Err(error)) => {
                debug!(error = %safe_error(&error), "could not refresh the boot configuration for a network boot");
                return false;
            }
            Err(_) => return false,
        };
        match apply_boot_config(&state, &config).await {
            Ok(()) => {
                *newest = Some(started);
                true
            }
            Err(error) => {
                warn!(error = %safe_error(&error), "could not apply the boot configuration refreshed for a network boot");
                false
            }
        }
    });
    tokio::time::timeout(BOOT_CONFIG_REFRESH_WAIT, handle)
        .await
        .ok()
        .and_then(|joined| joined.ok())
        .unwrap_or(false)
}

fn retain_sync_failure(
    first_failure: &mut Option<anyhow::Error>,
    subsystem: &'static str,
    error: anyhow::Error,
) {
    warn!(
        subsystem,
        error = %safe_error(&error),
        "managed subsystem sync failed; continuing independent reconciliation"
    );
    if first_failure.is_none() {
        if let Ok(mut first) = CYCLE_FAILURE.lock() {
            first.get_or_insert(subsystem);
        }
        *first_failure = Some(error.context(format!("{subsystem} failed")));
    }
}

#[derive(Debug, FromRow)]
struct ManagedBootClientReportRow {
    mac: String,
    hostname: Option<String>,
    serial_number: Option<String>,
    last_seen_at: Option<String>,
    notes: String,
    tags: String,
}

/// Read the inventory payload from the same committed local rows that serve
/// PXE. Desired configuration remains authoritative for profile assignments.
async fn current_boot_client_reports(pool: &SqlitePool) -> Result<Vec<BootAgentClientReport>> {
    let rows = sqlx::query_as::<_, ManagedBootClientReportRow>(
        r#"SELECT client.mac, client.hostname, client.serial_number,
                  client.last_seen_at, client.notes, client.tags
           FROM devices client
           ORDER BY CASE WHEN client.one_time_profile_id IS NOT NULL THEN 0 ELSE 1 END,
                    COALESCE(client.last_seen_at, client.created_at) DESC,
                    client.mac ASC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| BootAgentClientReport {
            mac: row.mac,
            hostname: row.hostname,
            serial_number: row.serial_number,
            last_seen_at: row.last_seen_at,
            notes: row.notes,
            tags: clean_tags(serde_json::from_str(&row.tags).unwrap_or_default()),
        })
        .collect())
}

fn require_activated_identity(managed: &ManagedState) -> Result<()> {
    managed_device_id(managed).context(
        "Nest has no V2-activated appliance identity; reinstall from personalized media",
    )?;
    signing_key(managed).context("Nest V2 appliance signing identity is incomplete")?;
    Ok(())
}

async fn fetch_boot_config(
    state: &AppState,
    managed: &ManagedState,
) -> Result<AgentBootConfigResponse> {
    fetch_boot_config_for_config(&state.config, managed).await
}

async fn fetch_boot_config_for_config(
    config: &AppConfig,
    managed: &ManagedState,
) -> Result<AgentBootConfigResponse> {
    let device_id = managed_device_id(managed)?;
    let path = format!("/v1/agent/devices/{device_id}/boot/config");
    let response = signed_request_for_config(config, managed, Method::GET, &path, Vec::new())
        .await?
        .send()
        .await
        .context("fetch managed boot config request failed")?;
    let config: AgentBootConfigResponse =
        parse_success_json(response, "fetch managed boot config").await?;
    validate_component_compatibility(config.compatibility.as_ref())?;
    if config
        .pxe_discovery
        .as_ref()
        .is_some_and(|pxe| pxe.server_device_id != device_id)
    {
        bail!("PXE discovery inventory belongs to another appliance");
    }
    Ok(config)
}

async fn report_boot_state(state: &AppState, managed: &mut ManagedState) -> Result<()> {
    let clients = current_boot_client_reports(&state.db).await?;
    let profile_count = db::list_profiles(&state.db).await?.len();
    let events = list_events_after(
        &state.db,
        managed.last_reported_event_id.unwrap_or(0),
        MAX_REPORT_EVENTS,
    )
    .await?;
    let runtime = state.runtime_settings();
    let reliability_state = load_reliability_state();
    let reliability_degraded = reliability_state
        .as_ref()
        .and_then(|state| state.get("status"))
        .and_then(Value::as_str)
        .is_some_and(|status| status != "healthy");
    let reported_status = if reliability_degraded {
        "warning"
    } else {
        "online"
    };
    let reported_state = boot_report_state(profile_count, clients.len(), reliability_state);
    let body = BootAgentReportRequest {
        protocol_version: TIARIS_COMPONENT_PROTOCOL_VERSION,
        settings: BootAgentSettingsReport {
            public_base_url: runtime.public_base_url,
            listen_addr: state.config.server.listen_addr.clone(),
            tftp_root: state.config.paths.tftp_dir.display().to_string(),
            http_root: state.config.paths.boot_assets_dir.display().to_string(),
            bootloader_filename: runtime.bootloader_filename,
            menu_timeout_ms: runtime.menu_timeout_ms,
            version: env!("CARGO_PKG_VERSION").to_string(),
            status: reported_status.to_string(),
            state: reported_state,
        },
        clients: clients.into_iter().take(MAX_REPORT_CLIENTS).collect(),
        events: events
            .into_iter()
            .map(|event| BootAgentEventReport {
                source_event_id: event.id,
                mac: event.mac,
                serial_number: event.serial_number,
                ip_address: event.ip_address,
                user_agent: event.user_agent,
                selected_profile_id: optional_report_uuid(event.selected_profile_id),
                selected_profile_name: event.selected_profile_name,
                known_client: event.known_device != 0,
                created_at: event.created_at,
            })
            .collect(),
    };
    let (body, body_bytes) = fit_boot_report_body(body, MAX_BOOT_REPORT_BODY_BYTES)?;
    let max_event_id = body.events.iter().map(|event| event.source_event_id).max();
    let device_id = managed_device_id(managed)?;
    let path = format!("/v1/agent/devices/{device_id}/boot/report");
    let response = signed_request(state, managed, Method::POST, &path, body_bytes)
        .await?
        .header(CONTENT_TYPE, "application/json")
        .send()
        .await
        .context("report managed boot state request failed")?;
    parse_success_json::<Value>(response, "report managed boot state").await?;
    if let Some(max_event_id) = max_event_id {
        managed.last_reported_event_id = Some(max_event_id);
    }
    Ok(())
}

async fn sync_nest_foundation(
    state: &AppState,
    managed: &mut ManagedState,
) -> Result<NestReportReceipt> {
    let mut first_failure = None;
    let peer = match fetch_nest_config(state, managed).await {
        Ok(desired) => {
            BUILD_WORK_PROBE.store(
                desired.build_work_probe_supported,
                std::sync::atomic::Ordering::Relaxed,
            );
            let peer = PeerContract {
                supports_scheduling: desired.update_schedule_supported,
                accepts_uploads: desired.software_cache_upload_supported,
                accepts_usb_installer: false,
                accepts_when_idle: desired.update_when_idle_supported,
                accepts_site_check: desired.site_check_supported,
                accepts_assist_turn: desired.assist_turn_supported,
                accepts_network_reconfigure: desired.network_reconfigure_supported,
                accepts_boot_machine_identity: desired.boot_machine_identity_supported,
                accepts_update_replace: desired.appliance_update_replace_supported,
                accepts_compact_report: desired.compact_report_supported,
                runtime_epoch: desired
                    .compatibility
                    .as_ref()
                    .and_then(|contract| contract.workstation_runtime_epoch)
                    .is_some(),
                report_protocol: negotiated_report_protocol(desired.compatibility.as_ref()),
            };
            let now = Utc::now().timestamp();
            let contract_changed = managed.last_peer_contract != Some(peer);
            let refresh_due = managed
                .last_peer_contract_at
                .is_none_or(|at| now < at || now - at >= PEER_CONTRACT_REFRESH_INTERVAL_SECONDS);
            if contract_changed || refresh_due {
                managed.last_peer_contract = Some(peer);
                managed.last_peer_contract_at = Some(now);
            }
            apply_nest_desired(state, managed, desired, &mut first_failure).await;
            peer
        }
        Err(error) => {
            retain_sync_failure(
                &mut first_failure,
                "Nest desired configuration fetch",
                error,
            );
            peer_contract_after_failed_fetch(
                managed.last_peer_contract,
                managed.last_peer_contract_at,
                Utc::now().timestamp(),
            )
        }
    };
    let report = match report_nest_state(
        state,
        managed,
        peer.runtime_epoch,
        peer.supports_scheduling,
        PeerReportSupport {
            uploads: peer.accepts_uploads,
            when_idle: peer.accepts_when_idle,
            site_check: peer.accepts_site_check,
            assist_turn: peer.accepts_assist_turn && crate::assist_turn::shipped(),
            network_reconfigure: peer.accepts_network_reconfigure
                && crate::network_reconfigure::shipped(),
            boot_machine_identity: peer.accepts_boot_machine_identity,
            update_replace: peer.accepts_update_replace,
            compact: peer.accepts_compact_report,
        },
        peer.report_protocol,
    )
    .await
    {
        Ok(report) => Some(report),
        Err(error) => {
            retain_sync_failure(&mut first_failure, "Nest state report", error);
            None
        }
    };
    if let Some(error) = first_failure {
        return Err(error);
    }
    Ok(report.expect("successful Nest report returns its receipt"))
}

/// The contract a report uses when this round's configuration fetch failed: the last one Manage confirmed within
/// PEER_CONTRACT_MAX_AGE_SECONDS, or the most conservative one when it never answered or answered too long ago.
fn peer_contract_after_failed_fetch(
    last: Option<PeerContract>,
    confirmed_at: Option<i64>,
    now: i64,
) -> PeerContract {
    let fresh =
        confirmed_at.is_some_and(|at| at <= now && now - at <= PEER_CONTRACT_MAX_AGE_SECONDS);
    last.filter(|_| fresh).unwrap_or(PeerContract {
        supports_scheduling: false,
        accepts_uploads: false,
        accepts_usb_installer: false,
        accepts_when_idle: false,
        accepts_site_check: false,
        accepts_assist_turn: false,
        accepts_network_reconfigure: false,
        accepts_boot_machine_identity: false,
        accepts_update_replace: false,
        accepts_compact_report: false,
        runtime_epoch: false,
        report_protocol: TIARIS_COMPONENT_PROTOCOL_VERSION,
    })
}

async fn store_update_schedule_async(policy: Option<Value>, supported: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || store_update_schedule(policy, supported))
        .await
        .context("join appliance update schedule write")?
}

fn store_update_schedule(policy: Option<Value>, supported: bool) -> Result<()> {
    if crate::appliance::nixos::is_nixos() {
        crate::appliance::schedule::store(
            policy.map(serde_json::from_value).transpose()?,
            supported,
        )
    } else {
        if policy.is_some() {
            bail!("appliance update policy requires NixOS Nest");
        }
        Ok(())
    }
}

async fn apply_nest_desired(
    state: &AppState,
    managed: &ManagedState,
    desired: AgentNestConfigResponse,
    first_failure: &mut Option<anyhow::Error>,
) {
    // Its own lane: unusable access only costs this Nest the software cache.
    let software_cache = desired
        .software_cache
        .clone()
        .map(serde_json::from_value::<crate::software_cache::ManagedSoftwareCacheAccess>)
        .transpose()
        .map_err(anyhow::Error::from)
        .and_then(|access| {
            crate::software_cache::apply(&state.config.paths.data_dir, access.as_ref())
        });
    if let Err(error) = software_cache {
        retain_sync_failure(first_failure, "software cache access", error);
    }
    // Its own lane: unusable upload access only stops off-site uploads.
    let upload = desired
        .software_cache
        .as_ref()
        .and_then(|access| access.get("upload"))
        .filter(|_| desired.software_cache_upload_supported);
    if let Err(error) = crate::software_cache_upload::apply(state, upload).await {
        retain_sync_failure(first_failure, "software cache upload access", error);
    }
    // Its own lane: unusable site check targets only stop "Check again".
    if let Err(error) = crate::site_check::apply_managed(
        &state.config.paths.data_dir,
        desired
            .site_check
            .as_ref()
            .filter(|_| desired.site_check_supported),
    )
    .await
    {
        retain_sync_failure(first_failure, "site check settings", error);
    }
    if crate::assist_turn::shipped() {
        let desired = desired
            .assist_turn
            .filter(|_| desired.assist_turn_supported);
        if let Err(error) = crate::assist_turn::apply(&state.config.paths.data_dir, desired) {
            retain_sync_failure(first_failure, "managed TURN configuration", error);
        }
    }
    if crate::network_reconfigure::shipped() {
        let desired = desired
            .network_reconfigure
            .filter(|_| desired.network_reconfigure_supported);
        if let Err(error) = crate::network_reconfigure::apply(&state.config.paths.data_dir, desired)
        {
            retain_sync_failure(first_failure, "signed network reconfiguration", error);
        }
    }
    // Its own lane: an unusable channel or request only stops update checks.
    if let Err(error) = crate::software_updates::apply_managed(
        &state.config.paths.data_dir,
        desired.software_update_channel.as_ref(),
        desired.software_update_check_requested_at.as_ref(),
    )
    .await
    {
        retain_sync_failure(first_failure, "software update check settings", error);
    }
    if let Some(workstation_netboot) = desired.workstation_netboot {
        match crate::netboot::decode_desired(workstation_netboot.clone()) {
            Ok(workstation_netboot) => {
                if !crate::netboot::queue_reconcile_desired(state, workstation_netboot) {
                    debug!(
                        "coalesced the latest workstation runtime desired state behind the in-flight reconciliation"
                    );
                }
            }
            Err(error) => {
                warn!(
                    failure_kind = crate::netboot::safe_failure_kind(&error),
                    safe_detail = %crate::netboot::safe_failure_message(&error),
                    "isolated an unusable workstation netboot desired state"
                );
                if !crate::netboot::queue_desired_decode_failure(state, workstation_netboot, &error)
                {
                    debug!(
                        "coalesced workstation runtime decoding failure behind the in-flight reconciliation"
                    );
                }
            }
        }
    }

    if let Err(error) =
        store_update_schedule_async(desired.update_schedule, desired.update_schedule_supported)
            .await
    {
        retain_sync_failure(first_failure, "appliance update schedule", error);
    }
    *KNOWN_APPLIANCE_UPDATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = desired
        .appliance_update
        .as_ref()
        .map(|update| update.attempt_id);
    if let Some(update) = desired.appliance_update {
        // Queued first: the update waits for it before the restart.
        if let Some(prepare) = desired.workstation_netboot_prepare {
            let crate::appliance::release_v3::ReleaseDescriptor::Nixos(release) = &update.release;
            crate::netboot::prepare::queue(state, prepare, &release.release_id);
        }
        if !crate::appliance::nixos::queue(update) {
            debug!("coalesced the latest appliance update behind the in-flight download");
        }
    } else if let Err(error) = crate::appliance::nixos::discard_abandoned_partials() {
        debug!(error = %error, "could not remove abandoned appliance update downloads");
    }

    let build_count_valid = desired.build_jobs.len() <= MAX_MANAGED_BUILD_JOBS;
    if !build_count_valid {
        retain_sync_failure(
            first_failure,
            "managed build desired state",
            anyhow!("managed nest config returned more than {MAX_MANAGED_BUILD_JOBS} build jobs"),
        );
    }
    let mut build_snapshot_applied = build_count_valid;
    let mut retained_job_ids = Vec::with_capacity(desired.build_jobs.len());
    if build_count_valid {
        for job in desired.build_jobs {
            retained_job_ids.push(job.id.clone());
            if let Err(error) = ensure_managed_build_wallpaper(state, managed, &job).await {
                build_snapshot_applied = false;
                retain_sync_failure(
                    first_failure,
                    "managed Blueprint wallpaper download",
                    error.context(format!("prepare managed build job {} wallpaper", job.id)),
                );
                continue;
            }
            let sync = db::upsert_managed_build_job(
                &state.db,
                &job.id,
                &job.requested_artifact_type,
                job.build_spec,
                job.target.as_deref(),
                job.system.as_deref(),
                &job.input_revision,
                &job.input_config_hash,
                job.cache_metadata,
            )
            .await;
            match sync {
                Ok(stored) => {
                    if stored.status == "queued" {
                        crate::build::wake_workers();
                    }
                    if let Err(error) = crate::software_updates::findings::record_hint(
                        &state.config.paths.data_dir,
                        &job.id,
                        job.software_update.as_ref(),
                    )
                    .await
                    {
                        warn!(job_id = %job.id, error = %error,
                            "could not record the release of a software update candidate");
                    }
                }
                Err(AppError::Validation(reason)) => {
                    warn!(
                        job_id = %job.id,
                        %reason,
                        "rejecting managed build job; reporting it to Tiaris as failed"
                    );
                    if let Err(error) = db::record_rejected_managed_build_job(
                        &state.db,
                        &job.id,
                        &job.requested_artifact_type,
                        job.target.as_deref(),
                        job.system.as_deref(),
                        &job.input_revision,
                        &job.input_config_hash,
                        &reason,
                    )
                    .await
                    {
                        build_snapshot_applied = false;
                        retain_sync_failure(
                            first_failure,
                            "rejected managed build persistence",
                            anyhow::Error::new(error),
                        );
                    }
                }
                Err(error) => {
                    build_snapshot_applied = false;
                    retain_sync_failure(
                        first_failure,
                        "managed build desired state",
                        anyhow::Error::new(error)
                            .context(format!("sync managed build job {}", job.id)),
                    );
                }
            }
        }
    }
    if desired.build_jobs_complete && build_snapshot_applied {
        if let Err(error) = db::cancel_absent_managed_build_jobs(&state.db, &retained_job_ids).await
        {
            retain_sync_failure(
                first_failure,
                "managed build snapshot cancellation",
                error.into(),
            );
        }
    }
    if let Err(error) =
        db::cancel_managed_build_jobs(&state.db, &desired.deleted_build_job_ids).await
    {
        retain_sync_failure(first_failure, "managed build deletion", error.into());
    }

    let deletion_keys = desired
        .deleted_cache_artifacts
        .into_iter()
        .map(|artifact| (artifact.artifact_type, artifact.hash))
        .collect::<Vec<_>>();
    if let Err(error) =
        crate::cache::remove_artifacts_by_key(&state.db, &state.config, &deletion_keys).await
    {
        retain_sync_failure(first_failure, "managed cache deletion", error);
    }
    let protected_keys = desired
        .protected_cache_artifacts
        .into_iter()
        .map(|artifact| (artifact.artifact_type, artifact.hash))
        .collect::<Vec<_>>();
    let protections_applied = match db::replace_managed_cache_protections(
        &state.db,
        &protected_keys,
        desired.protected_cache_artifacts_complete,
    )
    .await
    {
        Ok(()) => true,
        Err(error) => {
            retain_sync_failure(first_failure, "managed cache protections", error.into());
            false
        }
    };
    if protections_applied {
        match crate::cache::try_enforce_retention(&state.db, &state.config).await {
            Ok(true) => {}
            Ok(false) => {
                debug!("cache mutation is active; deferring retention until the next managed sync")
            }
            Err(error) => retain_sync_failure(first_failure, "managed cache retention", error),
        }
    }
}

async fn fetch_nest_config(
    state: &AppState,
    managed: &ManagedState,
) -> Result<AgentNestConfigResponse> {
    let device_id = managed_device_id(managed)?;
    let path = format!("/v1/agent/devices/{device_id}/nest/config");
    let response = signed_request(state, managed, Method::GET, &path, Vec::new())
        .await?
        .send()
        .await
        .context("fetch managed nest config request failed")?;
    let config: AgentNestConfigResponse =
        parse_success_json(response, "fetch managed nest config").await?;
    validate_component_compatibility(config.compatibility.as_ref())?;
    Ok(config)
}

async fn report_nest_state(
    state: &AppState,
    managed: &mut ManagedState,
    peer_supports_runtime_fencing: bool,
    peer_supports_scheduling: bool,
    peer_support: PeerReportSupport,
    report_protocol: u32,
) -> Result<NestReportReceipt> {
    let peer_accepts_uploads = peer_support.uploads;
    if !peer_support.compact {
        compact_report::forget(managed);
    }
    let (build_jobs, build_listing_valid) = match db::list_build_jobs_report_page(
        &state.db,
        managed.nest_active_report_cursor,
        managed.nest_rejection_report_cursor,
        managed.nest_terminal_report_cursor,
        managed.nest_report_rotation_round,
        &compact_report::settled_build_jobs(),
        MAX_REPORT_BUILD_JOBS,
        MAX_NEST_REPORT_BODY_BYTES,
    )
    .await
    {
        Ok(jobs) => (jobs, true),
        Err(_) => {
            warn!(
                error_code = "build_report_storage_unavailable",
                "could not read build reports; continuing independent Nest report lanes"
            );
            (Vec::new(), false)
        }
    };
    let cache_scrub_valid = match crate::cache::try_scrub_cache_artifacts(
        &state.db,
        &state.config,
        8,
    )
    .await
    {
        Ok(Some(_)) => true,
        Ok(None) => {
            debug!(
                "cache mutation is active; deferring integrity scrub until the next managed sync"
            );
            true
        }
        Err(err) => {
            warn!(error = %err, "Nest cache integrity scrub failed");
            false
        }
    };
    let (cache_inventory_instance_id, cache_inventory_generation, cache_inventory_valid) =
        match db::cache_inventory_snapshot(&state.db).await {
            Ok((inventory, members)) => {
                let generation = compact_report::content_generation(
                    managed,
                    &inventory.instance_id,
                    inventory.generation,
                    members,
                );
                (inventory.instance_id, generation, true)
            }
            Err(_) => {
                warn!(
                    error_code = "cache_inventory_report_storage_unavailable",
                    "could not read cache inventory generation; isolating the cache lane"
                );
                (String::new(), 0, false)
            }
        };
    // Manage holds exactly this inventory: the cache lane goes empty.
    let compact_refresh = peer_support.compact
        && cache_inventory_valid
        && compact_report::inventory_acknowledged(managed);
    let cache_report_cursor = nest_cache_report_cursor(
        managed,
        &cache_inventory_instance_id,
        cache_inventory_generation,
        cache_inventory_valid,
    );
    let acknowledged_artifacts =
        compact_report::acknowledged_members(managed, &cache_inventory_instance_id);
    let (cache_artifacts, cache_listing_complete, cache_listing_valid) = if compact_refresh {
        (Vec::new(), false, true)
    } else {
        match db::list_cache_artifacts_report_page(
            &state.db,
            cache_report_cursor,
            &acknowledged_artifacts,
            MAX_REPORT_CACHE_ARTIFACTS,
            MAX_NEST_REPORT_BODY_BYTES,
        )
        .await
        {
            Ok((artifacts, complete)) => (artifacts, complete, true),
            Err(_) => {
                warn!(
                    error_code = "cache_artifact_report_storage_unavailable",
                    "could not read cache artifact reports; sending a non-authoritative cache lane"
                );
                (Vec::new(), false, false)
            }
        }
    };
    let cache_inventory_generation = cache_inventory_generation_for_peer(
        cache_inventory_generation,
        cache_listing_valid,
        cache_inventory_valid,
        peer_supports_runtime_fencing,
    );
    let cache_artifacts_complete =
        cache_listing_complete && cache_inventory_valid && cache_scrub_valid;
    let local_cache_build_state_valid =
        build_listing_valid && cache_scrub_valid && cache_listing_valid && cache_inventory_valid;
    let (cache_egress, persisted) = state
        .cache_egress
        .persisted_snapshot(&state.config.paths.data_dir);
    if let Err(error) = persisted {
        warn!(
            error = %format!("{error:#}"),
            "could not persist cache egress totals; they restart from the last record"
        );
    }
    let cache = cache_status_for_local_state(
        crate::cache::status_report(&state.config, &state.db, cache_egress).await,
        local_cache_build_state_valid,
    );
    let workstation_netboot = match crate::netboot::report(state).await {
        Ok(report) => Some(runtime_report_for_peer(
            report,
            peer_supports_runtime_fencing,
        )),
        Err(error) => {
            warn!(
                error_code = crate::netboot::ERROR_RUNTIME_REPORT_STORAGE_UNAVAILABLE,
                safe_detail = %crate::netboot::safe_failure_message(&error),
                "workstation runtime report generation failed; sending null without blocking the Nest report"
            );
            None
        }
    };
    let (appliance, appliance_report_error) = match crate::appliance::report(state).await {
        Ok(report) => (report, None),
        Err(error) => {
            warn!(
                error = %safe_error(&error),
                "appliance report generation failed; sending null without blocking independent Nest state"
            );
            (None, Some("local_state_unavailable"))
        }
    };
    let report_priority = NestReportPriority::from_round(managed.nest_report_rotation_round);
    let build_jobs = select_build_job_reports(
        build_jobs
            .into_iter()
            .map(NestBuildJobReport::from)
            // Tiaris cannot correlate local-only jobs and deliberately ignores
            // them. Do not let them consume the managed evidence budget.
            .filter(|job| job.managed_job_id.is_some())
            .collect(),
        managed.nest_active_report_cursor,
        managed.nest_rejection_report_cursor,
        managed.nest_terminal_report_cursor,
        MAX_REPORT_BUILD_JOBS,
        report_priority,
    )?;
    let acknowledged_artifacts: BTreeSet<(i64, &str)> = acknowledged_artifacts
        .iter()
        .map(|(id, updated_at)| (*id, updated_at.as_str()))
        .collect();
    let cache_artifacts = rotate_report_items_after_cursor(
        cache_artifacts
            .into_iter()
            .map(|artifact| {
                let acknowledged =
                    acknowledged_artifacts.contains(&(artifact.id, artifact.updated_at.as_str()));
                let mut report = NestCacheArtifactReport::from(artifact);
                report.acknowledged_closure_manifest_sha256 =
                    compact_report::compact_entry(&mut report.cache_metadata, acknowledged);
                report
            })
            .collect(),
        cache_report_cursor,
        |artifact| artifact.local_id,
    )
    .into_iter()
    .take(MAX_REPORT_CACHE_ARTIFACTS)
    .collect();
    let software_cache_uploads = if peer_accepts_uploads {
        crate::software_cache_upload::report(&state.config.paths.data_dir)
            .inspect_err(|error| {
                warn!(error = %error, "could not read software cache uploads");
            })
            .ok()
    } else {
        None
    };
    // A protocol-4 Tiaris keeps today's report: the release pins only.
    // Each list replaces Manage's previous one, so an unreadable store
    // omits the lane instead of sending an empty list.
    let (
        workstation_nixpkgs_commits,
        detected_nixpkgs_commits,
        software_update_checked_at,
        software_update_findings,
    ) = if report_protocol >= TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION {
        let detected = crate::software_updates::report(&state.db, &state.config.paths.data_dir)
            .await
            .inspect_err(|error| {
                warn!(error = %error, "could not read detected nixpkgs commits");
            })
            .ok();
        let checked_at = crate::software_updates::checked_at(&state.config.paths.data_dir)
            .await
            .ok()
            .flatten();
        let findings =
            crate::software_updates::findings::report(&state.db, &state.config.paths.data_dir)
                .await
                .inspect_err(|error| {
                    warn!(error = %error, "could not read software update findings");
                })
                .ok()
                .filter(|findings| !findings.is_empty());
        (
            crate::software_updates::workstation_nixpkgs_commits(state).await,
            detected,
            checked_at,
            findings,
        )
    } else {
        (
            crate::config::workstation_nixpkgs_commits(&state.config),
            None,
            None,
            None,
        )
    };
    let (software_update_findings, software_update_findings_sha256) =
        findings_ack::lane(software_update_findings);
    let body = NestAgentReportRequest {
        protocol_version: report_protocol,
        capabilities: nest_capabilities(peer_supports_scheduling, peer_support),
        cache,
        build_jobs,
        cache_artifacts,
        cache_inventory_instance_id,
        cache_inventory_generation,
        cache_artifacts_complete,
        disk: crate::disk::stats(&state.config.cache.root_dir).ok(),
        host: crate::host::sample().await,
        workstation_netboot,
        appliance,
        appliance_report_error,
        software_cache_uploads,
        workstation_nixpkgs_commits,
        detected_nixpkgs_commits,
        software_update_checked_at,
        software_update_findings,
        software_update_findings_sha256,
        assist_turn: peer_support.assist_turn.then(|| {
            crate::assist_turn::report(&state.config.paths.data_dir, state.config.public_base_url())
        }),
        network_reconfigure: peer_support
            .network_reconfigure
            .then(crate::network_reconfigure::report)
            .flatten(),
        site_check: peer_support
            .site_check
            .then(|| crate::site_check::report(&state.config.paths.data_dir))
            .flatten(),
    };
    let (body, body_bytes) =
        fit_nest_report_body(body, MAX_NEST_REPORT_BODY_BYTES, report_priority)?;
    let device_id = managed_device_id(managed)?;
    let path = format!("/v1/agent/devices/{device_id}/nest/report");
    let response = signed_request(state, managed, Method::POST, &path, body_bytes)
        .await?
        .header(CONTENT_TYPE, "application/json")
        .send()
        .await
        .context("report managed nest state request failed")?;
    let response =
        parse_success_json::<NestReportResponse>(response, "report managed nest state").await?;
    accept_nest_report_response(
        &response,
        managed,
        &body,
        peer_support.compact.then_some(compact_refresh),
    )?;
    let contact_device_id = managed_device_id(managed)?.to_string();
    let contact_fingerprint = managed
        .public_key_fingerprint
        .clone()
        .ok_or_else(|| anyhow!("managed fingerprint missing"))?;
    let contact_origin = state.config.manage.api_url.clone();
    tokio::task::spawn_blocking(move || {
        crate::appliance::nixos::record_manage_contact(
            &contact_device_id,
            &contact_fingerprint,
            &contact_origin,
        )
    })
    .await
    .context("join manage contact receipt write")??;
    crate::console_status::record_retirement(None);
    crate::console_status::notify_changed();
    Ok(NestReportReceipt)
}

/// `compact_refresh` is `Some` for a Manage that supports compact reports:
/// whether this report's cache lane was the empty refresh.
fn accept_nest_report_response(
    response: &NestReportResponse,
    managed: &mut ManagedState,
    body: &NestAgentReportRequest,
    compact_refresh: Option<bool>,
) -> Result<()> {
    validate_nest_report_status(response)?;
    // Overall status=ok means Tiaris committed every independently valid
    // lane, even when the isolated workstation runtime receipt below is a
    // rejection. Advance those accepted pages before surfacing the runtime
    // retry so a persistent runtime problem cannot pin build/cache prefixes.
    advance_nest_report_rotation(managed, body);
    if let Some(compact_refresh) = compact_refresh {
        compact_report::record(managed, body, compact_refresh, response);
    }
    findings_ack::record(
        body.software_update_findings.is_some(),
        body.software_update_findings_sha256.as_deref(),
        response
            .software_update_findings_acknowledged
            .as_ref()
            .and_then(Value::as_str),
    );
    log_nest_report_warnings(&response.warnings, managed);
    validate_workstation_netboot_report_receipt(response)
}

fn log_nest_report_warnings(warnings: &NestReportWarnings, managed: &mut ManagedState) -> bool {
    let fingerprint = nest_report_warning_fingerprint(warnings);
    if fingerprint.is_none() {
        managed.nest_report_warning_fingerprint = None;
        return false;
    }
    if managed.nest_report_warning_fingerprint == fingerprint {
        return false;
    }
    managed.nest_report_warning_fingerprint = fingerprint;
    if warnings.codes.is_empty() {
        return false;
    }
    let mut diagnostic_codes = warnings
        .codes
        .iter()
        .map(|code| code.as_str())
        .collect::<Vec<_>>();
    diagnostic_codes.sort_unstable();
    diagnostic_codes.dedup();
    warn!(
        warning_count = warnings.codes.len(),
        warning_receipts_truncated = warnings.truncated,
        diagnostic_codes = ?diagnostic_codes,
        "Tiaris isolated one or more invalid Nest report lanes; the accepted lanes remain healthy and rejected evidence will be reported again"
    );
    true
}

fn nest_report_warning_fingerprint(warnings: &NestReportWarnings) -> Option<String> {
    if warnings.codes.is_empty() {
        return None;
    }
    let mut codes = warnings
        .codes
        .iter()
        .map(|code| code.as_str())
        .collect::<Vec<_>>();
    codes.sort_unstable();
    codes.dedup();
    Some(format!("{}:{}", warnings.truncated, codes.join(",")))
}

#[cfg(test)]
fn validate_nest_report_response(response: &NestReportResponse) -> Result<()> {
    validate_nest_report_status(response)?;
    validate_workstation_netboot_report_receipt(response)
}

fn validate_nest_report_status(response: &NestReportResponse) -> Result<()> {
    if response.status != "ok" {
        bail!("Tiaris returned an invalid Nest report status");
    }
    Ok(())
}

fn validate_workstation_netboot_report_receipt(response: &NestReportResponse) -> Result<()> {
    let Some(receipt) = response.workstation_netboot.as_ref() else {
        // Older Tiaris releases predate isolated runtime receipts.
        return Ok(());
    };
    match (receipt.state, receipt.error_code) {
        (WorkstationNetbootReportReceiptState::Accepted, None) => Ok(()),
        (
            WorkstationNetbootReportReceiptState::Rejected
            | WorkstationNetbootReportReceiptState::Unavailable,
            Some(code),
        ) if code != WorkstationNetbootReportReceiptErrorCode::Unknown => Err(anyhow!(
            "Tiaris did not accept workstation runtime evidence ({})",
            code.as_str()
        )),
        _ => bail!("Tiaris returned an invalid workstation runtime report receipt"),
    }
}

fn runtime_report_for_peer(
    mut report: crate::netboot::WorkstationNetbootReport,
    peer_supports_runtime_fencing: bool,
) -> crate::netboot::WorkstationNetbootReport {
    if !peer_supports_runtime_fencing {
        report.compatibility_epoch = None;
        report.reconcile_generation = None;
        // The legacy nested DTO rejects unknown fields and its invariant also
        // rejects failure evidence on a ready runtime. Omit the additive
        // warning during a Tiaris-first rolling upgrade; new peers receive it.
        report.warning_kind = None;
        report.warning_message = None;
    }
    report
}

fn cache_inventory_generation_for_peer(
    generation: i64,
    cache_listing_valid: bool,
    cache_inventory_valid: bool,
    peer_supports_lane_isolation: bool,
) -> i64 {
    if peer_supports_lane_isolation && (!cache_listing_valid || !cache_inventory_valid) {
        // A negative generation is rejected by Tiaris's isolated cache lane.
        // This prevents a best-effort empty snapshot (or an independently
        // optimistic cache status report) from refreshing cache health when
        // Nest could not read its authoritative local inventory.
        -1
    } else {
        generation
    }
}

fn cache_status_for_local_state(
    mut report: crate::cache::CacheStatusReport,
    local_state_valid: bool,
) -> crate::cache::CacheStatusReport {
    if !local_state_valid {
        // `cache::status_report` deliberately stays best-effort and may mask
        // a local database read failure while collecting diagnostics. At the
        // managed report boundary, however, cache and build form one
        // capability and every peer already understands this error shape.
        // Preserve the cache trust identity and measurements while making the
        // unavailable local state explicit.
        report.status = "error".to_string();
        report.error = "local_state_unavailable".to_string();
    }
    report
}

fn rotate_report_items_after_cursor<T, F>(
    mut items: Vec<T>,
    cursor: Option<i64>,
    local_id: F,
) -> Vec<T>
where
    F: Fn(&T) -> i64,
{
    // Local ids are monotonic. Sorting here makes the cursor a durable
    // watermark even when the exact row was deleted between accepted pages:
    // older ids continue first, then the sequence wraps to newer rows.
    items.sort_by_key(|item| std::cmp::Reverse(local_id(item)));
    let Some(cursor) = cursor else {
        return items;
    };
    let split = items.partition_point(|item| local_id(item) >= cursor);
    if split < items.len() {
        items.rotate_left(split);
    }
    items
}

fn nest_cache_report_cursor(
    managed: &ManagedState,
    inventory_instance_id: &str,
    inventory_generation: i64,
    inventory_valid: bool,
) -> Option<i64> {
    (inventory_valid
        && managed.nest_cache_report_instance_id.as_deref() == Some(inventory_instance_id)
        && managed.nest_cache_report_generation == Some(inventory_generation))
    .then_some(managed.nest_cache_artifact_report_cursor)
    .flatten()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NestReportPriority {
    ActiveBuilds,
    TerminalBuilds,
    RejectedBuilds,
    CacheArtifacts,
}

impl NestReportPriority {
    fn from_round(round: u8) -> Self {
        match round % 4 {
            0 => Self::ActiveBuilds,
            1 => Self::TerminalBuilds,
            2 => Self::RejectedBuilds,
            _ => Self::CacheArtifacts,
        }
    }

    fn build_group_order(self) -> [usize; 3] {
        // active, rejected, ordinary terminal
        match self {
            Self::ActiveBuilds => [0, 1, 2],
            Self::TerminalBuilds => [2, 1, 0],
            Self::RejectedBuilds => [1, 0, 2],
            Self::CacheArtifacts => [0, 1, 2],
        }
    }
}

fn nest_build_job_is_terminal(job: &NestBuildJobReport) -> bool {
    matches!(job.status.as_str(), "succeeded" | "failed" | "cancelled")
}

fn select_build_job_reports(
    reports: Vec<NestBuildJobReport>,
    active_cursor: Option<i64>,
    rejection_cursor: Option<i64>,
    terminal_cursor: Option<i64>,
    max_reports: usize,
    priority: NestReportPriority,
) -> Result<Vec<NestBuildJobReport>> {
    let mut active = Vec::new();
    let mut rejected = Vec::new();
    let mut terminal = Vec::new();
    for report in reports {
        if !nest_build_job_is_terminal(&report) {
            active.push(report);
        } else if report.rejection_code.is_some() {
            rejected.push(report);
        } else {
            terminal.push(report);
        }
    }
    let active = rotate_report_items_after_cursor(active, active_cursor, |job| job.local_id);
    let rejected = rotate_report_items_after_cursor(rejected, rejection_cursor, |job| job.local_id);
    let terminal = rotate_report_items_after_cursor(terminal, terminal_cursor, |job| job.local_id);
    let lengths = [active.len(), rejected.len(), terminal.len()];
    let mut take = [0usize; 3];
    let mut selected = 0usize;
    while selected < max_reports {
        let mut progressed = false;
        for group in priority.build_group_order() {
            if selected == max_reports {
                break;
            }
            if take[group] < lengths[group] {
                take[group] += 1;
                selected += 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    let mut selected = Vec::with_capacity(selected);
    selected.extend(active.into_iter().take(take[0]));
    selected.extend(rejected.into_iter().take(take[1]));
    selected.extend(terminal.into_iter().take(take[2]));
    Ok(selected)
}

fn advance_nest_report_rotation(managed: &mut ManagedState, body: &NestAgentReportRequest) {
    if let Some(job) = body
        .build_jobs
        .iter()
        .rev()
        .find(|job| !nest_build_job_is_terminal(job))
    {
        managed.nest_active_report_cursor = Some(job.local_id);
    }
    if let Some(job) = body
        .build_jobs
        .iter()
        .rev()
        .find(|job| job.rejection_code.is_some())
    {
        managed.nest_rejection_report_cursor = Some(job.local_id);
    }
    if let Some(job) = body
        .build_jobs
        .iter()
        .rev()
        .find(|job| nest_build_job_is_terminal(job) && job.rejection_code.is_none())
    {
        managed.nest_terminal_report_cursor = Some(job.local_id);
    }
    if body.cache_inventory_generation >= 0 && !body.cache_inventory_instance_id.is_empty() {
        let same_generation = managed.nest_cache_report_instance_id.as_deref()
            == Some(body.cache_inventory_instance_id.as_str())
            && managed.nest_cache_report_generation == Some(body.cache_inventory_generation);
        if !same_generation {
            managed.nest_cache_artifact_report_cursor = None;
        }
        managed.nest_cache_report_instance_id = Some(body.cache_inventory_instance_id.clone());
        managed.nest_cache_report_generation = Some(body.cache_inventory_generation);
        if body.cache_artifacts_complete {
            // The next accepted report begins a fresh traversal of the same
            // generation. The just-completed page is authoritative because
            // every earlier page was stamped with this generation by Tiaris.
            managed.nest_cache_artifact_report_cursor = None;
        } else if let Some(artifact) = body.cache_artifacts.last() {
            managed.nest_cache_artifact_report_cursor = Some(artifact.local_id);
        }
    }
    managed.nest_report_rotation_round = (managed.nest_report_rotation_round + 1) % 4;
}

fn fit_nest_report_body(
    mut body: NestAgentReportRequest,
    max_bytes: usize,
    priority: NestReportPriority,
) -> Result<(NestAgentReportRequest, Vec<u8>)> {
    let original_jobs = body.build_jobs.len();
    let original_artifacts = body.cache_artifacts.len();
    if nest_report_body_fits(&body, max_bytes) {
        let body_bytes = serialize_nest_report_body(&body)?;
        return Ok((body, body_bytes));
    }

    // Logs are diagnostic convenience; the managed job identity, state and
    // cache metadata are the durable evidence that Tiaris needs. Drop logs
    // first so active and terminal job reports remain intact.
    for job in &mut body.build_jobs {
        job.logs.clear();
    }
    // Findings are stored idempotently and sent again with every report, so
    // they go before any build or cache evidence.
    if !nest_report_body_fits(&body, max_bytes) {
        body.software_update_findings = None;
    }

    match priority {
        NestReportPriority::ActiveBuilds => {
            trim_ordinary_terminal_reports(&mut body, max_bytes);
            trim_cache_artifact_reports(&mut body, max_bytes);
            trim_rejected_build_reports(&mut body, max_bytes);
            trim_active_build_reports(&mut body, max_bytes);
        }
        NestReportPriority::TerminalBuilds => {
            trim_cache_artifact_reports(&mut body, max_bytes);
            trim_active_build_reports(&mut body, max_bytes);
            trim_rejected_build_reports(&mut body, max_bytes);
            trim_ordinary_terminal_reports(&mut body, max_bytes);
        }
        NestReportPriority::RejectedBuilds => {
            trim_ordinary_terminal_reports(&mut body, max_bytes);
            trim_cache_artifact_reports(&mut body, max_bytes);
            trim_active_build_reports(&mut body, max_bytes);
            trim_rejected_build_reports(&mut body, max_bytes);
        }
        NestReportPriority::CacheArtifacts => {
            trim_ordinary_terminal_reports(&mut body, max_bytes);
            trim_active_build_reports(&mut body, max_bytes);
            trim_rejected_build_reports(&mut body, max_bytes);
            trim_cache_artifact_reports(&mut body, max_bytes);
        }
    }

    if !nest_report_body_fits(&body, max_bytes) {
        bail!("managed nest report base body exceeded {max_bytes} bytes");
    }
    let body_bytes = serialize_nest_report_body(&body)?;
    warn!(
        jobs_sent = body.build_jobs.len(),
        jobs_total = original_jobs,
        cache_artifacts_sent = body.cache_artifacts.len(),
        cache_artifacts_total = original_artifacts,
        max_bytes,
        "managed nest report trimmed to fit request budget"
    );
    Ok((body, body_bytes))
}

fn terminal_build_job_removal_index(jobs: &[NestBuildJobReport]) -> Option<usize> {
    jobs.iter()
        .rposition(|job| nest_build_job_is_terminal(job) && job.rejection_code.is_none())
}

fn active_build_job_removal_index(jobs: &[NestBuildJobReport]) -> Option<usize> {
    jobs.iter()
        .rposition(|job| !nest_build_job_is_terminal(job))
}

fn rejected_build_job_removal_index(jobs: &[NestBuildJobReport]) -> Option<usize> {
    jobs.iter().rposition(|job| job.rejection_code.is_some())
}

fn trim_ordinary_terminal_reports(body: &mut NestAgentReportRequest, max_bytes: usize) {
    while !nest_report_body_fits(body, max_bytes) {
        let Some(index) = terminal_build_job_removal_index(&body.build_jobs) else {
            break;
        };
        body.build_jobs.remove(index);
    }
}

fn trim_active_build_reports(body: &mut NestAgentReportRequest, max_bytes: usize) {
    while !nest_report_body_fits(body, max_bytes) {
        let Some(index) = active_build_job_removal_index(&body.build_jobs) else {
            break;
        };
        body.build_jobs.remove(index);
    }
}

fn trim_rejected_build_reports(body: &mut NestAgentReportRequest, max_bytes: usize) {
    while !nest_report_body_fits(body, max_bytes) {
        let Some(index) = rejected_build_job_removal_index(&body.build_jobs) else {
            break;
        };
        body.build_jobs.remove(index);
    }
}

fn trim_cache_artifact_reports(body: &mut NestAgentReportRequest, max_bytes: usize) {
    if nest_report_body_fits(body, max_bytes) || body.cache_artifacts.is_empty() {
        return;
    }
    let fitting = max_fitting_prefix_len(body.cache_artifacts.len(), |count| {
        let tail = body.cache_artifacts.split_off(count);
        let complete = body.cache_artifacts_complete;
        body.cache_artifacts_complete = false;
        let fits = nest_report_body_fits(body, max_bytes);
        body.cache_artifacts.extend(tail);
        body.cache_artifacts_complete = complete;
        fits
    });
    body.cache_artifacts.truncate(fitting);
    body.cache_artifacts_complete = false;
}

struct NestReportSizeWriter {
    written: usize,
    max_bytes: usize,
}

impl Write for NestReportSizeWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(next) = self.written.checked_add(bytes.len()) else {
            return Err(io::Error::other("Nest report size overflow"));
        };
        if next > self.max_bytes {
            return Err(io::Error::other("Nest report size limit exceeded"));
        }
        self.written = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn nest_report_body_fits(body: &NestAgentReportRequest, max_bytes: usize) -> bool {
    let mut writer = NestReportSizeWriter {
        written: 0,
        max_bytes,
    };
    serde_json::to_writer(&mut writer, body).is_ok()
}

fn serialize_nest_report_body(body: &NestAgentReportRequest) -> Result<Vec<u8>> {
    serde_json::to_vec(body).context("serialize managed nest report")
}

fn fit_boot_report_body(
    mut body: BootAgentReportRequest,
    max_bytes: usize,
) -> Result<(BootAgentReportRequest, Vec<u8>)> {
    let original_clients = body.clients.len();
    let original_events = body.events.len();

    let mut body_bytes = serialize_boot_report_body(&body)?;
    if body_bytes.len() <= max_bytes {
        return Ok((body, body_bytes));
    }

    let clients_len = max_fitting_prefix_len(body.clients.len(), |count| {
        let mut candidate = body.clone();
        candidate.clients.truncate(count);
        boot_report_body_fits(&candidate, max_bytes)
    });
    body.clients.truncate(clients_len);
    body_bytes = serialize_boot_report_body(&body)?;
    if body_bytes.len() > max_bytes {
        let events_len = max_fitting_prefix_len(body.events.len(), |count| {
            let mut candidate = body.clone();
            candidate.events.truncate(count);
            boot_report_body_fits(&candidate, max_bytes)
        });
        body.events.truncate(events_len);
        body_bytes = serialize_boot_report_body(&body)?;
    }
    if body_bytes.len() > max_bytes {
        bail!("managed boot report base body exceeded {max_bytes} bytes");
    }

    warn!(
        clients_sent = body.clients.len(),
        clients_total = original_clients,
        events_sent = body.events.len(),
        events_total = original_events,
        max_bytes,
        "managed boot report trimmed to fit request budget"
    );
    Ok((body, body_bytes))
}

fn boot_report_body_fits(body: &BootAgentReportRequest, max_bytes: usize) -> bool {
    serialize_boot_report_body(body)
        .map(|bytes| bytes.len() <= max_bytes)
        .unwrap_or(false)
}

fn serialize_boot_report_body(body: &BootAgentReportRequest) -> Result<Vec<u8>> {
    serde_json::to_vec(body).context("serialize managed boot report")
}

fn max_fitting_prefix_len(len: usize, mut fits: impl FnMut(usize) -> bool) -> usize {
    let mut low = 0usize;
    let mut high = len;
    while low < high {
        let mid = (low + high + 1) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

async fn apply_boot_config(state: &AppState, config: &AgentBootConfigResponse) -> Result<()> {
    let settings = normalize_managed_settings(&config.settings, &state.config)?;
    validate_boot_config(config)?;
    let mut tx = state.db.begin().await?;
    sync_deleted_profiles(&mut tx, &config.deleted_profile_ids).await?;
    sync_profiles(&mut tx, &config.profiles, config.profiles_complete).await?;
    let profile_map = managed_profile_map(&mut tx).await?;
    sync_deleted_clients(&mut tx, &config.deleted_client_ids).await?;
    sync_clients(
        &mut tx,
        &config.clients,
        &profile_map,
        config.clients_complete,
    )
    .await?;
    // Before the commit: a reinstall binding is never served without the
    // computer Manage says it is for.
    save_boot_machines(&state.config.paths.data_dir, &mut tx, config).await?;
    tx.commit().await?;
    let mut discovery = config.pxe_discovery.clone();
    if let Some(desired) = &mut discovery {
        desired.complete &= config.clients_complete && config.profiles_complete;
    }
    crate::pxe_discovery::persist_async(state, discovery, settings.bootloader_filename.clone())
        .await?;
    state.update_runtime_settings(RuntimeSettings {
        public_base_url: settings.public_base_url,
        bootloader_filename: settings.bootloader_filename,
        menu_timeout_ms: settings.menu_timeout_ms,
        menu_language: crate::boot::Language::from_code(config.language.as_deref()),
    });
    Ok(())
}
/// What Manage says about the computers behind network boots, kept for the
/// boot routes (`boot_machines`).
async fn save_boot_machines(
    data_dir: &Path,
    tx: &mut Transaction<'_, Sqlite>,
    config: &AgentBootConfigResponse,
) -> Result<()> {
    let live: BTreeSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT reinstall_request_id FROM devices WHERE reinstall_request_id IS NOT NULL",
    )
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .collect();
    let request_ids: Vec<Option<String>> = config
        .clients
        .iter()
        .map(|client| clean_optional(client.reinstall_request_id.clone()))
        .collect();
    let named: Vec<_> = config
        .clients
        .iter()
        .zip(&request_ids)
        .filter_map(|(client, request_id)| {
            let machine = client.reinstall_machine.as_ref().map(|machine| {
                crate::boot_machines::NamedReinstall {
                    fingerprints: &machine.fingerprints,
                    required: machine.required,
                }
            });
            request_id
                .as_deref()
                .map(|request_id| (request_id, machine))
        })
        .collect();
    let record = crate::boot_machines::merge(
        &crate::boot_machines::load(data_dir),
        &named,
        &live,
        config
            .machines
            .iter()
            .map(|machine| (machine.fingerprint.clone(), machine.installed)),
        config.machines_complete,
    );
    crate::boot_machines::save(data_dir, &record).await
}

async fn sync_profiles(
    tx: &mut Transaction<'_, Sqlite>,
    profiles: &[ManagedBootProfile],
    profiles_complete: bool,
) -> Result<()> {
    let desired_default = profiles
        .iter()
        .find(|profile| profile.is_default)
        .map(|profile| profile.id.as_str());
    clear_synced_default_profiles(tx, desired_default).await?;

    let desired: HashSet<String> = profiles.iter().map(|profile| profile.id.clone()).collect();
    for profile in profiles {
        let profile_type = BootProfileType::from_str(&profile.profile_type)
            .map_err(|err| anyhow!("invalid managed profile type: {err}"))?;
        let now = db::now_rfc3339();
        let existing: Option<i64> =
            sqlx::query_scalar("SELECT id FROM boot_profiles WHERE managed_profile_id = ?")
                .bind(&profile.id)
                .fetch_optional(&mut **tx)
                .await?;
        let raw_script = clean_optional(profile.raw_script.clone());
        let name = profile.name.trim();
        let profile_type = profile_type.as_str();
        let enabled = bool_to_i64(profile.enabled);
        let is_default = bool_to_i64(profile.is_default);
        let one_time = bool_to_i64(profile.one_time);
        if let Some(id) = existing {
            sqlx::query(
                "UPDATE boot_profiles
                 SET name = ?, description = ?, profile_type = ?, enabled = ?,
                     is_default = ?, one_time = ?, raw_script = ?, updated_at = ?
                 WHERE id = ?
                   AND (name IS NOT ?
                        OR description IS NOT ?
                        OR profile_type IS NOT ?
                        OR enabled IS NOT ?
                        OR is_default IS NOT ?
                        OR one_time IS NOT ?
                        OR raw_script IS NOT ?)",
            )
            .bind(name)
            .bind(&profile.description)
            .bind(profile_type)
            .bind(enabled)
            .bind(is_default)
            .bind(one_time)
            .bind(&raw_script)
            .bind(&now)
            .bind(id)
            .bind(name)
            .bind(&profile.description)
            .bind(profile_type)
            .bind(enabled)
            .bind(is_default)
            .bind(one_time)
            .bind(&raw_script)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO boot_profiles
                 (managed_profile_id, name, description, profile_type, enabled,
                  is_default, one_time, raw_script, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&profile.id)
            .bind(name)
            .bind(&profile.description)
            .bind(profile_type)
            .bind(enabled)
            .bind(is_default)
            .bind(one_time)
            .bind(raw_script)
            .bind(&now)
            .bind(&now)
            .execute(&mut **tx)
            .await?;
        }
    }
    if profiles_complete {
        let existing: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, managed_profile_id FROM boot_profiles WHERE managed_profile_id IS NOT NULL",
        )
        .fetch_all(&mut **tx)
        .await?;
        for (id, remote_id) in existing {
            if !desired.contains(&remote_id) {
                sqlx::query("DELETE FROM boot_profiles WHERE id = ?")
                    .bind(id)
                    .execute(&mut **tx)
                    .await?;
            }
        }
    }
    prune_seeded_local_disk_profile(tx, profiles).await?;
    Ok(())
}

async fn sync_deleted_profiles(
    tx: &mut Transaction<'_, Sqlite>,
    deleted_profile_ids: &[String],
) -> Result<()> {
    let mut seen = HashSet::new();
    for remote_id in deleted_profile_ids {
        if !seen.insert(remote_id) {
            continue;
        }
        sqlx::query("DELETE FROM boot_profiles WHERE managed_profile_id = ?")
            .bind(remote_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn clear_synced_default_profiles(
    tx: &mut Transaction<'_, Sqlite>,
    keep_managed_profile_id: Option<&str>,
) -> Result<()> {
    match keep_managed_profile_id {
        Some(managed_id) => {
            sqlx::query(
                "UPDATE boot_profiles
                 SET is_default = 0
                 WHERE is_default != 0
                   AND (managed_profile_id IS NULL OR managed_profile_id <> ?)",
            )
            .bind(managed_id)
            .execute(&mut **tx)
            .await?;
        }
        None => {
            sqlx::query("UPDATE boot_profiles SET is_default = 0 WHERE is_default != 0")
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
}

async fn prune_seeded_local_disk_profile(
    tx: &mut Transaction<'_, Sqlite>,
    profiles: &[ManagedBootProfile],
) -> Result<()> {
    if !profiles
        .iter()
        .any(|profile| profile.profile_type == BootProfileType::LocalDisk.as_str())
    {
        return Ok(());
    }

    sqlx::query(
        "DELETE FROM boot_profiles
         WHERE managed_profile_id IS NULL
           AND profile_type = 'local_disk'
           AND name = 'Local disk'
           AND description = 'Return control to UEFI firmware so the next local boot target can start.'
           AND is_default = 0
           AND NOT EXISTS (
               SELECT 1 FROM devices
               WHERE devices.default_profile_id = boot_profiles.id
                  OR devices.one_time_profile_id = boot_profiles.id
                  OR devices.last_selected_profile_id = boot_profiles.id
           )",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn sync_clients(
    tx: &mut Transaction<'_, Sqlite>,
    clients: &[ManagedBootClient],
    profile_map: &HashMap<String, i64>,
    clients_complete: bool,
) -> Result<()> {
    let desired: HashSet<String> = clients.iter().map(|client| client.id.clone()).collect();
    for client in clients {
        let mac = normalize_mac(&client.mac)?;
        let default_profile_id =
            local_profile_id(client.default_profile_id.as_deref(), profile_map)?;
        let one_time_profile_id =
            local_profile_id(client.one_time_profile_id.as_deref(), profile_map)?;
        let tags = serde_json::to_string(&clean_tags(client.tags.clone()))?;
        let now = db::now_rfc3339();
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM devices
             WHERE managed_client_id = ? OR lower(mac) = lower(?)
             ORDER BY CASE WHEN managed_client_id = ? THEN 0 ELSE 1 END
             LIMIT 1",
        )
        .bind(&client.id)
        .bind(&mac)
        .bind(&client.id)
        .fetch_optional(&mut **tx)
        .await?;
        // The serial number guards the MAC against another computer booting
        // through the same network adapter. A placeholder or an empty value
        // from Manage never clears the serial the Nest recorded at boot, and
        // a serial Manage assigns here is released from any other row first:
        // one UNIQUE violation would abort the whole configuration sync.
        let serial_number = client.serial_number.as_deref().and_then(usable_serial);
        if let Some(serial_number) = serial_number.as_deref() {
            sqlx::query(
                "UPDATE devices SET serial_number = NULL, updated_at = ?
                 WHERE serial_number = ? AND id IS NOT ?",
            )
            .bind(&now)
            .bind(serial_number)
            .bind(existing)
            .execute(&mut **tx)
            .await?;
        }
        if let Some(id) = existing {
            let hostname = clean_optional(client.hostname.clone());
            let managed_device_id = clean_optional(client.managed_device_id.clone());
            let reinstall_request_id = clean_optional(client.reinstall_request_id.clone());
            sqlx::query(
                "UPDATE devices
                 SET managed_client_id = ?, mac = ?, hostname = ?,
                     serial_number = COALESCE(?, serial_number),
                     last_seen_at = COALESCE(?, last_seen_at), notes = ?, tags = ?,
                     default_profile_id = ?,
                     one_time_consumed_at = CASE
                       WHEN one_time_profile_id IS NOT ? THEN NULL
                       ELSE one_time_consumed_at
                     END,
                     one_time_profile_id = ?,
                     managed_device_id = ?, reinstall_request_id = ?, updated_at = ?
                 WHERE id = ?
                   AND (managed_client_id IS NOT ?
                        OR mac IS NOT ?
                        OR hostname IS NOT ?
                        OR serial_number IS NOT COALESCE(?, serial_number)
                        OR last_seen_at IS NOT COALESCE(?, last_seen_at)
                        OR notes IS NOT ?
                        OR tags IS NOT ?
                        OR default_profile_id IS NOT ?
                        OR one_time_profile_id IS NOT ?
                        OR managed_device_id IS NOT ?
                        OR reinstall_request_id IS NOT ?)",
            )
            .bind(&client.id)
            .bind(&mac)
            .bind(&hostname)
            .bind(&serial_number)
            .bind(&client.last_seen_at)
            .bind(&client.notes)
            .bind(&tags)
            .bind(default_profile_id)
            .bind(one_time_profile_id)
            .bind(one_time_profile_id)
            .bind(&managed_device_id)
            .bind(&reinstall_request_id)
            .bind(&now)
            .bind(id)
            .bind(&client.id)
            .bind(&mac)
            .bind(&hostname)
            .bind(&serial_number)
            .bind(&client.last_seen_at)
            .bind(&client.notes)
            .bind(&tags)
            .bind(default_profile_id)
            .bind(one_time_profile_id)
            .bind(&managed_device_id)
            .bind(&reinstall_request_id)
            .execute(&mut **tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO devices
                 (managed_client_id, mac, hostname, serial_number, last_seen_at, notes, tags,
                  default_profile_id, one_time_profile_id, managed_device_id,
                  reinstall_request_id, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&client.id)
            .bind(&mac)
            .bind(clean_optional(client.hostname.clone()))
            .bind(&serial_number)
            .bind(&client.last_seen_at)
            .bind(&client.notes)
            .bind(&tags)
            .bind(default_profile_id)
            .bind(one_time_profile_id)
            .bind(clean_optional(client.managed_device_id.clone()))
            .bind(clean_optional(client.reinstall_request_id.clone()))
            .bind(&now)
            .bind(&now)
            .execute(&mut **tx)
            .await?;
        }
    }
    if clients_complete {
        let existing: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, managed_client_id FROM devices WHERE managed_client_id IS NOT NULL",
        )
        .fetch_all(&mut **tx)
        .await?;
        for (id, remote_id) in existing {
            if !desired.contains(&remote_id) {
                sqlx::query("DELETE FROM devices WHERE id = ?")
                    .bind(id)
                    .execute(&mut **tx)
                    .await?;
            }
        }
    }
    Ok(())
}

async fn sync_deleted_clients(
    tx: &mut Transaction<'_, Sqlite>,
    deleted_client_ids: &[String],
) -> Result<()> {
    let mut seen = HashSet::new();
    for remote_id in deleted_client_ids {
        if !seen.insert(remote_id) {
            continue;
        }
        sqlx::query("DELETE FROM devices WHERE managed_client_id = ?")
            .bind(remote_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn managed_profile_map(tx: &mut Transaction<'_, Sqlite>) -> Result<HashMap<String, i64>> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, managed_profile_id FROM boot_profiles WHERE managed_profile_id IS NOT NULL",
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, remote_id)| (remote_id, id))
        .collect())
}

async fn has_unreported_known_profile_events(
    pool: &SqlitePool,
    last_reported_event_id: Option<i64>,
) -> Result<bool> {
    let has_events: i64 = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM boot_events
             WHERE id > ?
               AND known_device != 0
               AND selected_profile_id IS NOT NULL
         )",
    )
    .bind(last_reported_event_id.unwrap_or(0))
    .fetch_one(pool)
    .await?;
    Ok(has_events != 0)
}

async fn list_events_after(
    pool: &SqlitePool,
    last_reported_event_id: i64,
    limit: i64,
) -> Result<Vec<BootEventReportRow>> {
    let rows = sqlx::query_as::<_, BootEventReportRow>(
        "SELECT boot_events.id, boot_events.mac, boot_events.serial_number, boot_events.ip_address,
                boot_events.user_agent, boot_profiles.managed_profile_id AS selected_profile_id,
                boot_events.selected_profile_name, boot_events.known_device, boot_events.created_at
         FROM boot_events
         LEFT JOIN boot_profiles ON boot_profiles.id = boot_events.selected_profile_id
         WHERE boot_events.id > ?
         ORDER BY boot_events.id ASC
         LIMIT ?",
    )
    .bind(last_reported_event_id)
    .bind(limit.clamp(1, MAX_REPORT_EVENTS))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

async fn signed_request(
    state: &AppState,
    managed: &ManagedState,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> Result<reqwest::RequestBuilder> {
    signed_request_for_config(&state.config, managed, method, path, body).await
}

const MAX_BLUEPRINT_WALLPAPER_BYTES: usize = 4 * 1024 * 1024;

fn verify_blueprint_wallpaper_bytes(
    asset: &crate::build::BlueprintWallpaperAsset,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() != usize::try_from(asset.size_bytes).unwrap_or(usize::MAX) {
        bail!("Blueprint wallpaper size does not match its descriptor");
    }
    if !bytes.starts_with(&[0xff, 0xd8, 0xff]) || !bytes.ends_with(&[0xff, 0xd9]) {
        bail!("Blueprint wallpaper is not a complete JPEG image");
    }
    if sha256_hex(bytes) != asset.sha256 {
        bail!("Blueprint wallpaper failed its SHA-256 integrity check");
    }
    Ok(())
}

fn write_blueprint_wallpaper_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("Blueprint wallpaper cache path has no parent"))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create Blueprint wallpaper cache {}", parent.display()))?;
    #[cfg(unix)]
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    let tmp = secure_json_tmp_path(path)?;
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("create temporary Blueprint wallpaper {}", tmp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        sync_parent_dir(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

async fn ensure_managed_build_wallpaper(
    state: &AppState,
    managed: &ManagedState,
    job: &ManagedBuildJob,
) -> Result<()> {
    let Some(asset_value) = job
        .build_spec
        .as_ref()
        .and_then(|spec| spec.pointer("/build_input/wallpaper_asset"))
    else {
        return Ok(());
    };
    let asset: crate::build::BlueprintWallpaperAsset = serde_json::from_value(asset_value.clone())
        .context("managed build wallpaper descriptor does not match schema")?;
    let asset = crate::build::validate_blueprint_wallpaper_asset(asset)?;
    if asset.blueprint_revision_id != job.input_revision
        || job
            .build_spec
            .as_ref()
            .and_then(|spec| spec.get("blueprint_revision_id"))
            .and_then(Value::as_str)
            != Some(asset.blueprint_revision_id.as_str())
    {
        bail!("managed build wallpaper revision does not match the build job");
    }
    let path = crate::build::wallpaper_asset_cache_path(&state.config, &asset.sha256)?;
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() == asset.size_bytes
        {
            let bytes = fs::read(&path)?;
            if verify_blueprint_wallpaper_bytes(&asset, &bytes).is_ok() {
                return Ok(());
            }
        }
    }

    let device_id = managed_device_id(managed)?;
    let path_and_query = format!(
        "/v1/agent/devices/{device_id}/blueprint-wallpapers/{}?blueprint_revision_id={}",
        asset.id, asset.blueprint_revision_id
    );
    let mut response = signed_binary_request(state, managed, Method::GET, &path_and_query)?
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .context("download managed Blueprint wallpaper request failed")?;
    if !response.status().is_success() {
        bail!(
            "download managed Blueprint wallpaper failed with HTTP {}",
            response.status()
        );
    }
    if response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        != Some("image/jpeg")
    {
        bail!("managed Blueprint wallpaper response has an invalid content type");
    }
    let mut bytes = Vec::with_capacity(usize::try_from(asset.size_bytes).unwrap_or(0));
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > MAX_BLUEPRINT_WALLPAPER_BYTES {
            bail!("managed Blueprint wallpaper response exceeded 4 MiB");
        }
        bytes.extend_from_slice(&chunk);
    }
    verify_blueprint_wallpaper_bytes(&asset, &bytes)?;
    write_blueprint_wallpaper_atomic(&path, &bytes)
}

async fn signed_request_for_config(
    config: &AppConfig,
    managed: &ManagedState,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> Result<reqwest::RequestBuilder> {
    let request = signed_request_with_digest(config, managed, method, path, &sha256_hex(&body))?;
    Ok(if body.is_empty() {
        request
    } else {
        request.body(body)
    })
}

/// One signed call to Manage's Live v1 endpoints (`.../nest/live{suffix}`)
/// for `live::sync`: the status, the bounded answer and Manage's error code.
pub(crate) async fn live_call(
    config: &AppConfig,
    method: Method,
    suffix: &str,
    body: Vec<u8>,
    timeout: std::time::Duration,
) -> Result<(reqwest::StatusCode, Vec<u8>, Option<String>)> {
    let managed = load_managed_identity_from_config(config)?;
    require_activated_identity(&managed)?;
    let path = format!(
        "/v1/agent/devices/{}/nest/live{suffix}",
        managed_device_id(&managed)?
    );
    let has_body = !body.is_empty();
    let mut request = signed_request_for_config(config, &managed, method, &path, body)
        .await?
        .timeout(timeout);
    if has_body {
        request = request.header(CONTENT_TYPE, "application/json");
    }
    let mut response = request
        .send()
        .await
        .context("Live request to Manage failed")?;
    let status = response.status();
    let body = read_bounded_response_body(&mut response, "Live").await?;
    let detail = if status.is_success() {
        None
    } else {
        managed_api_error_detail(&body)
    };
    Ok((status, body, detail))
}

fn signed_binary_request(
    state: &AppState,
    managed: &ManagedState,
    method: Method,
    path: &str,
) -> Result<reqwest::RequestBuilder> {
    signed_request_with_client(
        http_binary_client_for_config(&state.config)?,
        &state.config,
        managed,
        method,
        path,
        &sha256_hex([]),
    )
}

fn signed_request_with_digest(
    config: &AppConfig,
    managed: &ManagedState,
    method: Method,
    path: &str,
    body_sha256: &str,
) -> Result<reqwest::RequestBuilder> {
    signed_request_with_client(
        http_client_for_config(config)?,
        config,
        managed,
        method,
        path,
        body_sha256,
    )
}

fn signed_request_with_client(
    client: Client,
    config: &AppConfig,
    managed: &ManagedState,
    method: Method,
    path: &str,
    body_sha256: &str,
) -> Result<reqwest::RequestBuilder> {
    let signing = signing_key(managed)?;
    let device_id = managed_device_id(managed)?;
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let request_id = random_request_id();
    let endpoint = api_url_for_config(config, path)?;
    let signed_path = request_path_and_query(&endpoint)?;
    let canonical = canonical_agent_payload(
        method.as_str(),
        &signed_path,
        &timestamp,
        &request_id,
        body_sha256,
    );
    let signature = URL_SAFE_NO_PAD.encode(signing.sign(canonical.as_bytes()).to_bytes());
    Ok(client
        .request(method, endpoint)
        .header("x-tiaris-organization", organization_header(config)?)
        .header("x-tiaris-device-id", device_id)
        .header("x-tiaris-request-id", request_id)
        .header("x-tiaris-timestamp", timestamp)
        .header("x-tiaris-signature", signature))
}

/// Optional report contents Manage said it accepts in its latest config.
#[derive(Clone, Copy, Debug, Default)]
struct PeerReportSupport {
    uploads: bool,
    when_idle: bool,
    site_check: bool,
    assist_turn: bool,
    network_reconfigure: bool,
    boot_machine_identity: bool,
    update_replace: bool,
    /// Manage says `compact_report_supported` (`compact_report`).
    compact: bool,
}

fn nest_capabilities(
    peer_supports_scheduling: bool,
    peer_support: PeerReportSupport,
) -> Vec<&'static str> {
    let mut capabilities = nest_capabilities_for_mode(
        peer_supports_scheduling,
        crate::appliance::nixos::is_nixos(),
    );
    push_when_idle_capability(
        &mut capabilities,
        peer_supports_scheduling && peer_support.when_idle,
    );
    if peer_support.uploads {
        capabilities.push(crate::software_cache_upload::CAPABILITY);
    }
    if peer_support.assist_turn {
        capabilities.push(crate::assist_turn::CAPABILITY);
    }
    if peer_support.network_reconfigure {
        capabilities.push(crate::network_reconfigure::CAPABILITY);
    }
    if peer_support.site_check {
        capabilities.push(crate::site_check::CAPABILITY);
    }
    if peer_support.boot_machine_identity {
        capabilities.push(crate::boot_machines::CAPABILITY);
    }
    if peer_support.update_replace && capabilities.contains(&crate::appliance::nixos::CAPABILITY) {
        capabilities.push(crate::appliance::nixos::REPLACE_CAPABILITY);
    }
    capabilities
}

/// Only next to the schedule capability, which needs the same Manage support.
fn push_when_idle_capability(capabilities: &mut Vec<&'static str>, supported: bool) {
    if supported && capabilities.contains(&crate::appliance::schedule::CAPABILITY) {
        capabilities.push(crate::appliance::schedule::WHEN_IDLE_CAPABILITY);
    }
}

fn nest_capabilities_for_mode(peer_supports_scheduling: bool, nixos: bool) -> Vec<&'static str> {
    let mut capabilities = vec![
        CAPABILITY_BOOT_V1,
        CAPABILITY_BUILDER_V1,
        CAPABILITY_BLUEPRINT_BUILDER_V2,
        CAPABILITY_BLUEPRINT_WALLPAPER_V1,
        CAPABILITY_CACHE_V1,
        CAPABILITY_INSTALLER_TARGET_BUILD_V2,
        CAPABILITY_INSTALLER_TARGET_BUILD_V3,
        CAPABILITY_CACHE_REPLICA_V1,
        CAPABILITY_WORKSTATION_NETBOOT_V1,
        CAPABILITY_WORKSTATION_NETBOOT_TRANSPORT_V1,
        CAPABILITY_NEST_BOOT_GRANT_V1,
    ];
    capabilities.push(crate::pxe_discovery::CAPABILITY);
    if nixos {
        capabilities.push(CAPABILITY_APPLIANCE_UPDATE_V1);
        capabilities.push(crate::appliance::nixos::CAPABILITY);
        capabilities.push(CAPABILITY_APPLIANCE_UPDATE_QUALIFICATION_TRANSPORT_V1);
        if peer_supports_scheduling {
            capabilities.push(crate::appliance::schedule::CAPABILITY);
        }
    }
    capabilities
}

fn optional_report_uuid(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        Uuid::parse_str(trimmed)
            .ok()
            .map(|uuid| uuid.hyphenated().to_string())
    })
}

fn signing_key(state: &ManagedState) -> Result<SigningKey> {
    let private_key = state
        .private_key_b64
        .as_deref()
        .ok_or_else(|| anyhow!("missing private key"))?;
    signing_key_from_b64(private_key)
}

fn signing_key_from_b64(value: &str) -> Result<SigningKey> {
    let bytes = STANDARD
        .decode(value)
        .context("managed private key is not valid base64")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("managed private key has invalid length"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub(crate) struct NestBootIdentity {
    pub device_id: String,
    pub signing_key: SigningKey,
}

/// Load the already-adopted node identity for short-lived boot-grant signing.
/// This never creates or rotates key material: PXE must fail closed until the
/// same identity Tiaris has adopted is durable on disk.
pub(crate) fn nest_boot_identity(config: &AppConfig) -> Result<NestBootIdentity> {
    let managed = load_managed_identity_from_config(config)?;
    let device_id = managed_device_id(&managed)?.to_string();
    let signing_key = signing_key(&managed)?;
    Ok(NestBootIdentity {
        device_id,
        signing_key,
    })
}

fn load_managed_state(state: &AppState) -> Result<ManagedState> {
    load_managed_state_from_config(&state.config)
}

/// Read `manage-state.json` without parsing the separate cache-inventories
/// file. Used by callers that only need signing identity (`probe_build_work`,
/// boot-grant signing, and boot-config refreshes).
fn load_managed_identity_from_config(config: &AppConfig) -> Result<ManagedState> {
    let path = &config.manage.state_path;
    if !path.exists() {
        return Ok(ManagedState::default());
    }
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

fn load_managed_state_from_config(config: &AppConfig) -> Result<ManagedState> {
    let path = &config.manage.state_path;
    if !path.exists() {
        return Ok(ManagedState::default());
    }
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut managed: ManagedState = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    // Earlier releases kept the inventories in the state file itself.
    let inventories = fs::read(cache_inventories_path(config)).unwrap_or(raw);
    compact_report::Inventories::read(&inventories).restore(&mut managed);
    Ok(managed)
}

fn cache_inventories_path(config: &AppConfig) -> PathBuf {
    config
        .manage
        .state_path
        .with_file_name(compact_report::INVENTORIES_FILE)
}

fn managed_state_lock_path(config: &AppConfig) -> Result<PathBuf> {
    let file_name = config
        .manage
        .state_path
        .file_name()
        .ok_or_else(|| anyhow!("managed state path must include a file name"))?;
    let mut lock_name = OsString::from(file_name);
    lock_name.push(".lock");
    Ok(config.manage.state_path.with_file_name(lock_name))
}

#[cfg(unix)]
struct AdvisoryFileLock(fs::File);

#[cfg(unix)]
impl Drop for AdvisoryFileLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(not(unix))]
type AdvisoryFileLock = fs::File;

#[cfg(unix)]
fn acquire_managed_state_lock(config: &AppConfig) -> Result<AdvisoryFileLock> {
    let path = managed_state_lock_path(config)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create managed state directory {}", parent.display()))?;
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("open managed state lock {}", path.display()))?;
    let metadata = lock
        .metadata()
        .with_context(|| format!("inspect managed state lock {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("managed state lock is not a regular file");
    }
    if metadata.nlink() != 1 {
        bail!("managed state lock must not have hard links");
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!("managed state lock is owned by an unexpected user");
    }
    lock.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("secure managed state lock {}", path.display()))?;
    let result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        bail!("another managed enrollment or sync process is already running");
    }
    Ok(AdvisoryFileLock(lock))
}

#[cfg(not(unix))]
fn acquire_managed_state_lock(config: &AppConfig) -> Result<AdvisoryFileLock> {
    let path = managed_state_lock_path(config)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .context("open managed state lock")
}

async fn save_managed_state_async(state: &AppState, managed: &ManagedState) -> Result<()> {
    let inventories_path = cache_inventories_path(&state.config);
    let state_path = state.config.manage.state_path.clone();
    let inventories_bytes = serialize_secure_json(&compact_report::Inventories::of(managed))?;
    let state_bytes = serialize_secure_json(managed)?;
    tokio::task::spawn_blocking(move || {
        write_secure_json_bytes(&inventories_path, &inventories_bytes)?;
        write_secure_json_bytes(&state_path, &state_bytes)
    })
    .await
    .context("join managed state write")?
}

#[cfg(test)]
fn save_managed_state(state: &AppState, managed: &ManagedState) -> Result<()> {
    write_secure_json(
        &cache_inventories_path(&state.config),
        &compact_report::Inventories::of(managed),
    )?;
    write_secure_json(&state.config.manage.state_path, managed)
}

fn serialize_secure_json(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
fn write_secure_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serialize_secure_json(value)?;
    write_secure_json_bytes(path, &bytes)
}

fn write_secure_json_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent();
    if let Some(parent) = parent {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let _dir_lock = parent.map(crate::state_files::dir_sync_lock);
    #[cfg(unix)]
    let _dir_guard = _dir_lock
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|e| e.into_inner()));
    #[cfg(unix)]
    if let Some(identity) = crate::state_files::regular_file_matches(path, bytes, 0o600) {
        if let Some(parent) = parent {
            crate::state_files::confirm_durable_identity(parent, path, identity)?;
        }
        return Ok(());
    }
    let tmp = secure_json_tmp_path(path)?;
    let result = write_secure_json_bytes_via_tmp(path, &tmp, bytes);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn secure_json_tmp_path(path: &Path) -> Result<PathBuf> {
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("managed state path must include a file name"))?;
    let mut random = [0u8; 8];
    OsRng.fill_bytes(&mut random);

    let mut tmp_name = OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        hex::encode(random)
    ));

    Ok(path.with_file_name(tmp_name))
}

fn write_secure_json_bytes_via_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(tmp)
        .with_context(|| format!("failed to create temporary {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()
        .with_context(|| format!("failed to sync temporary {}", tmp.display()))?;
    drop(file);

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        crate::state_files::rename_and_sync(parent, tmp, path)?;
        return Ok(());
    }

    fs::rename(tmp, path).with_context(|| {
        format!(
            "failed to replace managed state {} with {}",
            path.display(),
            tmp.display()
        )
    })?;
    sync_parent_dir(path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        let dir = fs::File::open(parent)
            .with_context(|| format!("failed to open directory {}", parent.display()))?;
        dir.sync_all()
            .with_context(|| format!("failed to sync directory {}", parent.display()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<()> {
    Ok(())
}

async fn parse_success_json<T: DeserializeOwned>(
    mut response: reqwest::Response,
    context: &str,
) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        let body = read_bounded_response_body(&mut response, context)
            .await
            .ok();
        if status == reqwest::StatusCode::FORBIDDEN {
            if let Some(retirement) = body.as_deref().and_then(retirement_from_refusal) {
                crate::console_status::record_retirement(Some(retirement));
            }
        }
        let detail = body.as_deref().and_then(managed_api_error_detail);
        if let Some(detail) = detail {
            bail!("{context} failed with HTTP {status}: {detail}");
        }
        bail!("{context} failed with HTTP {status}");
    }
    let body = read_bounded_response_body(&mut response, context).await?;
    serde_json::from_slice::<T>(&body).with_context(|| format!("parse {context} response failed"))
}

/// Manage refuses a Nest it replaced or removed with a reason of its own.
fn retirement_from_refusal(body: &[u8]) -> Option<crate::console_status::Retirement> {
    let value = serde_json::from_slice::<Value>(body).ok()?;
    let code = value.get("diagnostic_code")?.as_str()?;
    crate::console_status::Retirement::from_diagnostic_code(code)
}

fn managed_api_error_detail(body: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<Value>(body).ok()?;
    let object = value.as_object()?;
    let error_code = object
        .get("error_code")
        .and_then(Value::as_str)
        .filter(|value| is_safe_path_segment(value));
    let error = object
        .get("error")
        .and_then(Value::as_str)
        .map(|value| bounded_error_message(redact_sensitive_key_values(value)));
    match (error_code, error.filter(|value| !value.is_empty())) {
        (Some(code), Some(error)) => Some(format!("{code}: {error}")),
        (Some(code), None) => Some(code.to_string()),
        (None, Some(error)) => Some(error),
        (None, None) => None,
    }
}

async fn read_bounded_response_body(
    response: &mut reqwest::Response,
    context: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_MANAGED_RESPONSE_BYTES as u64)
    {
        bail!("{context} response exceeded {MAX_MANAGED_RESPONSE_BYTES} bytes");
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or_default()
            .min(MAX_MANAGED_RESPONSE_BYTES as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("read {context} response failed"))?
    {
        append_bounded_response_chunk(&mut body, &chunk, context)?;
    }
    Ok(body)
}

fn append_bounded_response_chunk(body: &mut Vec<u8>, chunk: &[u8], context: &str) -> Result<()> {
    append_bounded_response_chunk_with_limit(body, chunk, MAX_MANAGED_RESPONSE_BYTES, context)
}

fn append_bounded_response_chunk_with_limit(
    body: &mut Vec<u8>,
    chunk: &[u8],
    max_bytes: usize,
    context: &str,
) -> Result<()> {
    let next_len = body
        .len()
        .checked_add(chunk.len())
        .ok_or_else(|| anyhow!("{context} response exceeded {max_bytes} bytes"))?;
    if next_len > max_bytes {
        bail!("{context} response exceeded {max_bytes} bytes");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

fn http_client_for_config(config: &AppConfig) -> Result<Client> {
    cached_http_client(config, true)
}

/// Separate client with automatic decompression disabled for signed binary
/// downloads (such as Blueprint wallpapers) so raw verified bytes are never
/// silently gzip-decoded.
fn http_binary_client_for_config(config: &AppConfig) -> Result<Client> {
    cached_http_client(config, false)
}

fn cached_http_client(config: &AppConfig, allow_gzip: bool) -> Result<Client> {
    let timeout_seconds = bounded_http_timeout_seconds(config.manage.http_timeout_seconds);
    let key = (timeout_seconds, allow_gzip);
    static CLIENTS: OnceLock<Mutex<BTreeMap<(u64, bool), Client>>> = OnceLock::new();
    let cache = CLIENTS.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(client) = guard.get(&key) {
            return Ok(client.clone());
        }
    }
    let timeout = Duration::from_secs(timeout_seconds);
    let mut builder = Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .redirect(reqwest::redirect::Policy::none());
    if !allow_gzip {
        builder = builder.no_gzip();
    }
    let client = builder
        .build()
        .context("failed to build managed HTTP client")?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(key, client.clone());
    }
    Ok(client)
}

fn bounded_http_timeout_seconds(value: u64) -> u64 {
    value.clamp(1, 300)
}

fn managed_sync_interval_seconds(config: &ManageConfig, _outcome: SyncOnceDisposition) -> u64 {
    config.sync_interval_seconds.clamp(5, 3600)
}

fn active_managed_sync_interval_seconds(normal_interval: u64, has_active_builds: bool) -> u64 {
    if has_active_builds {
        normal_interval.min(5)
    } else {
        normal_interval
    }
}

/// Exponential backoff after failed syncs: retry quickly at first (a
/// transient blip should not cost a full sync interval), never slower than
/// the normal cadence.
fn failed_sync_interval_seconds(config: &ManageConfig, consecutive_failures: u32) -> u64 {
    let normal = config.sync_interval_seconds.clamp(5, 3600);
    let exponent = consecutive_failures.saturating_sub(1).min(10);
    let backoff = 5u64.saturating_mul(1u64 << exponent);
    backoff.clamp(5, normal.max(5))
}

fn api_url_for_config(config: &AppConfig, path: &str) -> Result<String> {
    let base = config.manage.api_url.trim().trim_end_matches('/');
    if base.is_empty() {
        bail!("manage.api_url is required when managed mode is enabled");
    }
    Ok(format!("{base}{path}"))
}

fn request_path_and_query(endpoint: &str) -> Result<String> {
    let endpoint = reqwest::Url::parse(endpoint).context("parse managed request URL")?;
    if endpoint.fragment().is_some() {
        bail!("manage.api_url must not contain a URL fragment");
    }
    let mut path = endpoint.path().to_string();
    if let Some(query) = endpoint.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok(path)
}

fn organization_header(config: &AppConfig) -> Result<String> {
    if !config.manage.organization_id.trim().is_empty() {
        return Ok(config.manage.organization_id.trim().to_string());
    }
    let slug = config.manage.organization_slug.trim();
    if !slug.is_empty() {
        return Ok(slug.to_string());
    }
    bail!("manage.organization_id is required when managed mode is enabled");
}

fn ensure_manage_enabled(state: &AppState) -> Result<()> {
    ensure_manage_enabled_config(&state.config)
}

fn ensure_manage_enabled_config(config: &AppConfig) -> Result<()> {
    if !config.manage.enabled {
        bail!("managed mode is disabled");
    }
    Ok(())
}

fn managed_device_id(state: &ManagedState) -> Result<&str> {
    state
        .device_id
        .as_deref()
        .filter(|value| is_safe_path_segment(value))
        .ok_or_else(|| anyhow!("missing managed device id"))
}

pub(crate) fn canonical_agent_payload(
    method: &str,
    path_and_query: &str,
    timestamp: &str,
    request_id: &str,
    body_sha256: &str,
) -> String {
    format!(
        "TIARIS-AGENT-V1\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        path_and_query,
        timestamp,
        request_id,
        body_sha256
    )
}

fn random_request_id() -> String {
    let mut bytes = [0_u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("req_{}", hex::encode(bytes))
}

fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes.as_ref());
    hex::encode(hasher.finalize())
}

fn validate_profile(profile: &ManagedBootProfile) -> Result<()> {
    validate_managed_id(&profile.id, "managed boot profile id")?;
    if profile.name.trim().is_empty() {
        bail!("managed boot profile name is required");
    }
    if profile.name.trim().len() > 120 {
        bail!("managed boot profile name must be 120 characters or fewer");
    }
    if profile.name.trim().chars().any(char::is_control) {
        bail!("managed boot profile name must not contain control characters");
    }
    if profile.description.chars().count() > MAX_PROFILE_DESCRIPTION_CHARS {
        bail!(
            "managed boot profile description must be {MAX_PROFILE_DESCRIPTION_CHARS} characters or fewer"
        );
    }
    if profile
        .raw_script
        .as_deref()
        .map(|value| value.trim().len() > MAX_PROFILE_RAW_SCRIPT_BYTES)
        .unwrap_or(false)
    {
        bail!(
            "managed boot profile raw_script must be {MAX_PROFILE_RAW_SCRIPT_BYTES} bytes or fewer"
        );
    }
    let profile_type = BootProfileType::from_str(&profile.profile_type)
        .map_err(|err| anyhow!("invalid managed profile type: {err}"))?;
    if profile_type != BootProfileType::CustomIpxe
        && profile
            .raw_script
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    {
        bail!("managed boot profile raw_script is only valid for custom_ipxe");
    }
    Ok(())
}

fn validate_boot_config(config: &AgentBootConfigResponse) -> Result<()> {
    if config.profiles.len() > MAX_MANAGED_PROFILES {
        bail!("managed boot config includes too many profiles; max is {MAX_MANAGED_PROFILES}");
    }
    if config.deleted_profile_ids.len() > MAX_DELETED_MANAGED_PROFILES {
        bail!(
            "managed boot config includes too many deleted profiles; max is {MAX_DELETED_MANAGED_PROFILES}"
        );
    }
    if config.clients.len() > MAX_MANAGED_CLIENTS {
        bail!("managed boot config includes too many clients; max is {MAX_MANAGED_CLIENTS}");
    }
    if config.deleted_client_ids.len() > MAX_DELETED_MANAGED_CLIENTS {
        bail!(
            "managed boot config includes too many deleted clients; max is {MAX_DELETED_MANAGED_CLIENTS}"
        );
    }

    let mut profiles_by_id = HashMap::new();
    let mut default_profile_count = 0usize;
    for profile in &config.profiles {
        validate_profile(profile)?;
        if profiles_by_id.insert(profile.id.clone(), profile).is_some() {
            bail!("duplicate managed boot profile id");
        }
        if profile.is_default {
            default_profile_count += 1;
            if default_profile_count > 1 {
                bail!("managed boot config includes multiple default profiles");
            }
            validate_assignable_profile(profile, "managed default boot profile")?;
        }
    }

    let mut deleted_profile_ids = HashSet::new();
    for remote_id in &config.deleted_profile_ids {
        validate_managed_id(remote_id, "deleted managed boot profile id")?;
        if !deleted_profile_ids.insert(remote_id) {
            bail!("duplicate deleted managed boot profile id");
        }
    }

    let mut client_ids = HashSet::new();
    let mut client_macs = HashSet::new();
    for client in &config.clients {
        validate_managed_id(&client.id, "managed boot client id")?;
        if !client_ids.insert(client.id.clone()) {
            bail!("duplicate managed boot client id");
        }
        let mac = normalize_mac(&client.mac)?;
        if !client_macs.insert(mac) {
            bail!("duplicate managed boot client mac");
        }
        validate_client_metadata(client)?;
        validate_client_profile_reference(client.default_profile_id.as_deref(), &profiles_by_id)?;
        validate_client_profile_reference(client.one_time_profile_id.as_deref(), &profiles_by_id)?;
        serde_json::to_string(&clean_tags(client.tags.clone()))?;
    }

    let mut deleted_client_ids = HashSet::new();
    for remote_id in &config.deleted_client_ids {
        validate_managed_id(remote_id, "deleted managed boot client id")?;
        if !deleted_client_ids.insert(remote_id) {
            bail!("duplicate deleted managed boot client id");
        }
    }

    Ok(())
}

/// The Nest report protocol both sides accept: 5 when Tiaris accepts it,
/// otherwise the protocol-4 baseline.
fn negotiated_report_protocol(contract: Option<&ComponentCompatibilityContract>) -> u32 {
    contract
        .filter(|contract| {
            (contract.minimum_nest_protocol..=contract.maximum_nest_protocol)
                .contains(&TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION)
        })
        .map_or(TIARIS_COMPONENT_PROTOCOL_VERSION, |_| {
            TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION
        })
}

fn validate_component_compatibility(
    contract: Option<&ComponentCompatibilityContract>,
) -> Result<()> {
    let contract =
        contract.ok_or_else(|| anyhow!("managed protocol-4 compatibility is required"))?;
    // Boot and other reports stay protocol 4; protocol 5 only adds
    // detected commits to the Nest report, so Tiaris must still accept 4.
    if !(TIARIS_MINIMUM_MANAGE_PROTOCOL_VERSION..=TIARIS_MAXIMUM_MANAGE_PROTOCOL_VERSION)
        .contains(&contract.protocol_version)
        || !(contract.minimum_nest_protocol..=contract.maximum_nest_protocol)
            .contains(&TIARIS_COMPONENT_PROTOCOL_VERSION)
        || contract.workstation_runtime_epoch == Some(0)
    {
        bail!(
            "incompatible Tiaris protocol {} (Nest protocol {}, supported Nest range {} through {}, Tiaris version {}, release {})",
            contract.protocol_version,
            TIARIS_COMPONENT_PROTOCOL_VERSION,
            contract.minimum_nest_protocol,
            contract.maximum_nest_protocol,
            clean_string(&contract.manage_version),
            clean_string(&contract.manage_release),
        );
    }
    Ok(())
}

fn validate_client_metadata(client: &ManagedBootClient) -> Result<()> {
    validate_limited_optional_text(
        client.hostname.as_deref(),
        "managed boot client hostname",
        MAX_DEVICE_HOSTNAME_CHARS,
        false,
    )?;
    validate_limited_optional_text(
        client.serial_number.as_deref(),
        "managed boot client serial number",
        MAX_DEVICE_SERIAL_CHARS,
        false,
    )?;
    validate_limited_text(
        &client.notes,
        "managed boot client notes",
        MAX_DEVICE_NOTES_CHARS,
        true,
    )?;
    let tags = clean_tags(client.tags.clone());
    validate_client_tags(&tags)?;
    Ok(())
}

fn validate_client_tags(tags: &[String]) -> Result<()> {
    if tags.len() > MAX_DEVICE_TAGS {
        bail!("managed boot client tags must include {MAX_DEVICE_TAGS} entries or fewer");
    }
    for tag in tags {
        validate_limited_text(tag, "managed boot client tag", MAX_DEVICE_TAG_CHARS, false)?;
    }
    Ok(())
}

fn validate_limited_optional_text(
    value: Option<&str>,
    field: &str,
    max_chars: usize,
    allow_control: bool,
) -> Result<()> {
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
) -> Result<()> {
    if value.chars().count() > max_chars {
        bail!("{field} must be {max_chars} characters or fewer");
    }
    if !allow_control && value.chars().any(char::is_control) {
        bail!("{field} must not contain control characters");
    }
    Ok(())
}

fn normalize_managed_settings(
    settings: &ManagedBootSettings,
    config: &AppConfig,
) -> Result<NormalizedManagedSettings> {
    normalize_managed_settings_for_mode(settings, config, crate::appliance::is_managed_appliance())
}

fn normalize_managed_settings_for_mode(
    settings: &ManagedBootSettings,
    config: &AppConfig,
    managed_appliance: bool,
) -> Result<NormalizedManagedSettings> {
    // The appliance itself owns this address: DHCP renewals and acknowledged
    // systemd-networkd changes can make a centrally remembered URL stale. Management
    // still owns the remaining boot policy, while the reconciled local origin
    // is authoritative on the managed NixOS appliance.
    let public_base_url = if managed_appliance || settings.public_base_url.trim().is_empty() {
        config.public_base_url().to_string()
    } else {
        normalize_http_url(
            "managed boot settings public_base_url",
            &settings.public_base_url,
        )?
    };
    if public_base_url.is_empty() {
        bail!("managed boot settings public_base_url is required");
    }
    let bootloader_filename = if settings.bootloader_filename.trim().is_empty() {
        config.boot.bootloader_filename.clone()
    } else {
        normalize_bootloader_filename(&settings.bootloader_filename)?
    };
    let menu_timeout_ms = settings.menu_timeout_ms;
    validate_menu_timeout_ms(menu_timeout_ms)?;

    Ok(NormalizedManagedSettings {
        public_base_url,
        bootloader_filename,
        menu_timeout_ms,
    })
}

fn validate_managed_id(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("{field} is required");
    }
    if value.trim() != value {
        bail!("{field} must not contain surrounding whitespace");
    }
    Ok(())
}

fn validate_client_profile_reference(
    remote_id: Option<&str>,
    profiles_by_id: &HashMap<String, &ManagedBootProfile>,
) -> Result<()> {
    let Some(remote_id) = remote_id else {
        return Ok(());
    };
    if remote_id.trim().is_empty() {
        return Ok(());
    }
    let Some(profile) = profiles_by_id.get(remote_id) else {
        bail!("managed boot client references an unknown boot profile");
    };
    validate_assignable_profile(profile, "managed boot client profile assignment")
}

fn validate_assignable_profile(profile: &ManagedBootProfile, field: &str) -> Result<()> {
    if !profile.enabled {
        bail!("{field} must target an enabled profile");
    }
    if !managed_profile_has_boot_action(profile) {
        bail!("{field} must target a profile with a runnable boot action");
    }
    Ok(())
}

fn managed_profile_has_boot_action(profile: &ManagedBootProfile) -> bool {
    match profile.profile_type.as_str() {
        "local_disk" | "nest_installer" => true,
        "custom_ipxe" => profile
            .raw_script
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty()),
        _ => false,
    }
}

fn local_profile_id(
    remote_id: Option<&str>,
    profile_map: &HashMap<String, i64>,
) -> Result<Option<i64>> {
    let Some(remote_id) = remote_id else {
        return Ok(None);
    };
    if remote_id.trim().is_empty() {
        return Ok(None);
    }
    profile_map
        .get(remote_id)
        .copied()
        .map(Some)
        .ok_or_else(|| anyhow!("managed client references an unknown boot profile"))
}

fn clean_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn clean_string(value: &str) -> String {
    value.trim().to_string()
}

fn bool_to_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

fn boot_report_state(
    profile_count: usize,
    client_count: usize,
    reliability_state: Option<Value>,
) -> Value {
    let mut state = json!({
        "managed": true,
        "profile_count": profile_count,
        "client_count": client_count,
    });
    if let Some(object) = state.as_object_mut() {
        if let Some(reliability) = reliability_state {
            object.insert("reliability".to_string(), reliability);
        }
        if let Some(failures) = crate::setup_failures::report() {
            object.insert("setup_failures".to_string(), failures);
        }
    }
    state
}

fn load_reliability_state() -> Option<Value> {
    let bytes = fs::read(RELIABILITY_STATE_PATH).ok()?;
    if bytes.len() > MAX_RELIABILITY_STATE_BYTES {
        warn!(
            path = RELIABILITY_STATE_PATH,
            bytes = bytes.len(),
            "ignoring oversized Nest reliability state"
        );
        return None;
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(object)) => Some(Value::Object(object)),
        Ok(_) => {
            warn!(
                path = RELIABILITY_STATE_PATH,
                "ignoring non-object Nest reliability state"
            );
            None
        }
        Err(err) => {
            warn!(path = RELIABILITY_STATE_PATH, error = %err, "ignoring invalid Nest reliability state");
            None
        }
    }
}

fn bounded_error_message(message: String) -> String {
    const MAX_ERROR_LEN: usize = 240;
    let cleaned = message.replace(['\n', '\r'], " ");
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_ERROR_LEN {
        return trimmed.to_string();
    }
    let truncated = trimmed.chars().take(MAX_ERROR_LEN).collect::<String>();
    format!("{truncated}...")
}

fn is_safe_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        && !value.contains("..")
}

fn safe_error(err: &anyhow::Error) -> String {
    // `{:#}` walks the whole cause chain. Plain Display shows only the
    // outermost context, which named the failing job but never the reason --
    // "sync managed build job <uuid>" repeated for hours with the actual
    // validation error nowhere in the journal.
    let text = format!("{err:#}");
    for sensitive in ["private_key"] {
        if text.to_ascii_lowercase().contains(sensitive) {
            return "managed sync failed; see service configuration".to_string();
        }
    }
    text
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_failed_configuration_fetch_keeps_the_last_confirmed_peer_contract() {
        let confirmed = PeerContract {
            supports_scheduling: true,
            accepts_uploads: true,
            accepts_usb_installer: true,
            accepts_when_idle: true,
            accepts_site_check: true,
            accepts_assist_turn: true,
            accepts_network_reconfigure: true,
            accepts_boot_machine_identity: true,
            accepts_update_replace: true,
            accepts_compact_report: true,
            runtime_epoch: true,
            report_protocol: TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION,
        };
        let now = 1_800_000_000;
        // Manage restarting between two syncs must not withdraw Update now and the other capabilities.
        assert_eq!(
            peer_contract_after_failed_fetch(Some(confirmed), Some(now - 600), now),
            confirmed
        );
        // A contract older than a day (Manage rolled back, its config still failing) degrades to the safe one,
        // and so does one without a confirmation time (a state file from 6374b64) or from the future.
        let stale = peer_contract_after_failed_fetch(
            Some(confirmed),
            Some(now - PEER_CONTRACT_MAX_AGE_SECONDS - 1),
            now,
        );
        assert!(!stale.supports_scheduling && !stale.runtime_epoch);
        assert!(!peer_contract_after_failed_fetch(Some(confirmed), None, now).supports_scheduling);
        assert!(
            !peer_contract_after_failed_fetch(Some(confirmed), Some(now + 3600), now)
                .supports_scheduling
        );
        let never = peer_contract_after_failed_fetch(None, None, now);
        assert!(!never.supports_scheduling && !never.accepts_uploads && !never.runtime_epoch);
        assert_eq!(never.report_protocol, TIARIS_COMPONENT_PROTOCOL_VERSION);
        // The confirmed contract survives a restart of the Nest itself (managed state is a file).
        let managed = ManagedState {
            last_peer_contract: Some(confirmed),
            last_peer_contract_at: Some(now),
            ..ManagedState::default()
        };
        let stored: ManagedState =
            serde_json::from_str(&serde_json::to_string(&managed).unwrap()).unwrap();
        assert_eq!(stored.last_peer_contract, Some(confirmed));
        assert_eq!(stored.last_peer_contract_at, Some(now));
        // Older state files without the field still load.
        let old: ManagedState = serde_json::from_str("{}").unwrap();
        assert_eq!(old.last_peer_contract, None);
    }
    use super::*;
    use crate::{
        config::{AppConfig, ManageConfig},
        db,
        models::{CreateDeviceRequest, NewBootEvent},
    };
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use ed25519_dalek::{Signature, SigningKey, Verifier};
    use rand::{RngCore, rngs::OsRng};
    use reqwest::Method;
    use std::{fs, path::PathBuf, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    async fn assert_client_does_not_follow_redirect(client: reqwest::Client) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let _ = first.read(&mut request).await.unwrap();
            first
                .write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{address}/redirect-target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            timeout(Duration::from_millis(250), listener.accept())
                .await
                .is_ok()
        });
        let response = client
            .post(format!("http://{address}/enrollment"))
            .body("one-time-enrollment-body")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        assert!(!server.await.unwrap(), "redirect target was fetched");
    }

    #[tokio::test]
    async fn managed_http_clients_refuse_redirects() {
        let config = AppConfig::default();
        assert_client_does_not_follow_redirect(http_client_for_config(&config).unwrap()).await;
    }

    #[tokio::test]
    async fn signed_requests_canonicalize_the_final_prefixed_path_and_query() {
        let signing = SigningKey::from_bytes(&[11_u8; 32]);
        let managed = ManagedState {
            device_id: Some("nest-123".to_string()),
            private_key_b64: Some(STANDARD.encode(signing.to_bytes())),
            ..ManagedState::default()
        };
        let mut config = AppConfig::default();
        config.manage.api_url = "https://manage.example.invalid/api".to_string();
        config.manage.organization_id = "org-123".to_string();
        let relative = "/v1/agent/devices/nest-123/config?cursor=a%2Fb";
        let body = br#"{"status":"ready"}"#.to_vec();
        let request =
            signed_request_for_config(&config, &managed, Method::POST, relative, body.clone())
                .await
                .unwrap()
                .build()
                .unwrap();
        let signed_path = request_path_and_query(request.url().as_str()).unwrap();
        assert_eq!(
            signed_path,
            "/api/v1/agent/devices/nest-123/config?cursor=a%2Fb"
        );
        let timestamp = request.headers()["x-tiaris-timestamp"].to_str().unwrap();
        let request_id = request.headers()["x-tiaris-request-id"].to_str().unwrap();
        let signature = Signature::from_slice(
            &URL_SAFE_NO_PAD
                .decode(request.headers()["x-tiaris-signature"].to_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let canonical = canonical_agent_payload(
            "POST",
            &signed_path,
            timestamp,
            request_id,
            &sha256_hex(&body),
        );
        signing
            .verifying_key()
            .verify(canonical.as_bytes(), &signature)
            .expect("signature covers the URL prefix and query sent on the wire");
        let unprefixed =
            canonical_agent_payload("POST", relative, timestamp, request_id, &sha256_hex(&body));
        assert!(
            signing
                .verifying_key()
                .verify(unprefixed.as_bytes(), &signature)
                .is_err()
        );
    }

    /// The root updater reads `manage-state.json` with a 1 MiB limit; one it
    /// cannot read holds back every Nest update. The cache inventories grow
    /// with the cache, so they keep their own file.
    #[tokio::test]
    async fn a_restarted_nest_keeps_its_cache_inventories_outside_the_state_file() {
        let root = temp_state_dir();
        let mut config = AppConfig::default();
        config.manage.state_path = root.join("manage-state.json");
        let state = AppState::new(config, managed_test_pool().await);
        let mut managed = ManagedState {
            device_id: Some("nest-123".into()),
            ..ManagedState::default()
        };
        let members = (1..=20_000)
            .map(|id| (id, format!("2026-11-23T10:00:00.{id:09}+00:00")))
            .collect();
        compact_report::content_generation(&mut managed, "inst", 7, members);
        managed.nest_cache_acknowledged = managed.nest_cache_content.clone();
        save_managed_state(&state, &managed).unwrap();
        let written = fs::metadata(&state.config.manage.state_path).unwrap().len();
        assert!(written < 1024 * 1024, "{written} bytes");

        let restarted = load_managed_state(&state).unwrap();
        assert_eq!(restarted.device_id.as_deref(), Some("nest-123"));
        assert_eq!(restarted.nest_cache_content, managed.nest_cache_content);
        assert!(compact_report::inventory_acknowledged(&restarted));

        // A state file from an earlier release still holds them itself.
        fs::remove_file(cache_inventories_path(&state.config)).unwrap();
        let mut earlier = serde_json::to_value(&managed).unwrap();
        earlier["nest_cache_content"] = json!(managed.nest_cache_content);
        earlier["nest_cache_acknowledged"] = json!(managed.nest_cache_acknowledged);
        fs::write(&state.config.manage.state_path, earlier.to_string()).unwrap();
        let updated = load_managed_state(&state).unwrap();
        assert!(compact_report::inventory_acknowledged(&updated));
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn managed_state_lock_is_adjacent_and_exclusive() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_state_dir();
        let mut config = AppConfig::default();
        config.manage.state_path = root.join("manage-state.json");
        assert_eq!(
            managed_state_lock_path(&config).unwrap(),
            root.join("manage-state.json.lock")
        );

        let lock_path = managed_state_lock_path(&config).unwrap();
        fs::write(&lock_path, []).unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o666)).unwrap();
        let first = acquire_managed_state_lock(&config).expect("acquire first state lock");
        assert_eq!(
            fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Model the descriptor copy that exists briefly between a concurrent
        // fork and exec. Dropping the guard must explicitly unlock even while
        // that inherited open-file description is still alive.
        let inherited = first
            .0
            .try_clone()
            .expect("duplicate state lock descriptor");
        assert!(acquire_managed_state_lock(&config).is_err());
        drop(first);
        let second = acquire_managed_state_lock(&config)
            .expect("state lock guard explicitly releases inherited descriptors");
        drop(inherited);
        assert!(acquire_managed_state_lock(&config).is_err());
        drop(second);
        acquire_managed_state_lock(&config).expect("state lock releases with file handle");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn managed_state_lock_rejects_symlinks_and_nonregular_paths() {
        use std::{
            ffi::CString,
            os::unix::{
                ffi::OsStrExt,
                fs::{PermissionsExt, symlink},
            },
            time::{Duration, Instant},
        };

        let root = temp_state_dir();
        let mut config = AppConfig::default();
        config.manage.state_path = root.join("manage-state.json");
        fs::create_dir_all(&root).unwrap();
        let lock_path = managed_state_lock_path(&config).unwrap();
        let target = root.join("unrelated-target");
        fs::write(&target, []).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&target, &lock_path).unwrap();

        assert!(acquire_managed_state_lock(&config).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644,
            "a rejected symlink must never chmod its target"
        );

        fs::remove_file(&lock_path).unwrap();
        fs::create_dir(&lock_path).unwrap();
        assert!(acquire_managed_state_lock(&config).is_err());

        fs::remove_dir(&lock_path).unwrap();
        let fifo = CString::new(lock_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert!(acquire_managed_state_lock(&config).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "opening a hostile FIFO must not block before metadata validation"
        );

        fs::remove_file(&lock_path).unwrap();
        let hard_link_target = root.join("hard-link-target");
        fs::write(&hard_link_target, []).unwrap();
        fs::hard_link(&hard_link_target, &lock_path).unwrap();
        assert!(acquire_managed_state_lock(&config).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_sync_backoff_grows_and_caps_at_normal_interval() {
        let config = ManageConfig {
            sync_interval_seconds: 30,
            ..ManageConfig::default()
        };

        assert_eq!(failed_sync_interval_seconds(&config, 1), 5);
        assert_eq!(failed_sync_interval_seconds(&config, 2), 10);
        assert_eq!(failed_sync_interval_seconds(&config, 3), 20);
        assert_eq!(failed_sync_interval_seconds(&config, 4), 30);
        assert_eq!(failed_sync_interval_seconds(&config, 100), 30);
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_nest_syncs_as_soon_as_manage_names_new_build_work() {
        let wake = tokio::sync::Notify::new();
        let asked = std::cell::Cell::new(0);
        let interval = Duration::from_secs(30);
        // Manage names a job new to this Nest at the second question.
        let started = tokio::time::Instant::now();
        wait_for_next_sync(started + interval, true, &wake, || {
            asked.set(asked.get() + 1);
            let new = asked.get() == 2;
            async move { new }
        })
        .await;
        assert_eq!(started.elapsed(), 2 * BUILD_WORK_PROBE_INTERVAL);
        // An older Manage is never asked: the Nest waits for its interval.
        let started = tokio::time::Instant::now();
        wait_for_next_sync(started + interval, false, &wake, || {
            asked.set(asked.get() + 1);
            async { true }
        })
        .await;
        assert_eq!(started.elapsed(), interval);
        assert_eq!(asked.get(), 2);
        // A build that ended starts the sync at once.
        wake.notify_one();
        let started = tokio::time::Instant::now();
        wait_for_next_sync(started + interval, true, &wake, || async { false }).await;
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[test]
    fn active_builds_accelerate_managed_status_sync() {
        assert_eq!(active_managed_sync_interval_seconds(30, true), 5);
        assert_eq!(active_managed_sync_interval_seconds(5, true), 5);
        assert_eq!(active_managed_sync_interval_seconds(30, false), 30);
    }

    #[test]
    fn reliability_incident_is_included_in_managed_report_state() {
        let reliability = serde_json::json!({
            "status": "degraded",
            "last_component": "dns",
            "total_repairs": 2
        });
        let state = boot_report_state(1, 0, Some(reliability));

        assert_eq!(
            state
                .pointer("/reliability/status")
                .and_then(|value| value.as_str()),
            Some("degraded")
        );
        assert_eq!(
            state
                .pointer("/reliability/total_repairs")
                .and_then(|value| value.as_u64()),
            Some(2)
        );
    }

    #[test]
    fn bounded_error_message_removes_line_breaks_and_caps_length() {
        let message = format!("{}\n{}", "x".repeat(300), "tail");
        let bounded = bounded_error_message(message);

        assert_eq!(bounded.chars().count(), 243);
        assert!(bounded.ends_with("..."));
        assert!(!bounded.contains('\n'));
    }

    #[test]
    fn managed_api_error_detail_is_bounded_and_redacts_secrets() {
        let body = serde_json::to_vec(&serde_json::json!({
            "error_code": "invalid_request",
            "error": format!("invalid report token=top-secret\n{}", "x".repeat(300)),
        }))
        .unwrap();

        let detail = managed_api_error_detail(&body).unwrap();

        assert!(detail.starts_with("invalid_request: invalid report token=[REDACTED]"));
        assert!(detail.ends_with("..."));
        assert!(!detail.contains("top-secret"));
        assert!(!detail.contains('\n'));
    }

    #[test]
    fn managed_api_error_detail_ignores_unstructured_bodies() {
        assert_eq!(managed_api_error_detail(b"not json"), None);
        assert_eq!(managed_api_error_detail(br#"{"error":42}"#), None);
    }

    #[test]
    fn managed_response_chunk_limit_allows_exact_size() {
        let mut body = b"1234".to_vec();

        append_bounded_response_chunk_with_limit(&mut body, b"56", 6, "test response").unwrap();

        assert_eq!(body, b"123456");
    }

    #[test]
    fn managed_response_chunk_limit_rejects_oversized_body() {
        let mut body = b"1234".to_vec();

        let err = append_bounded_response_chunk_with_limit(&mut body, b"567", 6, "test response")
            .unwrap_err();

        assert!(err.to_string().contains("exceeded 6 bytes"));
        assert_eq!(body, b"1234");
    }

    #[test]
    fn managed_profile_rejects_control_characters_in_name() {
        let mut profile = sample_profile("profile-1");
        profile.name = "Installer\nshell".to_string();

        let err = validate_profile(&profile).unwrap_err();

        assert!(err.to_string().contains("profile name"));
    }

    #[test]
    fn managed_profile_rejects_names_over_local_limit() {
        let mut profile = sample_profile("profile-1");
        profile.name = "x".repeat(121);

        let err = validate_profile(&profile).unwrap_err();

        assert!(err.to_string().contains("120 characters"));
    }

    #[test]
    fn managed_profile_rejects_oversized_description() {
        let mut profile = sample_profile("profile-1");
        profile.description = "x".repeat(MAX_PROFILE_DESCRIPTION_CHARS + 1);

        let err = validate_profile(&profile).unwrap_err();

        assert!(err.to_string().contains("description"));
    }

    #[test]
    fn managed_profile_rejects_oversized_raw_script() {
        let mut profile = sample_profile("profile-1");
        profile.profile_type = "custom_ipxe".to_string();
        profile.raw_script = Some("echo x\n".repeat((MAX_PROFILE_RAW_SCRIPT_BYTES / 7) + 1));

        let err = validate_profile(&profile).unwrap_err();

        assert!(err.to_string().contains("raw_script"));
    }

    #[test]
    fn managed_settings_are_normalized_and_clamped() {
        let mut app_config = AppConfig::default();
        app_config.server.public_base_url = "http://fallback.example".to_string();
        let settings = ManagedBootSettings {
            public_base_url: " http://boot.example/// ".to_string(),
            listen_addr: "127.0.0.1:9080".to_string(),
            tftp_root: "/srv/tiaris-nest/tftp-managed".to_string(),
            http_root: "/srv/tiaris-nest/www-managed".to_string(),
            bootloader_filename: " ipxe.efi ".to_string(),
            menu_timeout_ms: 1_000,
        };

        let normalized = normalize_managed_settings(&settings, &app_config).unwrap();

        assert_eq!(normalized.public_base_url, "http://boot.example");
        assert_eq!(normalized.bootloader_filename, "ipxe.efi");
        assert_eq!(normalized.menu_timeout_ms, 1_000);
    }

    #[test]
    fn managed_settings_use_local_public_base_url_when_blank() {
        let mut app_config = AppConfig::default();
        app_config.server.public_base_url = "http://fallback.example".to_string();
        let settings = ManagedBootSettings {
            public_base_url: "   ".to_string(),
            listen_addr: String::new(),
            tftp_root: String::new(),
            http_root: String::new(),
            bootloader_filename: String::new(),
            menu_timeout_ms: 0,
        };

        let normalized = normalize_managed_settings(&settings, &app_config).unwrap();

        assert_eq!(normalized.public_base_url, "http://fallback.example");
        assert_eq!(
            normalized.bootloader_filename,
            app_config.boot.bootloader_filename
        );
        assert_eq!(normalized.menu_timeout_ms, app_config.boot.menu_timeout_ms);
    }

    #[test]
    fn managed_appliance_keeps_its_reconciled_local_public_base_url() {
        let mut app_config = AppConfig::default();
        app_config.server.public_base_url = "http://192.0.2.20".to_string();
        let settings = ManagedBootSettings {
            public_base_url: "http://192.0.2.19".to_string(),
            listen_addr: String::new(),
            tftp_root: String::new(),
            http_root: String::new(),
            bootloader_filename: "snponly.efi".to_string(),
            menu_timeout_ms: 10_000,
        };

        let normalized = normalize_managed_settings_for_mode(&settings, &app_config, true).unwrap();

        assert_eq!(normalized.public_base_url, "http://192.0.2.20");
    }

    #[test]
    fn managed_settings_reject_invalid_runtime_values() {
        let app_config = AppConfig::default();
        let invalid_url = ManagedBootSettings {
            public_base_url: "http://boot.example/path?debug=true".to_string(),
            listen_addr: "127.0.0.1:8080".to_string(),
            tftp_root: "/srv/tiaris-nest/tftp".to_string(),
            http_root: "/srv/tiaris-nest/www".to_string(),
            bootloader_filename: "snponly.efi".to_string(),
            menu_timeout_ms: 10_000,
        };
        let invalid_loader = ManagedBootSettings {
            public_base_url: "http://boot.example".to_string(),
            listen_addr: "127.0.0.1:8080".to_string(),
            tftp_root: "/srv/tiaris-nest/tftp".to_string(),
            http_root: "/srv/tiaris-nest/www".to_string(),
            bootloader_filename: "../snponly.efi".to_string(),
            menu_timeout_ms: 10_000,
        };

        assert!(
            normalize_managed_settings(&invalid_url, &app_config)
                .unwrap_err()
                .to_string()
                .contains("public_base_url")
        );
        assert!(
            normalize_managed_settings(&invalid_loader, &app_config)
                .unwrap_err()
                .to_string()
                .contains("bootloader_filename")
        );
    }

    #[test]
    fn managed_config_rejects_duplicate_profile_ids() {
        let mut config = sample_boot_config();
        config.profiles.push(sample_profile("profile-1"));

        let err = validate_boot_config(&config).unwrap_err();

        assert!(
            err.to_string()
                .contains("duplicate managed boot profile id")
        );
    }

    #[test]
    fn managed_config_rejects_multiple_default_profiles() {
        let mut config = sample_boot_config();
        let mut first = sample_local_disk_profile("default-1");
        first.is_default = true;
        let mut second = sample_local_disk_profile("default-2");
        second.is_default = true;
        config.profiles = vec![first, second];
        config.clients.clear();

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("multiple default profiles"));
    }

    #[test]
    fn managed_config_rejects_unknown_client_profile_reference() {
        let mut config = sample_boot_config();
        config.clients[0].default_profile_id = Some("missing-profile".to_string());

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("unknown boot profile"));
    }

    #[test]
    fn managed_config_rejects_unassignable_client_profile_reference() {
        let mut config = sample_boot_config();
        config.profiles[0].enabled = false;

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("enabled profile"));

        let mut config = sample_boot_config();
        config.profiles[0].profile_type = "custom_ipxe".to_string();
        config.profiles[0].raw_script = None;

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("runnable boot action"));
    }

    #[test]
    fn managed_config_rejects_unassignable_default_profile() {
        let mut config = sample_boot_config();
        config.clients[0].default_profile_id = None;
        config.profiles[0].is_default = true;
        config.profiles[0].enabled = false;

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("enabled profile"));

        let mut config = sample_boot_config();
        config.clients[0].default_profile_id = None;
        config.profiles[0].is_default = true;
        config.profiles[0].profile_type = "custom_ipxe".to_string();
        config.profiles[0].raw_script = None;

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("runnable boot action"));
    }

    #[test]
    fn managed_config_rejects_oversized_client_metadata() {
        let mut config = sample_boot_config();
        config.clients[0].hostname = Some("x".repeat(MAX_DEVICE_HOSTNAME_CHARS + 1));

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("hostname"));

        let mut config = sample_boot_config();
        config.clients[0].serial_number = Some("x".repeat(MAX_DEVICE_SERIAL_CHARS + 1));

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("serial"));

        let mut config = sample_boot_config();
        config.clients[0].notes = "x".repeat(MAX_DEVICE_NOTES_CHARS + 1);

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("notes"));
    }

    #[test]
    fn managed_config_rejects_oversized_or_control_character_client_tags() {
        let mut config = sample_boot_config();
        config.clients[0].tags = (0..=MAX_DEVICE_TAGS)
            .map(|idx| format!("tag-{idx}"))
            .collect();

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("tags"));

        let mut config = sample_boot_config();
        config.clients[0].tags = vec!["rack\n1".to_string()];

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("tag"));
    }

    #[test]
    fn managed_config_rejects_too_many_profiles() {
        let mut config = sample_boot_config();
        config.profiles = (0..=MAX_MANAGED_PROFILES)
            .map(|idx| sample_profile(&format!("profile-{idx}")))
            .collect();

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("too many profiles"));
    }

    #[test]
    fn managed_config_rejects_duplicate_client_ids() {
        let mut config = sample_boot_config();
        config
            .clients
            .push(sample_client("client-1", "02:00:00:00:00:02", "profile-1"));

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("duplicate managed boot client id"));
    }

    #[test]
    fn managed_config_rejects_too_many_clients() {
        let mut config = sample_boot_config();
        config.clients = (0..=MAX_MANAGED_CLIENTS)
            .map(|idx| {
                sample_client(
                    &format!("client-{idx}"),
                    &format!(
                        "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
                        (idx >> 24) & 0xff,
                        (idx >> 16) & 0xff,
                        (idx >> 8) & 0xff,
                        idx & 0xff
                    ),
                    "profile-1",
                )
            })
            .collect();

        let err = validate_boot_config(&config).unwrap_err();

        assert!(err.to_string().contains("too many clients"));
    }

    #[test]
    fn managed_config_rejects_duplicate_client_macs() {
        let mut config = sample_boot_config();
        config
            .clients
            .push(sample_client("client-2", "02-00-00-00-00-01", "profile-1"));

        let err = validate_boot_config(&config).unwrap_err();

        assert!(
            err.to_string()
                .contains("duplicate managed boot client mac")
        );
    }

    #[test]
    fn managed_config_accepts_valid_profile_and_client_references() {
        let config = sample_boot_config();

        validate_boot_config(&config).unwrap();
    }

    #[tokio::test]
    async fn managed_sync_detects_unreported_known_profile_events() {
        let pool = managed_test_pool().await;
        let managed_profile = sample_profile("profile-1");
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[managed_profile], true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let profile_id: i64 = sqlx::query_scalar(
            "SELECT id FROM boot_profiles WHERE managed_profile_id = 'profile-1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let unknown = db::insert_boot_event(
            &pool,
            NewBootEvent {
                device_id: None,
                mac: Some("02:00:00:00:00:01".to_string()),
                serial_number: None,
                ip_address: None,
                user_agent: None,
                selected_profile_id: Some(profile_id),
                selected_profile_name: Some("Installer".to_string()),
                known_device: false,
            },
        )
        .await
        .unwrap();

        assert!(
            !has_unreported_known_profile_events(&pool, None)
                .await
                .unwrap()
        );
        assert!(
            !has_unreported_known_profile_events(&pool, Some(unknown.id))
                .await
                .unwrap()
        );
        let known = db::insert_boot_event(
            &pool,
            NewBootEvent {
                device_id: None,
                mac: Some("02:00:00:00:00:01".to_string()),
                serial_number: None,
                ip_address: None,
                user_agent: None,
                selected_profile_id: Some(profile_id),
                selected_profile_name: Some("Installer".to_string()),
                known_device: true,
            },
        )
        .await
        .unwrap();

        assert!(
            has_unreported_known_profile_events(&pool, Some(unknown.id))
                .await
                .unwrap()
        );
        assert!(
            !has_unreported_known_profile_events(&pool, Some(known.id))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn armed_one_time_inventory_is_ordered_before_the_client_cap() {
        let pool = managed_test_pool().await;
        let default_id = "00000000-0000-4000-8000-000000000101";
        let one_time_id = "00000000-0000-4000-8000-000000000102";
        let mut one_time = sample_profile(one_time_id);
        one_time.one_time = true;
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[sample_profile(default_id), one_time], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        let target_index = MAX_REPORT_CLIENTS;
        let clients = (0..=target_index)
            .map(|index| {
                let id = format!("00000000-0000-4000-8000-{index:012x}");
                let mac = format!(
                    "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
                    (index >> 24) & 0xff,
                    (index >> 16) & 0xff,
                    (index >> 8) & 0xff,
                    index & 0xff,
                );
                let mut client = sample_client(&id, &mac, default_id);
                client.last_seen_at = Some(if index == target_index {
                    "2020-01-01T00:00:00Z".to_string()
                } else {
                    "2026-07-22T00:00:00Z".to_string()
                });
                if index == target_index {
                    client.one_time_profile_id = Some(one_time_id.to_string());
                }
                client
            })
            .collect::<Vec<_>>();
        sync_clients(&mut tx, &clients, &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let reports = current_boot_client_reports(&pool).await.unwrap();
        let target_mac = format!(
            "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
            (target_index >> 24) & 0xff,
            (target_index >> 16) & 0xff,
            (target_index >> 8) & 0xff,
            target_index & 0xff,
        );
        assert_eq!(reports.len(), MAX_REPORT_CLIENTS + 1);
        assert_eq!(reports[0].mac, target_mac);
        assert!(
            reports
                .into_iter()
                .take(MAX_REPORT_CLIENTS)
                .any(|report| report.mac == target_mac)
        );
    }

    #[tokio::test]
    async fn boot_client_report_does_not_echo_desired_assignment_state() {
        let pool = managed_test_pool().await;
        let client_id = "00000000-0000-4000-8000-000000000101".to_string();
        let default_profile_id = "00000000-0000-4000-8000-000000000102".to_string();
        let one_time_profile_id = "00000000-0000-4000-8000-000000000103".to_string();
        let mut client = sample_client(&client_id, "02:00:00:00:10:01", &default_profile_id);
        client.one_time_profile_id = Some(one_time_profile_id.clone());
        let profiles = vec![
            sample_profile(&default_profile_id),
            sample_profile(&one_time_profile_id),
        ];
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles, true).await.unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &[client], &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let reports = current_boot_client_reports(&pool).await.unwrap();

        assert_eq!(reports.len(), 1);
        let report = serde_json::to_value(&reports[0]).unwrap();
        assert_eq!(report["mac"], "02:00:00:00:10:01");
        assert!(report.get("managed_client_id").is_none());
        assert!(report.get("default_profile_id").is_none());
        assert!(report.get("one_time_profile_id").is_none());
    }

    /// A network boot that would get the installer on the list's word asks
    /// Manage first: a computer that just finished installing restarts
    /// within seconds, sooner than the regular sync.
    #[tokio::test]
    async fn a_network_boot_learns_at_once_that_a_computer_finished_installing() {
        let root =
            std::env::temp_dir().join(format!("tiaris-nest-boot-refresh-{}", Uuid::new_v4()));
        let fingerprint = "a".repeat(64);
        let body = json!({
            "compatibility": {
                "protocol_version": TIARIS_COMPONENT_PROTOCOL_VERSION,
                "minimum_nest_protocol": 1,
                "maximum_nest_protocol": TIARIS_COMPONENT_PROTOCOL_VERSION,
                "manage_version": "0.1.0",
                "manage_release": "test",
            },
            "settings": {
                "public_base_url": "http://127.0.0.1",
                "listen_addr": "127.0.0.1:8080",
                "tftp_root": "/srv/tiaris-nest/tftp",
                "http_root": "/srv/tiaris-nest/www",
                "bootloader_filename": "ipxe.efi",
                "menu_timeout_ms": 10_000,
            },
            "profiles": [],
            "profiles_complete": true,
            "clients": [],
            "clients_complete": true,
            "machines": [{"fingerprint": fingerprint, "installed": true}],
            "machines_complete": true,
            "language": "nl",
        })
        .to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let manage = tokio::spawn(async move {
            let mut asked = 0;
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = vec![0u8; 8192];
                let read = socket.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]).to_string();
                assert!(
                    request.starts_with("GET /v1/agent/devices/nest-123/boot/config "),
                    "{request}"
                );
                asked += 1;
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                if asked == 2 {
                    break;
                }
            }
        });

        let mut config = AppConfig::default();
        config.manage.enabled = true;
        config.manage.api_url = format!("http://{address}");
        config.manage.organization_id = "org-123".to_string();
        config.manage.state_path = root.join("manage-state.json");
        config.paths.data_dir = root.join("data");
        let state = AppState::new(config, managed_test_pool().await);
        let signing = SigningKey::from_bytes(&[11_u8; 32]);
        write_secure_json(
            &state.config.manage.state_path,
            &ManagedState {
                device_id: Some("nest-123".to_string()),
                private_key_b64: Some(STANDARD.encode(signing.to_bytes())),
                ..ManagedState::default()
            },
        )
        .unwrap();
        let data_dir = &state.config.paths.data_dir;
        let identity = crate::boot_machines::BootIdentity {
            fingerprint: Some(fingerprint.clone()),
            ..Default::default()
        };
        // The last regular sync: still being installed.
        let installing = crate::boot_machines::Record {
            machines: [(fingerprint.clone(), false)].into(),
            machines_complete: true,
            ..Default::default()
        };
        crate::boot_machines::save(data_dir, &installing)
            .await
            .unwrap();

        assert_eq!(
            state.runtime_settings().menu_language,
            crate::boot::Language::English,
            "English until Manage names the organization's language"
        );
        assert!(refresh_boot_config(&state).await);
        assert_eq!(
            crate::boot_machines::load(data_dir).install_state(&identity),
            crate::boot_machines::InstallState::Installed
        );
        // The same answer names the organization's language for the menu.
        assert_eq!(
            state.runtime_settings().menu_language,
            crate::boot::Language::Dutch
        );

        // A second boot asks again: nothing newer was asked for since.
        crate::boot_machines::save(data_dir, &installing)
            .await
            .unwrap();
        assert!(refresh_boot_config(&state).await);
        assert_eq!(
            crate::boot_machines::load(data_dir).install_state(&identity),
            crate::boot_machines::InstallState::Installed
        );
        manage.await.unwrap();

        // Manage does not answer: the last list stands.
        crate::boot_machines::save(data_dir, &installing)
            .await
            .unwrap();
        assert!(!refresh_boot_config(&state).await);
        assert_eq!(
            crate::boot_machines::load(data_dir).install_state(&identity),
            crate::boot_machines::InstallState::NotInstalled
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn managed_sync_keeps_the_computer_each_reinstall_is_for() {
        let pool = managed_test_pool().await;
        let data_dir =
            std::env::temp_dir().join(format!("tiaris-nest-boot-machines-sync-{}", Uuid::new_v4()));
        let profile_id = "00000000-0000-4000-8000-000000000102";
        let fingerprint = "a".repeat(64);
        let mut armed = sample_client(
            "00000000-0000-4000-8000-000000000301",
            "02:00:00:00:30:01",
            profile_id,
        );
        armed.one_time_profile_id = Some(profile_id.to_string());
        armed.managed_device_id = Some("dev_laptop_a".to_string());
        armed.reinstall_request_id = Some("00000000-0000-4000-8000-000000000401".to_string());
        armed.reinstall_machine = Some(ManagedReinstallMachine {
            fingerprints: vec![fingerprint.clone(), "not hex".to_string()],
            required: true,
        });
        let mut config = sample_boot_config();
        config.profiles = vec![sample_profile(profile_id)];
        config.clients = vec![armed];
        config.machines = vec![ManagedBootMachine {
            fingerprint: "c".repeat(64),
            installed: true,
        }];
        config.machines_complete = true;

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &config.profiles, true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &config.clients, &profile_map, true)
            .await
            .unwrap();
        save_boot_machines(&data_dir, &mut tx, &config)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let record = crate::boot_machines::load(&data_dir);
        let named = &record.reinstalls["00000000-0000-4000-8000-000000000401"];
        assert_eq!(named.fingerprints, vec![fingerprint]);
        assert!(named.required);
        assert_eq!(record.machines.get(&"c".repeat(64)), Some(&true));
        assert!(record.machines_complete);

        // Once Manage withdraws the binding, the computer is forgotten too.
        config.clients[0].reinstall_request_id = None;
        config.clients[0].managed_device_id = None;
        config.clients[0].reinstall_machine = None;
        config.machines.clear();
        config.machines_complete = false;
        let mut tx = pool.begin().await.unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &config.clients, &profile_map, true)
            .await
            .unwrap();
        save_boot_machines(&data_dir, &mut tx, &config)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            crate::boot_machines::load(&data_dir),
            crate::boot_machines::Record::default()
        );
        std::fs::remove_dir_all(&data_dir).unwrap();
    }

    async fn synced_serials(pool: &SqlitePool) -> Vec<(String, Option<String>)> {
        sqlx::query_as("SELECT mac, serial_number FROM devices ORDER BY mac")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn managed_sync_keeps_the_boot_serial_when_manage_has_none_or_a_placeholder() {
        let pool = managed_test_pool().await;
        let profile_id = "00000000-0000-4000-8000-000000000102";
        for (mac, serial) in [
            ("02:00:00:00:20:01", "5CG1234AAA"),
            ("02:00:00:00:20:02", "5CG1234BBB"),
        ] {
            sqlx::query(
                "INSERT INTO devices (mac, serial_number, notes, tags, created_at, updated_at)
                 VALUES (?, ?, '', '[]', 'now', 'now')",
            )
            .bind(mac)
            .bind(serial)
            .execute(&pool)
            .await
            .unwrap();
        }
        let first = sample_client(
            "00000000-0000-4000-8000-000000000201",
            "02:00:00:00:20:01",
            profile_id,
        );
        let mut second = sample_client(
            "00000000-0000-4000-8000-000000000202",
            "02:00:00:00:20:02",
            profile_id,
        );
        second.serial_number = Some("Default string".to_string());

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[sample_profile(profile_id)], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &[first, second], &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        assert_eq!(
            synced_serials(&pool).await,
            vec![
                (
                    "02:00:00:00:20:01".to_string(),
                    Some("5CG1234AAA".to_string())
                ),
                (
                    "02:00:00:00:20:02".to_string(),
                    Some("5CG1234BBB".to_string())
                ),
            ]
        );
    }

    #[tokio::test]
    async fn managed_sync_moves_a_serial_between_rows_without_failing() {
        let pool = managed_test_pool().await;
        let profile_id = "00000000-0000-4000-8000-000000000102";
        sqlx::query(
            "INSERT INTO devices (mac, serial_number, notes, tags, created_at, updated_at)
             VALUES ('02:00:00:00:21:01', '5CG1234AAA', '', '[]', 'now', 'now')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut owner = sample_client(
            "00000000-0000-4000-8000-000000000301",
            "02:00:00:00:21:02",
            profile_id,
        );
        owner.serial_number = Some("5CG1234AAA".to_string());

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[sample_profile(profile_id)], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &[owner], &profile_map, false)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        assert_eq!(
            synced_serials(&pool).await,
            vec![
                ("02:00:00:00:21:01".to_string(), None),
                (
                    "02:00:00:00:21:02".to_string(),
                    Some("5CG1234AAA".to_string())
                ),
            ]
        );
    }

    #[tokio::test]
    async fn managed_sync_survives_two_clients_with_the_same_serial() {
        let pool = managed_test_pool().await;
        let profile_id = "00000000-0000-4000-8000-000000000102";
        let mut first = sample_client(
            "00000000-0000-4000-8000-000000000401",
            "02:00:00:00:22:01",
            profile_id,
        );
        first.serial_number = Some("5CG1234AAA".to_string());
        let mut second = sample_client(
            "00000000-0000-4000-8000-000000000402",
            "02:00:00:00:22:02",
            profile_id,
        );
        second.serial_number = Some("5CG1234AAA".to_string());

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[sample_profile(profile_id)], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &[first, second], &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        assert_eq!(
            synced_serials(&pool).await,
            vec![
                ("02:00:00:00:22:01".to_string(), None),
                (
                    "02:00:00:00:22:02".to_string(),
                    Some("5CG1234AAA".to_string())
                ),
            ]
        );
    }

    #[tokio::test]
    async fn managed_sync_clears_stale_default_when_control_plane_has_none() {
        let pool = managed_test_pool().await;
        let profile = sample_profile("profile-1");
        let mut tx = pool.begin().await.unwrap();

        sync_profiles(&mut tx, &[profile], true).await.unwrap();
        tx.commit().await.unwrap();

        let default_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM boot_profiles WHERE is_default = 1")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(default_count, 0);
    }

    #[tokio::test]
    async fn managed_sync_preserves_omitted_profiles_when_window_incomplete() {
        let pool = managed_test_pool().await;
        let profiles = vec![sample_profile("profile-1"), sample_profile("profile-2")];
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles, true).await.unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles[..1], false).await.unwrap();
        tx.commit().await.unwrap();

        let profile_ids: Vec<String> = sqlx::query_scalar(
            "SELECT managed_profile_id FROM boot_profiles
             WHERE managed_profile_id IS NOT NULL
             ORDER BY managed_profile_id ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(profile_ids, vec!["profile-1", "profile-2"]);
    }

    #[tokio::test]
    async fn managed_sync_prunes_omitted_profiles_when_snapshot_complete() {
        let pool = managed_test_pool().await;
        let profiles = vec![sample_profile("profile-1"), sample_profile("profile-2")];
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles, true).await.unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles[..1], true).await.unwrap();
        tx.commit().await.unwrap();

        let profile_ids: Vec<String> = sqlx::query_scalar(
            "SELECT managed_profile_id FROM boot_profiles
             WHERE managed_profile_id IS NOT NULL
             ORDER BY managed_profile_id ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(profile_ids, vec!["profile-1"]);
    }

    #[tokio::test]
    async fn managed_sync_deletes_tombstoned_profiles_when_window_incomplete() {
        let pool = managed_test_pool().await;
        let profiles = vec![sample_profile("profile-1"), sample_profile("profile-2")];
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &profiles, true).await.unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sync_deleted_profiles(&mut tx, &["profile-2".to_string()])
            .await
            .unwrap();
        sync_profiles(&mut tx, &profiles[..1], false).await.unwrap();
        tx.commit().await.unwrap();

        let profile_ids: Vec<String> = sqlx::query_scalar(
            "SELECT managed_profile_id FROM boot_profiles
             WHERE managed_profile_id IS NOT NULL
             ORDER BY managed_profile_id ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(profile_ids, vec!["profile-1"]);
    }

    #[tokio::test]
    async fn managed_sync_preserves_omitted_clients_when_window_incomplete() {
        let pool = managed_test_pool().await;
        let managed_profile = sample_profile("profile-1");
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[managed_profile], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        let clients = vec![
            sample_client("client-1", "02:00:00:00:20:01", "profile-1"),
            sample_client("client-2", "02:00:00:00:20:02", "profile-1"),
        ];
        sync_clients(&mut tx, &clients, &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &clients[..1], &profile_map, false)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let client_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE managed_client_id IS NOT NULL")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(client_count, 2);
    }

    #[tokio::test]
    async fn managed_sync_prunes_omitted_clients_when_snapshot_complete() {
        let pool = managed_test_pool().await;
        let managed_profile = sample_profile("profile-1");
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[managed_profile], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        let clients = vec![
            sample_client("client-1", "02:00:00:00:21:01", "profile-1"),
            sample_client("client-2", "02:00:00:00:21:02", "profile-1"),
        ];
        sync_clients(&mut tx, &clients, &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &clients[..1], &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let client_ids: Vec<String> = sqlx::query_scalar(
            "SELECT managed_client_id FROM devices
             WHERE managed_client_id IS NOT NULL
             ORDER BY managed_client_id ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(client_ids, vec!["client-1"]);
    }

    #[tokio::test]
    async fn managed_sync_deletes_tombstoned_clients_when_window_incomplete() {
        let pool = managed_test_pool().await;
        let managed_profile = sample_profile("profile-1");
        let mut tx = pool.begin().await.unwrap();
        sync_profiles(&mut tx, &[managed_profile], true)
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        let clients = vec![
            sample_client("client-1", "02:00:00:00:22:01", "profile-1"),
            sample_client("client-2", "02:00:00:00:22:02", "profile-1"),
        ];
        sync_clients(&mut tx, &clients, &profile_map, true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let mut tx = pool.begin().await.unwrap();
        sync_deleted_clients(&mut tx, &["client-2".to_string()])
            .await
            .unwrap();
        let profile_map = managed_profile_map(&mut tx).await.unwrap();
        sync_clients(&mut tx, &clients[..1], &profile_map, false)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let client_ids: Vec<String> = sqlx::query_scalar(
            "SELECT managed_client_id FROM devices
             WHERE managed_client_id IS NOT NULL
             ORDER BY managed_client_id ASC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();

        assert_eq!(client_ids, vec!["client-1"]);
    }

    #[test]
    fn managed_config_rejects_duplicate_deleted_client_ids() {
        let mut config = sample_boot_config();
        config.deleted_client_ids = vec!["client-2".to_string(), "client-2".to_string()];

        let err = validate_boot_config(&config).unwrap_err();

        assert!(
            err.to_string()
                .contains("duplicate deleted managed boot client id")
        );
    }

    #[test]
    fn managed_config_rejects_duplicate_deleted_profile_ids() {
        let mut config = sample_boot_config();
        config.deleted_profile_ids = vec!["profile-2".to_string(), "profile-2".to_string()];

        let err = validate_boot_config(&config).unwrap_err();

        assert!(
            err.to_string()
                .contains("duplicate deleted managed boot profile id")
        );
    }

    #[tokio::test]
    async fn managed_sync_prunes_unreferenced_seeded_local_disk_profile() {
        let pool = managed_test_pool().await;
        let managed_local = sample_local_disk_profile("managed-local");
        let mut tx = pool.begin().await.unwrap();

        sync_profiles(&mut tx, &[managed_local], true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let seed_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM boot_profiles
             WHERE managed_profile_id IS NULL
               AND profile_type = 'local_disk'
               AND name = 'Local disk'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let managed_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM boot_profiles
             WHERE managed_profile_id = 'managed-local'
               AND profile_type = 'local_disk'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(seed_count, 0);
        assert_eq!(managed_count, 1);
    }

    #[tokio::test]
    async fn managed_sync_preserves_referenced_seeded_local_disk_profile() {
        let pool = managed_test_pool().await;
        let seed_id: i64 = sqlx::query_scalar(
            "SELECT id FROM boot_profiles
             WHERE managed_profile_id IS NULL
               AND profile_type = 'local_disk'
               AND name = 'Local disk'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        db::create_device(
            &pool,
            CreateDeviceRequest {
                mac: "02:00:00:00:10:00".to_string(),
                hostname: None,
                serial_number: None,
                notes: None,
                tags: None,
                default_profile_id: Some(seed_id),
                one_time_profile_id: None,
            },
        )
        .await
        .unwrap();
        let managed_local = sample_local_disk_profile("managed-local");
        let mut tx = pool.begin().await.unwrap();

        sync_profiles(&mut tx, &[managed_local], true)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let seed_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM boot_profiles
             WHERE id = ?",
        )
        .bind(seed_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(seed_count, 1);
    }

    #[test]
    fn managed_http_timeout_is_clamped() {
        assert_eq!(bounded_http_timeout_seconds(0), 1);
        assert_eq!(bounded_http_timeout_seconds(30), 30);
        assert_eq!(bounded_http_timeout_seconds(600), 300);
    }

    #[test]
    fn nest_capabilities_report_build_and_cache() {
        assert_eq!(
            nest_capabilities_for_mode(true, false),
            vec![
                "boot_v1",
                "builder_v1",
                "blueprint_builder_v2",
                "blueprint_wallpaper_v1",
                "cache_v1",
                "installer_target_build_v2",
                "installer_target_build_v3",
                "cache_replica_v1",
                "workstation_netboot_v1",
                "workstation_netboot_transport_v1",
                "nest_boot_grant_v1",
                "pxe_proxy_v1"
            ]
        );
    }

    #[test]
    fn upload_capability_requires_explicit_manage_support() {
        // A Manage that does not know `software_cache_upload_v1` rejects the
        // whole report, so Nest advertises it only when Manage says it may.
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let newer: AgentNestConfigResponse =
            serde_json::from_value(json!({"software_cache_upload_supported": true})).unwrap();
        let support = |desired: &AgentNestConfigResponse| PeerReportSupport {
            uploads: desired.software_cache_upload_supported,
            when_idle: false,
            site_check: false,
            assist_turn: false,
            network_reconfigure: false,
            boot_machine_identity: false,
            update_replace: false,
            compact: false,
        };
        let legacy = nest_capabilities(false, support(&older));
        let modern = nest_capabilities(false, support(&newer));
        assert!(!legacy.contains(&crate::software_cache_upload::CAPABILITY));
        assert!(modern.contains(&crate::software_cache_upload::CAPABILITY));
        assert_eq!(modern.len(), legacy.len() + 1);
    }

    #[test]
    fn site_check_lane_requires_explicit_manage_support() {
        // A Manage that does not know `site_check_v1` rejects the whole
        // report, so Nest sends the capability and lane only when it may.
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let newer: AgentNestConfigResponse = serde_json::from_value(json!({
            "site_check_supported": true,
            "site_check": {"requested_at": "2026-11-14T10:00:00Z", "directories": []}
        }))
        .unwrap();
        assert!(!older.site_check_supported && older.site_check.is_none());
        assert!(newer.site_check_supported && newer.site_check.is_some());
        let support = |site_check| PeerReportSupport {
            uploads: false,
            when_idle: false,
            site_check,
            assist_turn: false,
            network_reconfigure: false,
            boot_machine_identity: false,
            update_replace: false,
            compact: false,
        };
        assert!(!nest_capabilities(false, support(false)).contains(&crate::site_check::CAPABILITY));
        assert!(nest_capabilities(false, support(true)).contains(&crate::site_check::CAPABILITY));
        // A stored contract from before the lane existed keeps it off.
        let stored: PeerContract = serde_json::from_value(json!({
            "supports_scheduling": true, "accepts_uploads": true, "accepts_usb_installer": true,
            "runtime_epoch": true, "report_protocol": 1
        }))
        .unwrap();
        assert!(!stored.accepts_site_check);
    }

    #[test]
    fn turn_report_requires_manage_and_appliance_support() {
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let modern: AgentNestConfigResponse =
            serde_json::from_value(json!({"assist_turn_supported": true})).unwrap();
        assert!(!older.assist_turn_supported);
        for (desired, shipped, expected) in [
            (&modern, true, true),
            (&modern, false, false),
            (&older, true, false),
        ] {
            let peer = PeerReportSupport {
                assist_turn: desired.assist_turn_supported && shipped,
                ..Default::default()
            };
            assert_eq!(
                nest_capabilities(false, peer).contains(&crate::assist_turn::CAPABILITY),
                expected
            );
        }
    }

    #[test]
    fn network_reconfigure_requires_manage_and_appliance_support() {
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let modern: AgentNestConfigResponse =
            serde_json::from_value(json!({"network_reconfigure_supported": true})).unwrap();
        assert!(!older.network_reconfigure_supported);
        for (desired, shipped, expected) in [
            (&modern, true, true),
            (&modern, false, false),
            (&older, true, false),
        ] {
            let peer = PeerReportSupport {
                network_reconfigure: desired.network_reconfigure_supported && shipped,
                ..Default::default()
            };
            assert_eq!(
                nest_capabilities(false, peer).contains(&crate::network_reconfigure::CAPABILITY),
                expected
            );
        }
    }

    #[test]
    fn boot_machine_identity_capability_requires_manage_support() {
        // An older Manage rejects a report that lists an unknown capability.
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let newer: AgentNestConfigResponse =
            serde_json::from_value(json!({"boot_machine_identity_supported": true})).unwrap();
        assert!(!older.boot_machine_identity_supported);
        assert!(newer.boot_machine_identity_supported);
        let support = |boot_machine_identity| PeerReportSupport {
            uploads: false,
            when_idle: false,
            site_check: false,
            assist_turn: false,
            network_reconfigure: false,
            boot_machine_identity,
            update_replace: false,
            compact: false,
        };
        assert!(
            !nest_capabilities(false, support(false)).contains(&crate::boot_machines::CAPABILITY)
        );
        assert!(
            nest_capabilities(false, support(true)).contains(&crate::boot_machines::CAPABILITY)
        );
        let stored: PeerContract = serde_json::from_value(json!({
            "supports_scheduling": true, "accepts_uploads": true, "accepts_usb_installer": true,
            "runtime_epoch": true, "report_protocol": 1
        }))
        .unwrap();
        assert!(!stored.accepts_boot_machine_identity);
    }

    #[test]
    fn a_refusal_for_a_replaced_or_removed_nest_is_recognised() {
        use crate::console_status::Retirement;
        assert_eq!(
            retirement_from_refusal(
                br#"{"error":"this Nest was replaced by another Nest in Tiaris","error_code":"forbidden","diagnostic_code":"nest_replaced"}"#
            ),
            Some(Retirement::Replaced)
        );
        assert_eq!(
            retirement_from_refusal(
                br#"{"error_code":"forbidden","diagnostic_code":"nest_removed"}"#
            ),
            Some(Retirement::Removed)
        );
        assert_eq!(
            retirement_from_refusal(
                br#"{"error":"invalid signature","error_code":"unauthorized"}"#
            ),
            None
        );
        assert_eq!(retirement_from_refusal(b"not json"), None);
    }

    #[test]
    fn the_retired_usb_installer_field_stays_in_the_saved_contract() {
        // An older Nest that rolls back requires the field; a contract saved
        // without it still loads.
        let contract = peer_contract_after_failed_fetch(None, None, 0);
        let saved = serde_json::to_value(contract).unwrap();
        assert_eq!(saved["accepts_usb_installer"], json!(false));
        let stored: PeerContract = serde_json::from_value(json!({
            "supports_scheduling": true, "accepts_uploads": true,
            "runtime_epoch": true, "report_protocol": 1
        }))
        .unwrap();
        assert!(!stored.accepts_usb_installer);
    }

    #[test]
    fn scheduling_capability_requires_explicit_manage_support() {
        let older: AgentNestConfigResponse = serde_json::from_value(json!({})).unwrap();
        let newer: AgentNestConfigResponse =
            serde_json::from_value(json!({"update_schedule_supported":true})).unwrap();
        let legacy = nest_capabilities_for_mode(older.update_schedule_supported, true);
        let modern = nest_capabilities_for_mode(newer.update_schedule_supported, true);
        assert!(!legacy.contains(&crate::appliance::schedule::CAPABILITY));
        assert!(modern.contains(&crate::appliance::schedule::CAPABILITY));
        assert_eq!(
            modern
                .into_iter()
                .filter(|cap| *cap != crate::appliance::schedule::CAPABILITY)
                .collect::<Vec<_>>(),
            legacy
        );
    }

    #[test]
    fn when_idle_capability_requires_manage_support_and_scheduling() {
        // A Manage that does not know `appliance_update_when_idle_v1` rejects
        // the whole report, so Nest advertises it only when Manage says so.
        let older: AgentNestConfigResponse =
            serde_json::from_value(json!({"update_schedule_supported":true})).unwrap();
        let newer: AgentNestConfigResponse = serde_json::from_value(
            json!({"update_schedule_supported":true,"update_when_idle_supported":true}),
        )
        .unwrap();
        assert!(!older.update_when_idle_supported && newer.update_when_idle_supported);
        let idle = crate::appliance::schedule::WHEN_IDLE_CAPABILITY;
        let scheduling = || vec![crate::appliance::schedule::CAPABILITY];
        for (supported, base, expected) in [
            (false, scheduling(), false),
            (true, scheduling(), true),
            (true, vec![], false),
        ] {
            let mut capabilities = base;
            push_when_idle_capability(&mut capabilities, supported);
            assert_eq!(capabilities.contains(&idle), expected);
        }
        // Contracts persisted before this field existed read as unsupported;
        // a field a later release retired (state backup chunks) is ignored.
        let stored: PeerContract = serde_json::from_value(json!({
            "supports_scheduling": true, "accepts_uploads": true,
            "accepts_usb_installer": true, "runtime_epoch": true, "report_protocol": 1,
            "accepts_state_backup_chunks": true
        }))
        .unwrap();
        assert!(!stored.accepts_when_idle);
    }

    #[test]
    fn nest_build_reports_serialize_required_rejection_code_for_normal_and_rejected_jobs() {
        let normal = serde_json::to_value(NestBuildJobReport::from(sample_build_job(""))).unwrap();
        let normal = normal.as_object().unwrap();
        assert_eq!(normal.get("rejection_code"), Some(&Value::Null));

        let rejected = serde_json::to_value(NestBuildJobReport::from(sample_build_job(
            "protected_material",
        )))
        .unwrap();
        assert_eq!(rejected["rejection_code"], "protected_material");
    }

    #[test]
    fn nest_report_size_trimming_preserves_required_rejection_code_shape() {
        let mut normal = NestBuildJobReport::from(sample_build_job(""));
        normal.logs = "normal build log".repeat(256);
        let mut rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        rejected.logs = "rejected build log".repeat(256);
        let report = sample_nest_report(vec![normal, rejected]);
        let original_bytes = serialize_nest_report_body(&report).unwrap();

        let (trimmed, trimmed_bytes) = fit_nest_report_body(
            report,
            original_bytes.len() - 1,
            NestReportPriority::ActiveBuilds,
        )
        .unwrap();

        assert_eq!(trimmed.build_jobs.len(), 2);
        assert!(trimmed.build_jobs.iter().all(|job| job.logs.is_empty()));
        let value: Value = serde_json::from_slice(&trimmed_bytes).unwrap();
        let jobs = value["build_jobs"].as_array().unwrap();
        assert_eq!(
            jobs[0].as_object().unwrap().get("rejection_code"),
            Some(&Value::Null)
        );
        assert_eq!(jobs[1]["rejection_code"], "protected_material");
    }

    #[test]
    fn software_update_findings_go_before_build_and_cache_evidence() {
        let mut job = NestBuildJobReport::from(sample_build_job(""));
        job.logs.clear();
        let mut with_findings = sample_nest_report(vec![job]);
        with_findings.cache_artifacts = vec![sample_cache_artifact("x".repeat(1024))];
        let evidence_bytes = serialize_nest_report_body(&with_findings).unwrap();
        with_findings.software_update_findings =
            Some(vec![crate::software_updates::findings::FindingReport {
                commit: "6f06d204d8f2d8761d9da78778745974a3216381".into(),
                blueprint_revision_id: "aaaaaaaa-bbbb-4ccc-8ddd-000000000004".into(),
                scanned_at: "2026-10-31T05:10:00Z".into(),
                advisories: Vec::new(),
                package_delivery: Vec::new(),
            }]);

        let (trimmed, trimmed_bytes) = fit_nest_report_body(
            with_findings,
            evidence_bytes.len(),
            NestReportPriority::ActiveBuilds,
        )
        .unwrap();

        assert!(trimmed.software_update_findings.is_none());
        assert_eq!(trimmed.build_jobs.len(), 1);
        assert_eq!(trimmed.cache_artifacts.len(), 1);
        assert_eq!(trimmed_bytes, evidence_bytes);
    }

    #[test]
    fn pathological_cache_inventory_cannot_starve_terminal_build_evidence() {
        let mut succeeded = NestBuildJobReport::from(sample_build_job(""));
        succeeded.status = "succeeded".to_string();
        succeeded.progress_percent = Some(100);
        succeeded.completed_at = Some("2026-08-10T18:01:00Z".to_string());
        let rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        let mut report = sample_nest_report(vec![succeeded, rejected]);
        report.cache_artifacts = vec![sample_cache_artifact("x".repeat(64 * 1024))];

        let mut terminal_evidence_only = report.clone();
        terminal_evidence_only.cache_artifacts.clear();
        terminal_evidence_only.cache_artifacts_complete = false;
        let terminal_evidence_bytes = serialize_nest_report_body(&terminal_evidence_only).unwrap();

        let (trimmed, trimmed_bytes) = fit_nest_report_body(
            report,
            terminal_evidence_bytes.len(),
            NestReportPriority::TerminalBuilds,
        )
        .unwrap();

        assert_eq!(trimmed.build_jobs.len(), 2);
        assert!(trimmed.cache_artifacts.is_empty());
        assert!(!trimmed.cache_artifacts_complete);
        assert_eq!(trimmed_bytes, terminal_evidence_bytes);
    }

    #[test]
    fn oversized_build_reports_drop_ordinary_terminal_evidence_before_rejections() {
        let mut succeeded = NestBuildJobReport::from(sample_build_job(""));
        succeeded.status = "succeeded".to_string();
        succeeded.progress_percent = Some(100);
        succeeded.completed_at = Some("2026-08-10T18:01:00Z".to_string());
        succeeded.cache_metadata = json!({"oversized": "x".repeat(64 * 1024)});
        let rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        let rejection_only = sample_nest_report(vec![rejected.clone()]);
        let rejection_only_bytes = serialize_nest_report_body(&rejection_only).unwrap();
        let report = sample_nest_report(vec![succeeded, rejected]);

        let (trimmed, trimmed_bytes) = fit_nest_report_body(
            report,
            rejection_only_bytes.len(),
            NestReportPriority::ActiveBuilds,
        )
        .unwrap();

        assert_eq!(trimmed.build_jobs.len(), 1);
        assert_eq!(
            trimmed.build_jobs[0].rejection_code.as_deref(),
            Some("protected_material")
        );
        assert_eq!(trimmed_bytes, rejection_only_bytes);
    }

    #[test]
    fn accepted_oversized_reports_rotate_terminal_and_cache_evidence_to_convergence() {
        let mut active = NestBuildJobReport::from(sample_build_job(""));
        active.local_id = 800;
        active.status = "running".to_string();
        let mut rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        rejected.local_id = 900;
        let protected = vec![active.clone(), rejected.clone()];

        let terminals = (1..=3)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job(""));
                report.local_id = local_id;
                report.status = "succeeded".to_string();
                report.progress_percent = Some(100);
                report.completed_at = Some("2026-08-10T18:01:00Z".to_string());
                report.cache_metadata = json!({"padding": "t".repeat(64 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let artifacts = (11..=13)
            .map(|local_id| {
                let mut artifact = sample_cache_artifact("a".repeat(64 * 1024));
                artifact.local_id = local_id;
                artifact
            })
            .collect::<Vec<_>>();

        let mut one_terminal = sample_nest_report(
            protected
                .iter()
                .cloned()
                .chain(terminals.iter().take(1).cloned())
                .collect(),
        );
        one_terminal.cache_artifacts_complete = false;
        let terminal_budget = serialize_nest_report_body(&one_terminal).unwrap().len();
        let mut one_artifact = sample_nest_report(protected.clone());
        one_artifact.cache_artifacts = artifacts.iter().take(1).cloned().collect();
        one_artifact.cache_artifacts_complete = false;
        let artifact_budget = serialize_nest_report_body(&one_artifact).unwrap().len();
        let max_bytes = terminal_budget.max(artifact_budget);

        let mut managed = ManagedState::default();
        let mut seen_active = false;
        let mut seen_rejected = false;
        let mut seen_terminals = HashSet::new();
        let mut seen_artifacts = HashSet::new();
        for _ in 0..12 {
            let build_jobs = select_build_job_reports(
                protected
                    .iter()
                    .cloned()
                    .chain(terminals.iter().cloned())
                    .collect(),
                managed.nest_active_report_cursor,
                managed.nest_rejection_report_cursor,
                managed.nest_terminal_report_cursor,
                MAX_REPORT_BUILD_JOBS,
                NestReportPriority::from_round(managed.nest_report_rotation_round),
            )
            .unwrap();
            let cache_artifacts = rotate_report_items_after_cursor(
                artifacts.clone(),
                managed.nest_cache_artifact_report_cursor,
                |artifact| artifact.local_id,
            );
            let mut report = sample_nest_report(build_jobs);
            report.cache_artifacts = cache_artifacts;
            let (sent, _) = fit_nest_report_body(
                report,
                max_bytes,
                NestReportPriority::from_round(managed.nest_report_rotation_round),
            )
            .unwrap();

            seen_active |= sent
                .build_jobs
                .iter()
                .any(|job| job.local_id == active.local_id);
            seen_rejected |= sent
                .build_jobs
                .iter()
                .any(|job| job.local_id == rejected.local_id);
            seen_terminals.extend(
                sent.build_jobs
                    .iter()
                    .filter(|job| nest_build_job_is_terminal(job) && job.rejection_code.is_none())
                    .map(|job| job.local_id),
            );
            seen_artifacts.extend(
                sent.cache_artifacts
                    .iter()
                    .map(|artifact| artifact.local_id),
            );

            // Cursors advance only after an accepted receipt and survive the
            // managed-state save/load boundary between syncs.
            advance_nest_report_rotation(&mut managed, &sent);
            managed = serde_json::from_value(serde_json::to_value(managed).unwrap()).unwrap();
        }

        assert!(seen_active);
        assert!(seen_rejected);
        assert_eq!(seen_terminals, HashSet::from([1, 2, 3]));
        assert_eq!(seen_artifacts, HashSet::from([11, 12, 13]));
    }

    #[test]
    fn repeated_over_budget_active_reports_expose_every_managed_job() {
        let active = (1..=8)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job(""));
                report.local_id = local_id;
                report.status = "running".to_string();
                report.build_spec = json!({"padding": "b".repeat(64 * 1024)});
                report.cache_metadata = json!({"padding": "m".repeat(64 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let mut rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        rejected.local_id = 900;
        let mut two_active =
            sample_nest_report(vec![active[0].clone(), active[1].clone(), rejected.clone()]);
        two_active.cache_artifacts_complete = false;
        let max_bytes = serialize_nest_report_body(&two_active).unwrap().len();
        let mut managed = ManagedState::default();
        let mut seen_active = HashSet::new();
        let mut seen_rejected = false;

        for _ in 0..8 {
            let priority = NestReportPriority::from_round(managed.nest_report_rotation_round);
            let selected = select_build_job_reports(
                active
                    .iter()
                    .cloned()
                    .chain(std::iter::once(rejected.clone()))
                    .collect(),
                managed.nest_active_report_cursor,
                managed.nest_rejection_report_cursor,
                managed.nest_terminal_report_cursor,
                MAX_REPORT_BUILD_JOBS,
                priority,
            )
            .unwrap();
            let mut report = sample_nest_report(selected);
            report.cache_artifacts_complete = false;
            let (sent, _) = fit_nest_report_body(report, max_bytes, priority).unwrap();

            seen_rejected |= sent
                .build_jobs
                .iter()
                .any(|job| job.local_id == rejected.local_id);
            seen_active.extend(
                sent.build_jobs
                    .iter()
                    .filter(|job| !nest_build_job_is_terminal(job))
                    .map(|job| job.local_id),
            );
            advance_nest_report_rotation(&mut managed, &sent);
        }

        assert_eq!(seen_active, HashSet::from([1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(seen_rejected);
    }

    #[test]
    fn repeated_over_budget_rejection_reports_expose_every_refused_job() {
        let rejected = (1..=8)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job("protected_material"));
                report.local_id = local_id;
                // A job accepted into an older queued row can retain these
                // large fields when later converted into a rejection.
                report.build_spec = json!({"padding": "b".repeat(64 * 1024)});
                report.cache_metadata = json!({"padding": "m".repeat(64 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let mut two_rejections = sample_nest_report(vec![rejected[0].clone(), rejected[1].clone()]);
        two_rejections.cache_artifacts_complete = false;
        let max_bytes = serialize_nest_report_body(&two_rejections).unwrap().len();
        let mut managed = ManagedState::default();
        let mut seen = HashSet::new();

        for _ in 0..8 {
            let priority = NestReportPriority::from_round(managed.nest_report_rotation_round);
            let selected = select_build_job_reports(
                rejected.clone(),
                managed.nest_active_report_cursor,
                managed.nest_rejection_report_cursor,
                managed.nest_terminal_report_cursor,
                MAX_REPORT_BUILD_JOBS,
                priority,
            )
            .unwrap();
            let mut report = sample_nest_report(selected);
            report.cache_artifacts_complete = false;
            let (sent, _) = fit_nest_report_body(report, max_bytes, priority).unwrap();
            assert!(!sent.build_jobs.is_empty());
            assert!(
                sent.build_jobs
                    .iter()
                    .all(|job| job.rejection_code.is_some())
            );
            seen.extend(sent.build_jobs.iter().map(|job| job.local_id));
            advance_nest_report_rotation(&mut managed, &sent);
        }

        assert_eq!(seen, HashSet::from([1, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[test]
    fn missing_cursor_rows_continue_from_the_monotonic_id_watermark() {
        let artifacts = [5, 3, 2]
            .into_iter()
            .map(|local_id| {
                let mut artifact = sample_cache_artifact(String::new());
                artifact.local_id = local_id;
                artifact
            })
            .collect();
        let rotated = rotate_report_items_after_cursor(artifacts, Some(4), |item| item.local_id);
        assert_eq!(
            rotated
                .iter()
                .map(|artifact| artifact.local_id)
                .collect::<Vec<_>>(),
            vec![3, 2, 5]
        );

        let mut remaining = (1..=5)
            .map(|local_id| {
                let mut artifact = sample_cache_artifact(String::new());
                artifact.local_id = local_id;
                artifact
            })
            .collect::<Vec<_>>();
        let mut cursor = None;
        let mut sent = Vec::new();
        while !remaining.is_empty() {
            let page =
                rotate_report_items_after_cursor(remaining.clone(), cursor, |item| item.local_id);
            let next = page[0].local_id;
            sent.push(next);
            cursor = Some(next);
            // Simulate retention deleting the exact acknowledged cursor row.
            remaining.retain(|artifact| artifact.local_id != next);
        }
        assert_eq!(sent, vec![5, 4, 3, 2, 1]);
    }

    #[test]
    fn one_build_report_slot_rotates_across_active_rejected_and_terminal_classes() {
        let mut active = NestBuildJobReport::from(sample_build_job(""));
        active.local_id = 1;
        let mut rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        rejected.local_id = 2;
        let mut terminal = NestBuildJobReport::from(sample_build_job(""));
        terminal.local_id = 3;
        terminal.status = "succeeded".to_string();
        let source = vec![active, rejected, terminal];
        let mut managed = ManagedState::default();
        let mut selected_ids = Vec::new();

        for _ in 0..3 {
            let priority = NestReportPriority::from_round(managed.nest_report_rotation_round);
            let selected = select_build_job_reports(
                source.clone(),
                managed.nest_active_report_cursor,
                managed.nest_rejection_report_cursor,
                managed.nest_terminal_report_cursor,
                1,
                priority,
            )
            .unwrap();
            selected_ids.push(selected[0].local_id);
            let body = sample_nest_report(selected);
            advance_nest_report_rotation(&mut managed, &body);
        }

        assert_eq!(selected_ids, vec![1, 3, 2]);
    }

    #[test]
    fn accepted_over_budget_reports_give_every_evidence_lane_a_turn() {
        let active = (101..=104)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job(""));
                report.local_id = local_id;
                report.status = "running".to_string();
                report.build_spec = json!({"padding": "a".repeat(192 * 1024)});
                report.cache_metadata = json!({"padding": "a".repeat(192 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let terminal = (201..=204)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job(""));
                report.local_id = local_id;
                report.status = "succeeded".to_string();
                report.progress_percent = Some(100);
                report.completed_at = Some("2026-08-10T18:01:00Z".to_string());
                report.build_spec = json!({"padding": "t".repeat(192 * 1024)});
                report.cache_metadata = json!({"padding": "t".repeat(192 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let rejected = (301..=304)
            .map(|local_id| {
                let mut report = NestBuildJobReport::from(sample_build_job("protected_material"));
                report.local_id = local_id;
                report.build_spec = json!({"padding": "r".repeat(192 * 1024)});
                report.cache_metadata = json!({"padding": "r".repeat(192 * 1024)});
                report
            })
            .collect::<Vec<_>>();
        let artifacts = (401..=404)
            .map(|local_id| {
                let mut artifact = sample_cache_artifact("c".repeat(384 * 1024));
                artifact.local_id = local_id;
                artifact
            })
            .collect::<Vec<_>>();

        let mut single_lane_reports = vec![
            sample_nest_report(vec![active[0].clone()]),
            sample_nest_report(vec![terminal[0].clone()]),
            sample_nest_report(vec![rejected[0].clone()]),
        ];
        let mut one_artifact = sample_nest_report(Vec::new());
        one_artifact.cache_artifacts = vec![artifacts[0].clone()];
        single_lane_reports.push(one_artifact);
        let max_bytes = single_lane_reports
            .iter_mut()
            .map(|report| {
                report.cache_artifacts_complete = false;
                serialize_nest_report_body(report).unwrap().len()
            })
            .max()
            .unwrap();

        let all_jobs = active
            .iter()
            .chain(&terminal)
            .chain(&rejected)
            .cloned()
            .collect::<Vec<_>>();
        let mut managed = ManagedState::default();
        let mut seen_active = HashSet::new();
        let mut seen_terminal = HashSet::new();
        let mut seen_rejected = HashSet::new();
        let mut seen_artifacts = HashSet::new();
        for _ in 0..20 {
            let priority = NestReportPriority::from_round(managed.nest_report_rotation_round);
            let build_jobs = select_build_job_reports(
                all_jobs.clone(),
                managed.nest_active_report_cursor,
                managed.nest_rejection_report_cursor,
                managed.nest_terminal_report_cursor,
                MAX_REPORT_BUILD_JOBS,
                priority,
            )
            .unwrap();
            let cache_artifacts = rotate_report_items_after_cursor(
                artifacts.clone(),
                managed.nest_cache_artifact_report_cursor,
                |artifact| artifact.local_id,
            );
            let mut report = sample_nest_report(build_jobs);
            report.cache_artifacts = cache_artifacts;
            report.cache_artifacts_complete = false;
            let (sent, _) = fit_nest_report_body(report, max_bytes, priority).unwrap();

            seen_active.extend(
                sent.build_jobs
                    .iter()
                    .filter(|job| !nest_build_job_is_terminal(job))
                    .map(|job| job.local_id),
            );
            seen_rejected.extend(
                sent.build_jobs
                    .iter()
                    .filter(|job| job.rejection_code.is_some())
                    .map(|job| job.local_id),
            );
            seen_terminal.extend(
                sent.build_jobs
                    .iter()
                    .filter(|job| nest_build_job_is_terminal(job) && job.rejection_code.is_none())
                    .map(|job| job.local_id),
            );
            seen_artifacts.extend(
                sent.cache_artifacts
                    .iter()
                    .map(|artifact| artifact.local_id),
            );
            advance_nest_report_rotation(&mut managed, &sent);
        }

        assert_eq!(seen_active, HashSet::from([101, 102, 103, 104]));
        assert_eq!(seen_terminal, HashSet::from([201, 202, 203, 204]));
        assert_eq!(seen_rejected, HashSet::from([301, 302, 303, 304]));
        assert_eq!(seen_artifacts, HashSet::from([401, 402, 403, 404]));
    }

    #[test]
    fn cache_inventory_generation_change_resets_an_incomplete_page_cursor() {
        let mut managed = ManagedState::default();
        let mut first_page = sample_nest_report(Vec::new());
        first_page.cache_inventory_instance_id = "inventory-a".to_string();
        first_page.cache_inventory_generation = 7;
        first_page.cache_artifacts_complete = false;
        first_page.cache_artifacts = [5, 4]
            .into_iter()
            .map(|local_id| {
                let mut artifact = sample_cache_artifact(String::new());
                artifact.local_id = local_id;
                artifact
            })
            .collect();
        advance_nest_report_rotation(&mut managed, &first_page);

        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-a", 7, true),
            Some(4)
        );
        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-a", 8, true),
            None,
            "a mutation generation must restart the authoritative traversal"
        );
        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-b", 7, true),
            None,
            "a replaced inventory instance must restart the traversal"
        );
        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-a", 7, false),
            None,
            "an invalid inventory read cannot reuse an authoritative cursor"
        );

        let mut final_page = sample_nest_report(Vec::new());
        final_page.cache_inventory_instance_id = "inventory-a".to_string();
        final_page.cache_inventory_generation = 7;
        final_page.cache_artifacts_complete = true;
        final_page.cache_artifacts = vec![{
            let mut artifact = sample_cache_artifact(String::new());
            artifact.local_id = 3;
            artifact
        }];
        advance_nest_report_rotation(&mut managed, &final_page);
        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-a", 7, true),
            None,
            "an accepted completing page starts a fresh traversal next time"
        );

        let mut renewal_page = sample_nest_report(Vec::new());
        renewal_page.cache_inventory_instance_id = "inventory-a".to_string();
        renewal_page.cache_inventory_generation = 7;
        renewal_page.cache_artifacts_complete = false;
        renewal_page.cache_artifacts = [5, 4]
            .into_iter()
            .map(|local_id| {
                let mut artifact = sample_cache_artifact(String::new());
                artifact.local_id = local_id;
                artifact
            })
            .collect();
        advance_nest_report_rotation(&mut managed, &renewal_page);
        assert_eq!(
            nest_cache_report_cursor(&managed, "inventory-a", 7, true),
            Some(4),
            "the same generation begins another recovery traversal after completion"
        );
    }

    #[test]
    fn several_large_cache_artifacts_are_bounded_before_final_serialization() {
        let mut report = sample_nest_report(vec![]);
        report.cache_artifacts = (1..=4)
            .map(|local_id| {
                let mut artifact = sample_cache_artifact("x".repeat(10 * 1024 * 1024));
                artifact.local_id = local_id;
                artifact
            })
            .collect();
        assert!(!nest_report_body_fits(&report, MAX_NEST_REPORT_BODY_BYTES));

        let (sent, bytes) = fit_nest_report_body(
            report,
            MAX_NEST_REPORT_BODY_BYTES,
            NestReportPriority::CacheArtifacts,
        )
        .unwrap();

        assert!(!sent.cache_artifacts.is_empty());
        assert!(sent.cache_artifacts.len() < 4);
        assert!(!sent.cache_artifacts_complete);
        assert!(bytes.len() <= MAX_NEST_REPORT_BODY_BYTES);
    }

    #[test]
    fn optional_report_uuid_omits_non_uuid_ids() {
        assert_eq!(optional_report_uuid(None), None);
        assert_eq!(optional_report_uuid(Some("profile-1".to_string())), None);
        assert_eq!(
            optional_report_uuid(Some(" 5C3BAAB7-A204-4C21-A024-0F567D8CF41D ".to_string()))
                .as_deref(),
            Some("5c3baab7-a204-4c21-a024-0f567d8cf41d")
        );
    }

    #[test]
    fn secure_json_write_is_owner_only_and_cleans_tmp() {
        let path = temp_state_dir().join("manage-state.json");
        let state = ManagedState {
            device_id: Some("dev_test".to_string()),
            ..ManagedState::default()
        };

        write_secure_json(&path, &state).unwrap();

        let loaded: ManagedState = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(loaded.device_id.as_deref(), Some("dev_test"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let temp_files = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        fs::remove_dir_all(path.parent().unwrap()).unwrap();

        assert_eq!(temp_files, 0);
    }

    #[test]
    fn boot_event_report_serializes_source_event_id() {
        let report = BootAgentEventReport {
            source_event_id: 42,
            mac: Some("02:00:00:00:00:01".to_string()),
            serial_number: None,
            ip_address: Some("192.0.2.10".to_string()),
            user_agent: None,
            selected_profile_id: Some("5c3baab7-a204-4c21-a024-0f567d8cf41d".to_string()),
            selected_profile_name: Some("Installer".to_string()),
            known_client: true,
            created_at: "2026-06-30T12:00:00Z".to_string(),
        };

        let value = serde_json::to_value(report).unwrap();

        assert_eq!(value["source_event_id"].as_i64(), Some(42));
        assert_eq!(
            value["selected_profile_id"].as_str(),
            Some("5c3baab7-a204-4c21-a024-0f567d8cf41d")
        );
    }

    fn sample_boot_config() -> AgentBootConfigResponse {
        AgentBootConfigResponse {
            pxe_discovery: None,
            compatibility: Some(ComponentCompatibilityContract {
                protocol_version: TIARIS_COMPONENT_PROTOCOL_VERSION,
                minimum_nest_protocol: 1,
                maximum_nest_protocol: TIARIS_COMPONENT_PROTOCOL_VERSION,
                manage_version: "0.1.0".to_string(),
                manage_release: "test".to_string(),
                workstation_runtime_epoch: Some(crate::netboot::COMPATIBILITY_EPOCH),
            }),
            settings: ManagedBootSettings {
                public_base_url: "http://127.0.0.1".to_string(),
                listen_addr: "127.0.0.1:8080".to_string(),
                tftp_root: "/srv/tiaris-nest/tftp".to_string(),
                http_root: "/srv/tiaris-nest/www".to_string(),
                bootloader_filename: "ipxe.efi".to_string(),
                menu_timeout_ms: 10_000,
            },
            profiles: vec![sample_profile("profile-1")],
            profiles_complete: true,
            deleted_profile_ids: vec![],
            clients: vec![sample_client("client-1", "02:00:00:00:00:01", "profile-1")],
            deleted_client_ids: vec![],
            clients_complete: true,
            machines: vec![],
            machines_complete: false,
            language: None,
        }
    }

    #[test]
    fn component_manifest_and_runtime_contract_are_compatible() {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../protocol/compatibility.json")).unwrap();
        // v2 (Manage's evolution) keeps every v1 field; Nest reads only those.
        assert!(matches!(
            manifest["schema"].as_str(),
            Some("tiaris.component-compatibility.v1" | "tiaris.component-compatibility.v2")
        ));
        assert_eq!(
            manifest["protocol_version"].as_u64(),
            Some(u64::from(TIARIS_COMPONENT_PROTOCOL_VERSION))
        );
        assert_eq!(
            manifest["nest"]["minimum_manage_protocol"].as_u64(),
            Some(u64::from(TIARIS_MINIMUM_MANAGE_PROTOCOL_VERSION))
        );
        assert_eq!(
            manifest["nest"]["maximum_manage_protocol"].as_u64(),
            Some(u64::from(TIARIS_MAXIMUM_MANAGE_PROTOCOL_VERSION))
        );
        // Tiaris accepts the protocol that adds detected commits.
        assert!(
            manifest["manage"]["maximum_nest_protocol"]
                .as_u64()
                .is_some_and(
                    |maximum| maximum >= u64::from(TIARIS_DETECTED_COMMITS_PROTOCOL_VERSION)
                )
        );
        #[cfg(not(feature = "resilience-qualification-epoch-2"))]
        assert_eq!(
            manifest["workstation_runtime"]["compatibility_epoch"].as_u64(),
            Some(u64::from(crate::netboot::COMPATIBILITY_EPOCH))
        );
        #[cfg(feature = "resilience-qualification-epoch-2")]
        {
            assert_eq!(
                manifest["workstation_runtime"]["compatibility_epoch"].as_u64(),
                Some(1)
            );
            assert_eq!(crate::netboot::COMPATIBILITY_EPOCH, 2);
        }
        let config = sample_boot_config();
        validate_component_compatibility(config.compatibility.as_ref()).unwrap();
        assert!(validate_component_compatibility(None).is_err());

        let incompatible = ComponentCompatibilityContract {
            protocol_version: TIARIS_COMPONENT_PROTOCOL_VERSION + 1,
            minimum_nest_protocol: TIARIS_COMPONENT_PROTOCOL_VERSION + 1,
            maximum_nest_protocol: TIARIS_COMPONENT_PROTOCOL_VERSION + 1,
            manage_version: "future".to_string(),
            manage_release: "future".to_string(),
            workstation_runtime_epoch: Some(crate::netboot::COMPATIBILITY_EPOCH),
        };
        assert!(validate_component_compatibility(Some(&incompatible)).is_err());
    }

    #[test]
    fn detected_commits_are_reported_only_to_a_tiaris_that_accepts_protocol_5() {
        let contract = |protocol_version, minimum_nest_protocol, maximum_nest_protocol| {
            ComponentCompatibilityContract {
                protocol_version,
                minimum_nest_protocol,
                maximum_nest_protocol,
                manage_version: "0.1.0".to_string(),
                manage_release: "test".to_string(),
                workstation_runtime_epoch: Some(crate::netboot::COMPATIBILITY_EPOCH),
            }
        };
        // Today's Tiaris: protocol 4 only. Nest keeps the protocol-4 report.
        let legacy = contract(4, 4, 4);
        validate_component_compatibility(Some(&legacy)).unwrap();
        assert_eq!(negotiated_report_protocol(Some(&legacy)), 4);
        assert_eq!(negotiated_report_protocol(None), 4);
        // A Tiaris that accepts protocol 5 gets the detection fields, and a
        // protocol-5 Tiaris remains compatible with this Nest.
        // Tiaris itself stays protocol 4 and accepts Nest protocols 4-5
        // (protocol/compatibility.json, byte-identical with Manage's).
        let current = contract(4, 4, 5);
        validate_component_compatibility(Some(&current)).unwrap();
        assert_eq!(negotiated_report_protocol(Some(&current)), 5);
        // Tiaris must keep accepting protocol 4: boot reports use it.
        assert!(validate_component_compatibility(Some(&contract(4, 5, 5))).is_err());
        assert!(validate_component_compatibility(Some(&contract(5, 4, 5))).is_err());

        let detected = crate::software_updates::DetectedCommitReport {
            commit: "6f06d204d8f2d8761d9da78778745974a3216381".to_string(),
            channel: "nixos-26.05".to_string(),
            last_modified: "2026-10-29T17:25:25Z".to_string(),
            nar_hash: "sha256-loLMnbbS4KhmG2ln9EY6f0YMNCA273Yx02oWYQ9IMeE=".to_string(),
            kernel_version: "6.18.59".to_string(),
            state: "blocked".to_string(),
            reason: Some("source_build_required".to_string()),
            detected_at: "2026-10-31T03:12:00Z".to_string(),
        };
        let value = serde_json::to_value(&detected).unwrap();
        assert_eq!(
            value,
            json!({
                "commit": "6f06d204d8f2d8761d9da78778745974a3216381",
                "channel": "nixos-26.05",
                "last_modified": "2026-10-29T17:25:25Z",
                "nar_hash": "sha256-loLMnbbS4KhmG2ln9EY6f0YMNCA273Yx02oWYQ9IMeE=",
                "kernel_version": "6.18.59",
                "state": "blocked",
                "reason": "source_build_required",
                "detected_at": "2026-10-31T03:12:00Z",
            })
        );
    }

    #[test]
    fn runtime_warning_shape_is_negotiated_without_breaking_legacy_manage() {
        let current = crate::netboot::WorkstationNetbootReport {
            compatibility_epoch: Some(crate::netboot::COMPATIBILITY_EPOCH),
            reconcile_generation: Some(7),
            state: "ready".to_string(),
            warning_kind: Some(crate::netboot::FAILURE_INTEGRITY_MISMATCH.to_string()),
            warning_message: Some("previous rollback copy quarantined".to_string()),
            ..Default::default()
        };
        let legacy = runtime_report_for_peer(current.clone(), false);
        let legacy_value = serde_json::to_value(legacy).unwrap();
        assert!(legacy_value.get("compatibility_epoch").is_none());
        assert!(legacy_value.get("reconcile_generation").is_none());
        assert!(legacy_value.get("warning_kind").is_none());
        assert!(legacy_value.get("warning_message").is_none());
        assert_eq!(legacy_value["state"], "ready");
        assert_eq!(legacy_value["failure_kind"], "");
        assert_eq!(legacy_value["failure_message"], "");

        let current_value = serde_json::to_value(runtime_report_for_peer(current, true)).unwrap();
        assert_eq!(
            current_value["compatibility_epoch"],
            crate::netboot::COMPATIBILITY_EPOCH
        );
        assert_eq!(current_value["reconcile_generation"], 7);
        assert_eq!(
            current_value["warning_kind"],
            crate::netboot::FAILURE_INTEGRITY_MISMATCH
        );
        assert_eq!(current_value["failure_kind"], "");
    }

    #[test]
    fn nest_report_receipt_accepts_old_manage_and_retries_isolated_rejections() {
        let legacy: NestReportResponse = serde_json::from_value(json!({"status": "ok"})).unwrap();
        validate_nest_report_response(&legacy).unwrap();

        let rejected: NestReportResponse = serde_json::from_value(json!({
            "status": "ok",
            "workstation_netboot": {
                "state": "rejected",
                "error_code": "runtime_report_stale"
            }
        }))
        .unwrap();
        let error = validate_nest_report_response(&rejected).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Tiaris did not accept workstation runtime evidence (runtime_report_stale)"
        );
    }

    #[test]
    fn isolated_runtime_rejection_advances_other_accepted_report_lanes() {
        let mut active = NestBuildJobReport::from(sample_build_job(""));
        active.local_id = 41;
        let mut rejected = NestBuildJobReport::from(sample_build_job("protected_material"));
        rejected.local_id = 42;
        let mut body = sample_nest_report(vec![active, rejected]);
        let mut artifact = sample_cache_artifact(String::new());
        artifact.local_id = 43;
        body.cache_artifacts = vec![artifact];
        body.cache_artifacts_complete = false;
        let response: NestReportResponse = serde_json::from_value(json!({
            "status": "ok",
            "workstation_netboot": {
                "state": "rejected",
                "error_code": "runtime_report_stale"
            }
        }))
        .unwrap();
        let mut managed = ManagedState::default();

        let error = accept_nest_report_response(&response, &mut managed, &body, None).unwrap_err();

        assert_eq!(
            error.to_string(),
            "Tiaris did not accept workstation runtime evidence (runtime_report_stale)"
        );
        assert_eq!(managed.nest_active_report_cursor, Some(41));
        assert_eq!(managed.nest_rejection_report_cursor, Some(42));
        assert_eq!(managed.nest_cache_artifact_report_cursor, Some(43));
        assert_eq!(managed.nest_report_rotation_round, 1);
    }

    #[test]
    fn nest_report_receipt_bounds_and_classifies_safe_warning_codes() {
        let mut warning_receipts = vec![
            json!({
                "diagnostic_code": "nest_build_report_invalid",
                "message": "untrusted top-secret remote prose",
                "artifact_hash": "untrusted-artifact-identity"
            }),
            json!({
                "diagnostic_code": "future_warning_with_untrusted_text",
                "message": "more untrusted top-secret remote prose"
            }),
        ];
        warning_receipts.extend(
            (warning_receipts.len()..MAX_NEST_REPORT_WARNING_RECEIPTS + 3)
                .map(|_| json!({"diagnostic_code": "nest_cache_report_invalid"})),
        );
        let response: NestReportResponse = serde_json::from_value(json!({
            "status": "ok",
            "warnings": warning_receipts
        }))
        .unwrap();

        assert_eq!(
            response.warnings.codes.len(),
            MAX_NEST_REPORT_WARNING_RECEIPTS
        );
        assert!(response.warnings.truncated);
        assert_eq!(
            response.warnings.codes[0],
            NestReportWarningCode::NestBuildReportInvalid
        );
        assert_eq!(response.warnings.codes[1], NestReportWarningCode::Unknown);
        let debug = format!("{response:?}");
        assert!(!debug.contains("top-secret"));
        assert!(!debug.contains("untrusted-artifact-identity"));
    }

    #[test]
    fn nest_report_receipt_treats_null_and_malformed_warnings_as_advisory() {
        for warnings in [
            Value::Null,
            json!({"diagnostic_code": "nest_build_report_invalid"}),
            json!("not-a-warning-list"),
            json!(42),
        ] {
            let response: NestReportResponse = serde_json::from_value(json!({
                "status": "ok",
                "warnings": warnings
            }))
            .unwrap();
            validate_nest_report_response(&response).unwrap();
            assert!(response.warnings.codes.is_empty());
        }

        let response: NestReportResponse = serde_json::from_value(json!({
            "status": "ok",
            "warnings": [
                null,
                true,
                {"diagnostic_code": 7},
                {"diagnostic_code": "nest_cache_report_invalid"}
            ]
        }))
        .unwrap();
        validate_nest_report_response(&response).unwrap();
        assert_eq!(
            response.warnings.codes,
            vec![
                NestReportWarningCode::Unknown,
                NestReportWarningCode::Unknown,
                NestReportWarningCode::Unknown,
                NestReportWarningCode::NestCacheReportInvalid,
            ]
        );
    }

    #[test]
    fn identical_nest_report_warning_sets_log_only_on_transitions() {
        let warnings = NestReportWarnings {
            codes: vec![
                NestReportWarningCode::NestBuildReportInvalid,
                NestReportWarningCode::NestCacheReportInvalid,
            ],
            truncated: false,
        };
        let mut managed = ManagedState::default();

        assert!(log_nest_report_warnings(&warnings, &mut managed));
        assert!(!log_nest_report_warnings(&warnings, &mut managed));

        let changed = NestReportWarnings {
            codes: vec![NestReportWarningCode::NestDiskReportInvalid],
            truncated: false,
        };
        assert!(log_nest_report_warnings(&changed, &mut managed));
        assert!(!log_nest_report_warnings(&changed, &mut managed));

        assert!(!log_nest_report_warnings(
            &NestReportWarnings::default(),
            &mut managed
        ));
        assert!(managed.nest_report_warning_fingerprint.is_none());
        assert!(log_nest_report_warnings(&warnings, &mut managed));
    }

    #[test]
    fn boot_sync_defers_lane_errors_until_after_config_and_final_report() {
        let source = include_str!("manage.rs");
        let start = source.find("async fn sync_boot_foundation").unwrap();
        let end = source[start..]
            .find("\nfn retain_sync_failure")
            .map(|offset| start + offset)
            .unwrap();
        let body = &source[start..end];
        let first_report = body.find("report_boot_state").unwrap();
        let config = body.find("fetch_boot_config").unwrap();
        let final_report = body.rfind("report_boot_state").unwrap();
        assert!(first_report < config && config < final_report);
        assert_eq!(body.matches("report_boot_state").count(), 2);
        assert!(body.contains("first_failure.map_or(Ok(()), Err)"));
    }

    #[test]
    fn nest_report_inventory_failures_do_not_suppress_independent_lanes() {
        let source = include_str!("manage.rs");
        let start = source.find("async fn report_nest_state").unwrap();
        let end = source[start..]
            .find("\nfn validate_nest_report_response")
            .map(|offset| start + offset)
            .unwrap();
        let body = &source[start..end];
        assert!(body.contains("let (build_jobs, build_listing_valid)"));
        assert!(body.contains("match db::list_cache_artifacts"));
        assert!(body.contains("match db::cache_inventory_snapshot"));
        assert!(body.contains("let cache_scrub_valid"));
        assert!(body.contains("(Vec::new(), false, false)"));
        assert!(body.contains("cache_inventory_generation_for_peer("));
        assert!(body.contains("cache_status_for_local_state("));
        assert!(
            body.contains("cache_listing_complete && cache_inventory_valid && cache_scrub_valid")
        );
        assert!(body.contains(
            "build_listing_valid && cache_scrub_valid && cache_listing_valid && cache_inventory_valid"
        ));
        assert!(body.contains("crate::netboot::report(state).await"));
        assert!(body.contains("crate::appliance::report(state).await"));
    }

    #[test]
    fn cache_inventory_read_failures_invalidate_only_fencing_capable_peer_lane() {
        assert_eq!(
            cache_inventory_generation_for_peer(41, true, true, true),
            41
        );
        assert_eq!(
            cache_inventory_generation_for_peer(41, false, true, true),
            -1,
            "an unreadable artifact list must not refresh cache health"
        );
        assert_eq!(
            cache_inventory_generation_for_peer(41, true, false, true),
            -1,
            "an unreadable inventory watermark must not refresh cache health"
        );

        assert_eq!(
            cache_inventory_generation_for_peer(41, false, true, false),
            41,
            "legacy Tiaris receives its existing non-authoritative incomplete shape"
        );
        assert_eq!(
            cache_inventory_generation_for_peer(0, true, false, false),
            0,
            "legacy Tiaris does not receive the isolated-lane sentinel"
        );
    }

    #[test]
    fn legacy_cache_report_marks_local_cache_or_build_state_unavailable_without_losing_identity() {
        let report = crate::cache::CacheStatusReport {
            enabled: true,
            status: "ready".to_string(),
            public_key: "cache.example-1:public-key".to_string(),
            public_key_fingerprint: "sha256:fingerprint".to_string(),
            base_url: "https://nest.example/cache".to_string(),
            total_size_bytes: 1234,
            artifact_count: 3,
            error: String::new(),
            served_bytes_total: 5678,
            served_requests_total: 9,
            missing_requests_total: 2,
            counters_since: "2026-09-03T00:00:00Z".to_string(),
        };

        let degraded = cache_status_for_local_state(report.clone(), false);
        assert_eq!(degraded.enabled, report.enabled);
        assert_eq!(degraded.status, "error");
        assert_eq!(degraded.error, "local_state_unavailable");
        assert_eq!(degraded.public_key, report.public_key);
        assert_eq!(
            degraded.public_key_fingerprint,
            report.public_key_fingerprint
        );
        assert_eq!(degraded.base_url, report.base_url);
        assert_eq!(degraded.total_size_bytes, report.total_size_bytes);
        assert_eq!(degraded.artifact_count, report.artifact_count);
        assert_eq!(degraded.served_bytes_total, report.served_bytes_total);
        assert_eq!(degraded.served_requests_total, report.served_requests_total);
        assert_eq!(
            degraded.missing_requests_total,
            report.missing_requests_total
        );
        assert_eq!(degraded.counters_since, report.counters_since);
        assert_eq!(
            cache_inventory_generation_for_peer(41, false, true, false),
            41,
            "legacy peers rely on the cache error instead of the isolated-lane sentinel"
        );

        let unchanged = cache_status_for_local_state(report.clone(), true);
        assert_eq!(unchanged.status, report.status);
        assert_eq!(unchanged.error, report.error);
    }

    #[test]
    fn workstation_runtime_shape_is_isolated_from_the_nest_config_envelope() {
        let config: AgentNestConfigResponse = serde_json::from_value(json!({
            "workstation_netboot": {
                "future_runtime_contract": true
            }
        }))
        .unwrap();

        let runtime = config
            .workstation_netboot
            .expect("raw runtime desired state");
        assert!(crate::netboot::decode_desired(runtime).is_err());
    }

    #[test]
    fn appliance_update_transport_override_is_optional_wire_data() {
        let fixture: Value =
            serde_json::from_str(include_str!("../protocol/fixtures/nest-appliance-v3.json"))
                .unwrap();
        let update = json!({
            "attempt_id": "d4a17ec8-e854-4bc4-84c7-e490f51640c3",
            "requested_at": "2026-08-12T12:00:00Z",
            "release": fixture["appliance_release"].clone(),
        });

        let ordinary: AgentNestConfigResponse =
            serde_json::from_value(json!({"appliance_update": update.clone()})).unwrap();
        assert_eq!(
            ordinary
                .appliance_update
                .unwrap()
                .qualification_package_transport_url,
            None
        );

        let transport = "http://127.0.0.1:18080/closure.tar.zst";
        let mut qualified = update;
        qualified["qualification_package_transport_url"] = json!(transport);
        let current: AgentNestConfigResponse =
            serde_json::from_value(json!({"appliance_update": qualified})).unwrap();
        let current = current.appliance_update.unwrap();
        assert_eq!(
            current.qualification_package_transport_url.as_deref(),
            Some(transport)
        );
        assert_eq!(
            current.release.nixos().unwrap().release_id,
            fixture["appliance_release"]["release_id"].as_str().unwrap()
        );
    }

    async fn managed_test_pool() -> sqlx::SqlitePool {
        let pool = db::connect_with_url("sqlite::memory:").await.unwrap();
        db::migrate(&pool).await.unwrap();
        pool
    }

    pub(super) fn sample_build_job(rejection_code: &str) -> BuildJob {
        let rejected = !rejection_code.is_empty();
        BuildJob {
            id: 1,
            managed_job_id: Some("5c3baab7-a204-4c21-a024-0f567d8cf41d".to_string()),
            requested_artifact_type: "nixos_closure".to_string(),
            build_spec: json!({"schema": "tiaris.blueprint-build.v1"}),
            target: "blueprint".to_string(),
            system: "x86_64-linux".to_string(),
            input_revision: "revision-1".to_string(),
            input_config_hash: "a".repeat(64),
            status: if rejected { "failed" } else { "running" }.to_string(),
            progress_percent: Some(if rejected { 100 } else { 25 }),
            progress_stage: Some(if rejected { "failed" } else { "building" }.to_string()),
            progress_message: Some("Build report fixture".to_string()),
            logs: String::new(),
            error: if rejected {
                "Nest rejected this build job".to_string()
            } else {
                String::new()
            },
            rejection_code: rejection_code.to_string(),
            output_path: String::new(),
            output_sha256: String::new(),
            output_size_bytes: 0,
            exit_code: rejected.then_some(1),
            cache_metadata: json!({}),
            started_at: Some("2026-08-10T18:00:00Z".to_string()),
            completed_at: rejected.then(|| "2026-08-10T18:01:00Z".to_string()),
            cancel_requested_at: None,
            created_at: "2026-08-10T18:00:00Z".to_string(),
            updated_at: "2026-08-10T18:01:00Z".to_string(),
        }
    }

    pub(super) fn sample_nest_report(
        build_jobs: Vec<NestBuildJobReport>,
    ) -> NestAgentReportRequest {
        NestAgentReportRequest {
            protocol_version: TIARIS_COMPONENT_PROTOCOL_VERSION,
            capabilities: vec![],
            cache: crate::cache::CacheStatusReport {
                enabled: false,
                status: "disabled".to_string(),
                public_key: String::new(),
                public_key_fingerprint: String::new(),
                base_url: String::new(),
                total_size_bytes: 0,
                artifact_count: 0,
                error: String::new(),
                served_bytes_total: 0,
                served_requests_total: 0,
                missing_requests_total: 0,
                counters_since: "2026-08-10T18:00:00Z".to_string(),
            },
            build_jobs,
            cache_artifacts: vec![],
            cache_inventory_instance_id: "test-inventory".to_string(),
            cache_inventory_generation: 1,
            cache_artifacts_complete: true,
            disk: None,
            host: None,
            workstation_netboot: None,
            appliance: None,
            appliance_report_error: None,
            software_cache_uploads: None,
            workstation_nixpkgs_commits: vec!["74cc63f702f7d60a557e152a57b40fb1fd0f72ac".into()],
            detected_nixpkgs_commits: None,
            software_update_checked_at: None,
            software_update_findings: None,
            software_update_findings_sha256: None,
            site_check: None,
            assist_turn: None,
            network_reconfigure: None,
        }
    }

    fn sample_cache_artifact(large_metadata: String) -> NestCacheArtifactReport {
        NestCacheArtifactReport {
            local_id: 1,
            managed_artifact_id: Some("6e73fe6d-47c7-433b-bdb0-ccb8bce41baf".to_string()),
            artifact_type: "nixos_closure".to_string(),
            hash: "b".repeat(64),
            size_bytes: 1024,
            path: "/var/lib/tiaris-nest/cache/artifact.nar.zst".to_string(),
            store_path: "/nix/store/test-workstation".to_string(),
            narinfo_path: "test.narinfo".to_string(),
            nar_url: "nar/test.nar.zst".to_string(),
            file_hash: "sha256:".to_string() + &"c".repeat(52),
            nar_hash: "sha256:".to_string() + &"d".repeat(52),
            nar_size_bytes: 2048,
            closure_size_bytes: 4096,
            closure_file_size_bytes: 1024,
            compression: "zstd".to_string(),
            references: json!([]),
            serving_url: "https://nest.example/cache/test.narinfo".to_string(),
            source_build_job_id: Some("5c3baab7-a204-4c21-a024-0f567d8cf41d".to_string()),
            cache_metadata: json!({"path_info": large_metadata}),
            created_at: "2026-08-10T18:00:00Z".to_string(),
            updated_at: "2026-08-10T18:01:00Z".to_string(),
            acknowledged_closure_manifest_sha256: None,
        }
    }

    fn temp_state_dir() -> PathBuf {
        let mut random = [0u8; 8];
        OsRng.fill_bytes(&mut random);
        let path = std::env::temp_dir().join(format!(
            "tiaris-nest-managed-state-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample_profile(id: &str) -> ManagedBootProfile {
        ManagedBootProfile {
            id: id.to_string(),
            name: "Installer".to_string(),
            description: String::new(),
            profile_type: "nest_installer".to_string(),
            enabled: true,
            is_default: false,
            one_time: false,
            raw_script: None,
        }
    }

    fn sample_local_disk_profile(id: &str) -> ManagedBootProfile {
        ManagedBootProfile {
            id: id.to_string(),
            name: "Managed Local Disk".to_string(),
            description: "Managed local boot fallback".to_string(),
            profile_type: "local_disk".to_string(),
            enabled: true,
            is_default: true,
            one_time: false,
            raw_script: None,
        }
    }

    fn sample_client(id: &str, mac: &str, profile_id: &str) -> ManagedBootClient {
        ManagedBootClient {
            id: id.to_string(),
            mac: mac.to_string(),
            hostname: Some("node-1".to_string()),
            serial_number: None,
            last_seen_at: None,
            default_profile_id: Some(profile_id.to_string()),
            one_time_profile_id: None,
            managed_device_id: None,
            reinstall_request_id: None,
            reinstall_machine: None,
            notes: String::new(),
            tags: vec!["rack-a".to_string()],
        }
    }
}
