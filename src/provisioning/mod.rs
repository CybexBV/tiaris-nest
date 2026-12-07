//! Provisioned NixOS appliance bootstrap.
//!
//! The live ISO uses a media-derived key only until the approved state
//! partition contains a random device key. Every later event is signed by
//! that installed identity.

mod clock;
mod closure_prefetch;
mod inventory;
mod network_runtime;
mod nixos_install;
mod packages;
pub mod preclaim_network;
pub(crate) mod protocol;
mod recovery;
mod setup_claim;
mod setup_status;
mod storage;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tracing::warn;

pub use inventory::{
    NestProvisioningDisk, NestProvisioningDiskSmartHealth, NestProvisioningEthernetInterface,
    NestProvisioningInventory,
};

pub(crate) fn render_netplan_for_plan(
    network: &protocol::NestProvisioningNetworkPlan,
    plan: &SignedInstallPlan,
) -> serde_json::Value {
    storage::netplan(network, plan)
}
pub(crate) use network_runtime::fallback_marker_matches_bytes;
pub use network_runtime::{
    NetworkRuntimeOptions, NetworkRuntimeOutcome, network_fallback_active,
    reconcile_network_runtime,
};
pub use protocol::{MAX_ENVELOPE_VALIDITY_HOURS, ProvisioningEnvelope, SignedInstallPlan};
pub use setup_claim::{DEFAULT_SETUP_CLAIM_DIR, SETUP_CLAIM_PROTOCOL};
use setup_status::{InstallStep, SetupStatusReporter};
pub use setup_status::{SETUP_STATUS_PATH, SETUP_STATUS_SCHEMA};

/// Production Manage. An unset `TIARIS_NEST_BUILD_MANAGE_ORIGIN` builds for it;
/// `tools/production_origins.py` keeps the release tooling's copy.
pub const PRODUCTION_MANAGE_ORIGIN: &str = "https://manage.tiaris.com";
pub const REQUIRED_MANAGE_ORIGIN: &str = match option_env!("TIARIS_NEST_BUILD_MANAGE_ORIGIN") {
    Some(origin) => origin,
    None => PRODUCTION_MANAGE_ORIGIN,
};
/// Production Manage's former name. Nests installed up to v0.2.99 record it in
/// their durable state; `tools/production_origins.py` keeps the tooling's copy.
pub const FORMER_PRODUCTION_MANAGE_ORIGIN: &str = "https://manage.cybex.net";
/// The one older origin whose durable state this build accepts as its own
/// (see [`effective_manage_origin`]). A build for production Manage accepts
/// its former name; a build for the former name accepts nothing older.
/// Proof builds for other origins may name one with
/// `TIARIS_NEST_BUILD_LEGACY_MANAGE_ORIGIN`; a build whose required or legacy
/// origin is a production name refuses to compile with any pair other than
/// former -> current, so a release can carry only that alias.
pub const LEGACY_MANAGE_ORIGIN: Option<&str> = legacy_manage_origin(
    REQUIRED_MANAGE_ORIGIN,
    option_env!("TIARIS_NEST_BUILD_LEGACY_MANAGE_ORIGIN"),
);
const _: () = assert!(
    legacy_pair_allowed(REQUIRED_MANAGE_ORIGIN, LEGACY_MANAGE_ORIGIN),
    "a production-origin Nest build accepts only https://manage.cybex.net -> https://manage.tiaris.com"
);

const fn same_str(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn is_production_origin(origin: &str) -> bool {
    same_str(origin, PRODUCTION_MANAGE_ORIGIN) || same_str(origin, FORMER_PRODUCTION_MANAGE_ORIGIN)
}

/// The legacy origin of a build for `required`: the build override when set
/// (empty means unset), otherwise the fixed production rename.
const fn legacy_manage_origin(
    required: &str,
    overridden: Option<&'static str>,
) -> Option<&'static str> {
    match overridden {
        Some(origin) if !origin.is_empty() => Some(origin),
        _ if same_str(required, PRODUCTION_MANAGE_ORIGIN) => Some(FORMER_PRODUCTION_MANAGE_ORIGIN),
        _ => None,
    }
}

/// One alias, one direction. It never names the build's own origin, and when
/// either side is a production name it is exactly former -> current.
// Only the compile-time assertion above calls it outside tests.
#[cfg_attr(not(test), allow(dead_code))]
const fn legacy_pair_allowed(required: &str, legacy: Option<&str>) -> bool {
    match legacy {
        None => !same_str(required, PRODUCTION_MANAGE_ORIGIN),
        Some(legacy) => {
            if legacy.is_empty() || same_str(legacy, required) {
                false
            } else if is_production_origin(required) || is_production_origin(legacy) {
                same_str(required, PRODUCTION_MANAGE_ORIGIN)
                    && same_str(legacy, FORMER_PRODUCTION_MANAGE_ORIGIN)
            } else {
                true
            }
        }
    }
}

/// The Management origin this build serves for a durably recorded origin:
/// the build's own origin for itself or for its one legacy name, otherwise
/// none. On-disk state keeps the recorded value; only its use is mapped.
pub fn effective_manage_origin(stored: &str) -> Option<&'static str> {
    effective_origin_for(REQUIRED_MANAGE_ORIGIN, LEGACY_MANAGE_ORIGIN, stored)
}

fn effective_origin_for(
    required: &'static str,
    legacy: Option<&str>,
    stored: &str,
) -> Option<&'static str> {
    (stored == required || legacy == Some(stored)).then_some(required)
}
pub const DEFAULT_ENVELOPE_PATH: &str = "/cdrom/TIARIS_PROVISIONING.BIN";
pub const DEFAULT_PROVISIONING_KEYS_PATH: &str = "/cdrom/tiaris/provisioning-public-keys";
pub const DEFAULT_RELEASE_PUBLIC_KEY_PATH: &str = packages::RELEASE_PUBLIC_KEY_PATH;
pub const DEFAULT_STATE_MOUNT: &str = "/run/tiaris-state";
pub const INSTALLED_PROVISIONING_KEYS_PATH: &str =
    "/usr/share/tiaris-nest/provisioning-public-keys";

#[derive(Clone, Debug)]
pub struct PrepareOptions {
    pub envelope_path: PathBuf,
    pub provisioning_keys_path: PathBuf,
    pub release_public_key_path: PathBuf,
    pub state_mount: PathBuf,
    pub required_manage_origin: String,
    /// Public kiosk projection; `None` disables it (tests and tooling).
    pub setup_status_path: Option<PathBuf>,
    /// Private `/run` directory of a generic ISO's registration and claimed
    /// envelope (survives a service restart, not a reboot).
    pub setup_claim_dir: PathBuf,
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            envelope_path: PathBuf::from(DEFAULT_ENVELOPE_PATH),
            provisioning_keys_path: PathBuf::from(DEFAULT_PROVISIONING_KEYS_PATH),
            release_public_key_path: PathBuf::from(DEFAULT_RELEASE_PUBLIC_KEY_PATH),
            state_mount: PathBuf::from(DEFAULT_STATE_MOUNT),
            required_manage_origin: REQUIRED_MANAGE_ORIGIN.to_string(),
            setup_status_path: Some(PathBuf::from(SETUP_STATUS_PATH)),
            setup_claim_dir: PathBuf::from(DEFAULT_SETUP_CLAIM_DIR),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableProvisioningState {
    pub schema: String,
    pub session_id: uuid::Uuid,
    pub plan: SignedInstallPlan,
    pub manage_origin: String,
    #[serde(default)]
    pub management_signing_public_key_b64: String,
    pub device_private_key_b64: String,
    pub device_public_key_b64: String,
    pub device_public_key_fingerprint: String,
    pub next_event_sequence: i64,
    pub identity_active: bool,
    pub installation_complete: bool,
    pub updated_at: chrono::DateTime<Utc>,
}

impl DurableProvisioningState {
    pub(crate) fn path(state_mount: &Path) -> PathBuf {
        let protected = state_mount.join("control/provisioning-state.json");
        if protected.exists() {
            protected
        } else {
            state_mount.join("provisioning-state.json")
        }
    }

    pub(crate) fn signing_key(&self) -> Result<SigningKey> {
        protocol::signing_key_from_standard_base64(&self.device_private_key_b64)
    }
}

/// Establish authenticity when migrating a dev.3 flat state filesystem into
/// the protected layout. The package carries the governed provisioning keys,
/// while immutable root-snapshot configuration binds organization, origin,
/// device identity and SSH trust. Derived control files must match the signed
/// plan exactly, preventing a self-consistent attacker key/plan replacement.
pub fn validate_legacy_state_promotion(
    state_mount: &Path,
    config_path: &Path,
    provisioning_keys_path: &Path,
) -> Result<()> {
    validate_installed_state(state_mount, config_path, provisioning_keys_path)
}

/// Recurring NixOS boot verification of the installed identity and network.
pub fn validate_installed_state(
    state_mount: &Path,
    config_path: &Path,
    provisioning_keys_path: &Path,
) -> Result<()> {
    let control = Path::new("/var/lib/tiaris-nest/control");
    let agent = if Path::new("/etc/tiaris-nest/legacy-state-layout").is_file() {
        state_mount.to_path_buf()
    } else {
        state_mount.join("agent")
    };
    let durable_body = read_bounded_nofollow(
        &control.join("provisioning-state.json"),
        512 * 1024,
        "promoted provisioning state",
    )?;
    let durable: DurableProvisioningState =
        serde_json::from_slice(&durable_body).context("parse promoted provisioning state")?;
    if durable.schema != "tiaris.nest.provisioning-state.v1"
        || !durable.identity_active
        || !durable.installation_complete
        || durable.session_id != durable.plan.session_id
        || effective_manage_origin(&durable.manage_origin).is_none()
    {
        bail!("promoted provisioning state invariants are invalid")
    }

    let keys = protocol::load_trusted_provisioning_keys(provisioning_keys_path)?;
    let plan_value = serde_json::to_value(&durable.plan)?;
    let (plan, signer) = protocol::verify_promoted_install_plan(plan_value.clone(), &keys)?;
    if durable.management_signing_public_key_b64 != protocol::standard_base64(signer.to_bytes()) {
        bail!("promoted Management signing key is not the package-trusted plan signer")
    }
    let installed_plan: serde_json::Value = serde_json::from_slice(&read_bounded_nofollow(
        &control.join("install-plan.json"),
        1024 * 1024,
        "promoted install plan",
    )?)?;
    if installed_plan != plan_value {
        bail!("promoted install plan does not match the authenticated durable plan")
    }

    let config = crate::config::AppConfig::load(&config_path.to_path_buf())?;
    let organization_slug_matches = match plan.organization_slug.as_deref() {
        Some(organization_slug) => config.manage.organization_slug == organization_slug,
        None => config.manage.organization_slug.is_empty(),
    };
    if !config.manage.enabled
        // Configuration loading already maps the legacy origin (config.rs).
        || effective_manage_origin(&durable.manage_origin) != Some(config.manage.api_url.as_str())
        || config.manage.organization_id != plan.organization_id.to_string()
        || !organization_slug_matches
    {
        bail!("promoted state does not match immutable Management configuration")
    }
    let principal = read_bounded_nofollow(
        Path::new("/etc/ssh/tiaris-nest-principals"),
        1024,
        "installed Nest SSH principal",
    )?;
    if principal != format!("{}\n", plan.reserved_device_id).as_bytes() {
        bail!("promoted state does not match the immutable appliance device identity")
    }
    let ssh_ca = read_bounded_nofollow(
        Path::new("/etc/ssh/tiaris-nest-ca.pub"),
        4096,
        "installed Nest SSH CA trust",
    )?;
    if ssh_ca != format!("{}\n", plan.ssh_ca_public_keys.join("\n")).as_bytes() {
        bail!("promoted state does not match immutable SSH CA trust")
    }

    let managed: serde_json::Value = serde_json::from_slice(&read_bounded_nofollow(
        &agent.join("manage-state.json"),
        2 * 1024 * 1024,
        "promoted Nest agent identity",
    )?)?;
    let private = managed
        .get("private_key_b64")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("promoted Nest agent private key is missing"))?;
    let key = protocol::signing_key_from_standard_base64(private)?;
    let public = protocol::standard_base64(key.verifying_key().to_bytes());
    let fingerprint = protocol::sha256_hex(key.verifying_key().to_bytes());
    if managed.get("device_id").and_then(serde_json::Value::as_str)
        != Some(plan.reserved_device_id.as_str())
        || managed
            .get("public_key_b64")
            .and_then(serde_json::Value::as_str)
            != Some(public.as_str())
        || managed
            .get("public_key_fingerprint")
            .and_then(serde_json::Value::as_str)
            != Some(fingerprint.as_str())
        || durable.device_private_key_b64 != private
        || durable.device_public_key_b64 != public
        || durable.device_public_key_fingerprint != fingerprint
    {
        bail!("promoted Nest agent identity is inconsistent")
    }

    // control/network-supersession.json is an optional post-install override.
    // Keep strict validation on the immutable install-time files below, and if
    // the optional supersession cannot be verified, warn and fall back to the
    // install-time network consistently with tiaris-nest-network-render so SSH,
    // PXE, nginx, and the Nest daemon still start.
    let supersession_path = control.join(crate::network_reconfigure::SUPERSESSION_FILE);
    match fs::symlink_metadata(&supersession_path) {
        Ok(_) => {
            let verify_res = (|| -> Result<()> {
                let body = read_bounded_nofollow(
                    &supersession_path,
                    64 * 1024,
                    "committed network supersession",
                )?;
                let raw: serde_json::Value = serde_json::from_slice(&body)
                    .context("parse committed network supersession")?;
                let mut trusted_b64s: Vec<String> = keys
                    .iter()
                    .map(|key| protocol::standard_base64(key.to_bytes()))
                    .collect();
                if !durable.management_signing_public_key_b64.is_empty()
                    && !trusted_b64s
                        .iter()
                        .any(|k| k == &durable.management_signing_public_key_b64)
                {
                    trusted_b64s.push(durable.management_signing_public_key_b64.clone());
                }
                let _ = crate::network_reconfigure::verify_supersession_value_any_key(
                    &raw,
                    &trusted_b64s,
                    &plan,
                    false,
                    Utc::now(),
                )?;
                Ok(())
            })();
            if let Err(error) = verify_res {
                eprintln!(
                    "tiaris-nest-bootstrap: ignoring unverifiable optional network supersession ({error}); falling back to install-time network"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            eprintln!(
                "tiaris-nest-bootstrap: could not inspect optional network supersession ({error}); falling back to install-time network"
            );
        }
    }

    // control/netplan-approved.json and control/management-cidrs.txt stay bound
    // to the original install plan so predecessor generation rollbacks validate
    // cleanly; any committed supersession is projected into /run/tiaris-nest-network/.
    let approved: serde_json::Value = serde_json::from_slice(&read_bounded_nofollow(
        &control.join("netplan-approved.json"),
        1024 * 1024,
        "promoted approved Netplan",
    )?)?;
    if approved != storage::netplan(&plan.network, &plan) {
        bail!("approved Netplan is not derived from the authenticated installation")
    }
    let fallback_plan = protocol::NestProvisioningNetworkPlan {
        mode: "dhcp".to_string(),
        interface_id: plan.network.interface_id.clone(),
        address_cidr: None,
        gateway: None,
        dns_servers: Vec::new(),
    };
    let fallback: serde_json::Value = serde_json::from_slice(&read_bounded_nofollow(
        &control.join("netplan-dhcp-fallback.json"),
        1024 * 1024,
        "promoted fallback Netplan",
    )?)?;
    if fallback != storage::netplan(&fallback_plan, &plan) {
        bail!("promoted fallback Netplan is not derived from the authenticated plan")
    }
    let cidrs = read_bounded_nofollow(
        &control.join("management-cidrs.txt"),
        64 * 1024,
        "promoted Management CIDRs",
    )?;
    if cidrs != format!("{}\n", plan.management_cidrs.join("\n")).as_bytes() {
        bail!("promoted Management CIDRs are not derived from the authenticated plan")
    }
    Ok(())
}

pub(crate) fn read_bounded_nofollow(path: &Path, maximum: u64, label: &str) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path).with_context(|| format!("inspect {label}"))?;
    if !before.file_type().is_file()
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > maximum
    {
        bail!("{label} is unsafe")
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {label}"))?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file()
        || opened.nlink() != 1
        || opened.dev() != before.dev()
        || opened.ino() != before.ino()
        || opened.len() != before.len()
    {
        bail!("{label} changed before it was read")
    }
    let mut body = Vec::with_capacity(usize::try_from(opened.len())?);
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut body)?;
    if body.len() as u64 != opened.len() || body.len() as u64 > maximum {
        bail!("{label} changed while it was read")
    }
    Ok(body)
}

/// Claim the media, wait for approval, create state first, rotate identity,
/// then install the signed NixOS closure.
///
/// Progress is projected best-effort for the tty1 setup kiosk. The projection
/// never changes this flow: a failed status write is logged and ignored.
pub async fn prepare(options: PrepareOptions) -> Result<()> {
    let status = SetupStatusReporter::new(options.setup_status_path.clone());
    status.begin();
    let result = prepare_with_status(&options, &status).await;
    if result.is_err() {
        status.process_failed();
        storage::release_state_mounts(&options.state_mount);
    }
    result
}

async fn prepare_with_status(options: &PrepareOptions, status: &SetupStatusReporter) -> Result<()> {
    packages::require_nixos_media()?;
    // In no-DHCP networks, apply a bounded L3-only tiaris-net.toml from an
    // attached USB stick before contacting Management.
    let _ = preclaim_network::try_apply_from_usb();
    // The ISO starts before network time; Tiaris's answers set the clock.
    clock::follow_manage();
    let trusted_keys = protocol::load_trusted_provisioning_keys(&options.provisioning_keys_path)?;
    // An all-zero slot is the generic ISO: it obtains the same envelope by
    // registering and being claimed, then continues below.
    if setup_claim::slot_is_generic(&options.envelope_path)? {
        return setup_claim::prepare_generic(options, status, &trusted_keys).await;
    }
    let verified = protocol::load_and_verify_envelope(
        &options.envelope_path,
        &trusted_keys,
        &options.required_manage_origin,
    )?;
    prepare_verified(options, status, verified, None).await
}

/// The setup flow for one verified envelope. `retain` is the envelope's exact
/// bytes when no ISO slot holds them (generic ISO): they are written to STATE
/// right after it exists, so every later run recovers without the ISO.
async fn prepare_verified(
    options: &PrepareOptions,
    status: &SetupStatusReporter,
    verified: protocol::VerifiedEnvelope,
    retain: Option<&[u8]>,
) -> Result<()> {
    // Only a generic ISO (it retains its envelope) claims again when
    // Management closed the session; the personalized path is unchanged.
    let generic = retain.is_some();
    if let Some(probe) =
        storage::existing_state_for_session(&options.state_mount, verified.envelope.session_id)?
    {
        if !probe.state.installation_complete {
            protocol::require_current_envelope(&verified)?;
        }
        status.media_verified(&verified.envelope.manage_origin);
        return resume_prepare(options, &verified, probe, status).await;
    }
    protocol::require_current_envelope(&verified)?;
    status.media_verified(&verified.envelope.manage_origin);

    let provisioning_key = protocol::derive_provisioning_key(&verified.envelope.media_secret)?;
    let mut inventory = inventory::collect_inventory().await?;
    status.inventory_collected(&inventory);
    let hardware_digest = inventory::hardware_digest(&inventory)?;
    let client = protocol::ProvisioningClient::new(
        &verified.envelope.manage_origin,
        verified.envelope.session_id,
    )?;
    // Polling with the still-active media key recovers an approved attempt
    // even if power failed after GPT erasure and before durable STATE existed.
    let (mut session, recovering) = recovery::initial_session(
        &client,
        &verified,
        &provisioning_key,
        &mut inventory,
        &hardware_digest,
    )
    .await
    .map_err(|error| setup_claim::ended_if_closed(generic, error))?;
    status.session_claimed(&inventory);
    let mut prefetch = closure_prefetch::ClosurePrefetch::new(
        &options.release_public_key_path,
        &verified.envelope.release_version,
    );
    let mut signed_plan = if recovering {
        let plan = recovery::active_plan(&session, &verified, &inventory)?;
        // Sequence 1 may already be committed and disk preparation may
        // already have started. Never describe this attempt as untouched.
        status.resumed(&plan, &inventory);
        plan
    } else {
        let plan = wait_for_approved_plan(
            &client,
            &provisioning_key,
            &verified,
            &inventory,
            &mut session,
            None,
            &mut prefetch,
        )
        .await
        .map_err(|error| setup_claim::ended_if_closed(generic, error))?;
        status.plan_approved(&plan, &inventory);
        plan
    };
    let (fresh_inventory, mut staged) = loop {
        match prepare_approved_plan(
            &signed_plan,
            &options.release_public_key_path,
            &verified.envelope.manage_origin,
            status,
            &mut prefetch,
        )
        .await
        {
            Ok(prepared) => break prepared,
            Err(failure) => {
                if recovering {
                    // Sequence 1 may already be committed and disk preparation
                    // may already have started. Never describe this as untouched.
                    return Err(failure.source).context("Interrupted approved installation could not be revalidated; earlier disk preparation may already have changed the target");
                }
                status.pre_destructive_stop(failure.code, failure.public_message);
                signed_plan = report_failure_and_wait_for_retry(
                    &client,
                    &provisioning_key,
                    &verified,
                    &inventory,
                    &signed_plan,
                    failure,
                    generic,
                )
                .await?;
                status.plan_approved(&signed_plan, &inventory);
            }
        }
    };

    // Both acknowledgements must succeed before any target write. Recovery
    // replays identical evidence, including the deterministic event IDs.
    status.step(InstallStep::PrepareDisk);
    client
        .authorize_storage_creation(&provisioning_key, &signed_plan)
        .await?;

    status.disk_write_started();
    let prepared =
        storage::create_state_partition_first(&signed_plan, &fresh_inventory, &options.state_mount)
            .await?;
    if let Some(envelope) = retain {
        storage::retain_setup_envelope(&prepared.state_mount, envelope)?;
    }
    let device_key = new_signing_key();
    let mut durable = DurableProvisioningState {
        schema: "tiaris.nest.provisioning-state.v1".to_string(),
        session_id: verified.envelope.session_id,
        plan: signed_plan.clone(),
        manage_origin: verified.envelope.manage_origin.clone(),
        management_signing_public_key_b64: protocol::standard_base64(
            verified.signing_key.to_bytes(),
        ),
        device_private_key_b64: protocol::standard_base64(device_key.to_bytes()),
        device_public_key_b64: protocol::standard_base64(device_key.verifying_key().to_bytes()),
        device_public_key_fingerprint: protocol::sha256_hex(device_key.verifying_key().to_bytes()),
        next_event_sequence: 3,
        identity_active: false,
        installation_complete: false,
        updated_at: Utc::now(),
    };
    storage::save_durable_state(&prepared.state_mount, &durable)?;

    report_state_created(&client, &provisioning_key, &signed_plan).await?;
    durable.next_event_sequence = 4;
    storage::save_durable_state(&prepared.state_mount, &durable)?;
    client
        .send_event(
            &provisioning_key,
            &signed_plan,
            4,
            "identity_persisted",
            "succeeded",
            Some(25),
            "Long-term device identity persisted",
        )
        .await?;
    durable.next_event_sequence = 5;
    storage::save_durable_state(&prepared.state_mount, &durable)?;

    client
        .activate_identity_resilient(&provisioning_key, &device_key, &signed_plan)
        .await?;
    durable.identity_active = true;
    storage::save_durable_state(&prepared.state_mount, &durable)?;

    storage::create_remaining_partitions(&prepared).await?;
    client
        .send_event(
            &device_key,
            &signed_plan,
            5,
            "partitioning",
            "succeeded",
            Some(30),
            "Appliance partition table is ready",
        )
        .await?;
    durable.next_event_sequence = 6;
    storage::save_durable_state(&prepared.state_mount, &durable)?;
    status.step(InstallStep::InstallSystem);
    nixos_install::install(
        &prepared,
        &options.release_public_key_path,
        status,
        &mut staged,
    )
    .await
}

struct PreDestructiveFailure {
    code: &'static str,
    public_message: &'static str,
    source: anyhow::Error,
}

impl PreDestructiveFailure {
    fn new(
        code: &'static str,
        public_message: &'static str,
        source: impl Into<anyhow::Error>,
    ) -> Self {
        Self {
            code,
            public_message,
            source: source.into(),
        }
    }
}

const FAST_STAGE_NETWORK_RECHECK_WINDOW: std::time::Duration = std::time::Duration::from_secs(15);

fn interface_state_unchanged(
    plan: &SignedInstallPlan,
    before: &NestProvisioningInventory,
    after: &NestProvisioningInventory,
) -> bool {
    let before_iface = before
        .ethernet_interfaces
        .iter()
        .find(|iface| iface.id == plan.network.interface_id);
    let after_iface = after
        .ethernet_interfaces
        .iter()
        .find(|iface| iface.id == plan.network.interface_id);
    match (before_iface, after_iface) {
        (Some(a), Some(b)) => {
            a.name == b.name
                && a.mac == b.mac
                && a.link_up
                && b.link_up
                && a.addresses == b.addresses
                && a.gateway == b.gateway
        }
        _ => false,
    }
}

async fn prepare_approved_plan(
    plan: &SignedInstallPlan,
    release_public_key_path: &Path,
    manage_origin: &str,
    status: &SetupStatusReporter,
    prefetch: &mut closure_prefetch::ClosurePrefetch,
) -> std::result::Result<
    (NestProvisioningInventory, nixos_install::StagedClosure),
    PreDestructiveFailure,
> {
    status.step(InstallStep::StageRelease);
    let initial_inventory = inventory::collect_inventory_for_recheck()
        .await
        .map_err(|error| {
            PreDestructiveFailure::new(
                "hardware_revalidation_failed",
                "Nest could not confirm the approved server hardware before disk preparation.",
                error,
            )
        })?;
    inventory::revalidate_plan_hardware(plan, &initial_inventory).map_err(|error| {
        PreDestructiveFailure::new(
            "hardware_revalidation_failed",
            "Nest could not confirm the approved server hardware before disk preparation.",
            error,
        )
    })?;
    packages::validate_plan_delivery(plan).map_err(|error| {
        PreDestructiveFailure::new(
            "installation_media_validation_failed",
            "Nest could not validate this installation media against the approved plan.",
            error,
        )
    })?;
    inventory::preflight_network(plan, &initial_inventory, manage_origin)
        .await
        .map_err(|error| {
            PreDestructiveFailure::new(
                "network_preflight_failed",
                "Nest could not verify the approved wired network before disk preparation.",
                error,
            )
        })?;
    let stage_started = std::time::Instant::now();
    let prefetched = prefetch.hand_over(plan, status).await;
    let staged = nixos_install::stage_closure(plan, release_public_key_path, status, prefetched)
        .await
        .map_err(|error| {
            PreDestructiveFailure::new(
                "system_closure_verification_failed",
                "Nest could not download and verify its approved system closure.",
                error,
            )
        })?;
    let stage_elapsed = stage_started.elapsed();
    status.step(InstallStep::RecheckHardware);
    let fresh_inventory = inventory::collect_inventory_for_recheck()
        .await
        .map_err(|error| {
            PreDestructiveFailure::new(
                "hardware_revalidation_failed",
                "Nest could not confirm the approved server hardware before disk preparation.",
                error,
            )
        })?;
    inventory::revalidate_plan_hardware(plan, &fresh_inventory).map_err(|error| {
        PreDestructiveFailure::new(
            "hardware_revalidation_failed",
            "Nest could not confirm the approved server hardware before disk preparation.",
            error,
        )
    })?;
    if stage_elapsed >= FAST_STAGE_NETWORK_RECHECK_WINDOW
        || !interface_state_unchanged(plan, &initial_inventory, &fresh_inventory)
    {
        inventory::preflight_network(plan, &fresh_inventory, manage_origin)
            .await
            .map_err(|error| {
                PreDestructiveFailure::new(
                    "network_preflight_failed",
                    "Nest could not verify the approved wired network before disk preparation.",
                    error,
                )
            })?;
    } else {
        // Even on the fast path, re-run duplicate-IP detection for static plans
        // right before disk preparation in case another host claimed the address.
        inventory::check_static_duplicate_ip(plan, &fresh_inventory)
            .await
            .map_err(|error| {
                PreDestructiveFailure::new(
                    "network_preflight_failed",
                    "Nest could not verify the approved wired network before disk preparation.",
                    error,
                )
            })?;
    }
    Ok((fresh_inventory, staged))
}

async fn report_failure_and_wait_for_retry(
    client: &protocol::ProvisioningClient,
    provisioning_key: &SigningKey,
    verified: &protocol::VerifiedEnvelope,
    inventory: &NestProvisioningInventory,
    failed_plan: &SignedInstallPlan,
    failure: PreDestructiveFailure,
    generic: bool,
) -> Result<SignedInstallPlan> {
    warn!(
        failure_code = failure.code,
        error = %failure.source,
        "Nest setup stopped safely before disk preparation"
    );
    let mut reported = false;
    loop {
        if !reported {
            match client
                .send_event(
                    provisioning_key,
                    failed_plan,
                    1,
                    failure.code,
                    "failed",
                    None,
                    failure.public_message,
                )
                .await
            {
                Ok(()) => reported = true,
                Err(error) => warn!(
                    failure_code = failure.code,
                    error = %error,
                    "could not report the safe Nest setup failure; retrying"
                ),
            }
        }

        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let mut next = match client.poll_plan(provisioning_key).await {
            Ok(next) => {
                // A failed state proves that a prior request committed even if
                // its HTTP response was lost. Awaiting approval means an
                // administrator already acknowledged the safe retry.
                if matches!(next.state.as_str(), "failed" | "awaiting_approval") {
                    reported = true;
                }
                next
            }
            // A generic ISO whose setup Management closed claims again.
            Err(error) if generic && protocol::closed_session_refusal(&error) => {
                return Err(setup_claim::ended_if_closed(generic, error));
            }
            Err(error) => {
                warn!(
                    failure_code = failure.code,
                    error = %error,
                    "Nest is waiting for Management connectivity to recover"
                );
                continue;
            }
        };
        if matches!(next.state.as_str(), "revoked" | "expired") {
            bail!("this provisioned Nest installation was revoked or expired")
        }
        if next.state == "approved" {
            if let Some(plan) = next.plan.take() {
                let plan = protocol::verify_install_plan(
                    plan,
                    &verified.signing_key,
                    &verified.envelope,
                    inventory,
                )?;
                if plan.id != failed_plan.id {
                    return Ok(plan);
                }
            }
        }
    }
}

async fn wait_for_approved_plan(
    client: &protocol::ProvisioningClient,
    provisioning_key: &SigningKey,
    verified: &protocol::VerifiedEnvelope,
    inventory: &NestProvisioningInventory,
    session: &mut protocol::AgentSessionResponse,
    previous_plan_id: Option<uuid::Uuid>,
    prefetch: &mut closure_prefetch::ClosurePrefetch,
) -> Result<SignedInstallPlan> {
    loop {
        if session.state == "approved" {
            if let Some(plan) = session.plan.take() {
                let plan = protocol::verify_install_plan(
                    plan,
                    &verified.signing_key,
                    &verified.envelope,
                    inventory,
                )?;
                if previous_plan_id != Some(plan.id) {
                    return Ok(plan);
                }
            }
        }
        match session.state.as_str() {
            "created" | "awaiting_approval" => prefetch.offer(session.closure_offer.as_ref()),
            "approved" => {}
            "revoked" | "expired" | "failed" => {
                bail!("this provisioned Nest media can no longer install")
            }
            state => bail!("provisioning session entered unsupported state {state}"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            session.poll_after_seconds.clamp(2, 30).into(),
        ))
        .await;
        *session = client.poll_plan(provisioning_key).await?;
    }
}

async fn resume_prepare(
    options: &PrepareOptions,
    verified: &protocol::VerifiedEnvelope,
    probe: storage::ExistingStateProbe,
    status: &SetupStatusReporter,
) -> Result<()> {
    let mut durable = probe.state.clone();
    let inventory = inventory::collect_inventory().await?;
    status.inventory_collected(&inventory);
    let signed_plan = recovery::durable_plan(&durable, verified, &inventory)?;
    status.resumed(&signed_plan, &inventory);
    packages::validate_plan_delivery(&signed_plan)?;
    if durable.installation_complete {
        storage::validate_completed_state_probe(&options.state_mount, &probe)?;
        status.rebooting();
        return nixos_install::boot_completed(&durable, &options.state_mount, false).await;
    }
    inventory::preflight_network(&signed_plan, &inventory, &verified.envelope.manage_origin)
        .await?;
    let mut staged =
        nixos_install::stage_closure(&signed_plan, &options.release_public_key_path, status, None)
            .await?;
    status.step(InstallStep::RecheckHardware);
    let inventory = inventory::collect_inventory_for_recheck().await?;
    inventory::revalidate_durable_plan_hardware(&signed_plan, &inventory)?;
    inventory::preflight_network(&signed_plan, &inventory, &verified.envelope.manage_origin)
        .await?;
    status.step(InstallStep::PrepareDisk);
    let prepared =
        storage::resume_prepared_storage(&signed_plan, &inventory, &options.state_mount).await?;
    durable = storage::activate_existing_state(&options.state_mount, &probe)?;
    let provisioning_key = protocol::derive_provisioning_key(&verified.envelope.media_secret)?;
    let device_key = durable.signing_key()?;
    if durable.device_public_key_b64
        != protocol::standard_base64(device_key.verifying_key().to_bytes())
        || protocol::sha256_hex(device_key.verifying_key().to_bytes())
            != durable.device_public_key_fingerprint
    {
        bail!("durable appliance device identity is inconsistent")
    }
    let client = protocol::ProvisioningClient::new(
        &verified.envelope.manage_origin,
        verified.envelope.session_id,
    )?;
    if durable.next_event_sequence == 3 {
        report_state_created(&client, &provisioning_key, &signed_plan).await?;
        durable.next_event_sequence = 4;
        storage::save_durable_state(&prepared.state_mount, &durable)?;
    }
    if durable.next_event_sequence == 4 {
        client
            .send_event(
                &provisioning_key,
                &signed_plan,
                4,
                "identity_persisted",
                "succeeded",
                Some(25),
                "Long-term device identity persisted",
            )
            .await?;
        durable.next_event_sequence = 5;
        storage::save_durable_state(&prepared.state_mount, &durable)?;
    }
    if !durable.identity_active {
        client
            .activate_identity_resilient(&provisioning_key, &device_key, &signed_plan)
            .await?;
        durable.identity_active = true;
        storage::save_durable_state(&prepared.state_mount, &durable)?;
    }
    storage::create_remaining_partitions(&prepared).await?;
    if durable.next_event_sequence == 5 {
        client
            .send_event(
                &device_key,
                &signed_plan,
                5,
                "partitioning",
                "succeeded",
                Some(30),
                "Appliance partition table is ready",
            )
            .await?;
        durable.next_event_sequence = 6;
        storage::save_durable_state(&prepared.state_mount, &durable)?;
    }
    status.step(InstallStep::InstallSystem);
    nixos_install::install(
        &prepared,
        &options.release_public_key_path,
        status,
        &mut staged,
    )
    .await
}

/// Event 3: STATE exists. Its exact bytes are replayed, unchanged, to ask
/// whether a resumed generic setup is still open (`setup_claim`).
async fn report_state_created(
    client: &protocol::ProvisioningClient,
    key: &SigningKey,
    plan: &SignedInstallPlan,
) -> Result<()> {
    client
        .send_event(
            key,
            plan,
            3,
            "state_partition_created",
            "succeeded",
            Some(20),
            "Persistent appliance state created",
        )
        .await
}

/// Send one late-install event using the device key on TIARIS_STATE.
pub async fn report_install_stage(
    state_mount: &Path,
    stage: &str,
    status: &str,
    progress_percent: Option<i32>,
    message: &str,
) -> Result<()> {
    let mut state = storage::load_durable_state(state_mount)?;
    if !state.identity_active {
        bail!("installed device identity is not active")
    }
    let signing_key = state.signing_key()?;
    let client = protocol::ProvisioningClient::new(&state.manage_origin, state.session_id)?;
    client
        .send_event(
            &signing_key,
            &state.plan,
            state.next_event_sequence,
            stage,
            status,
            progress_percent,
            message,
        )
        .await?;
    state.next_event_sequence += 1;
    storage::save_durable_state(state_mount, &state)
}

/// A new Ed25519 key from the operating system's random source.
pub(crate) fn new_signing_key() -> SigningKey {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    SigningKey::from_bytes(&secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_origin_is_fixed_https() {
        assert_eq!(PRODUCTION_MANAGE_ORIGIN, "https://manage.tiaris.com");
    }

    #[test]
    fn production_origin_matches_the_release_tooling() {
        let tooling = include_str!("../../tools/production_origins.py");
        assert!(tooling.contains(&format!(
            "\nPRODUCTION_MANAGE_ORIGIN = \"{PRODUCTION_MANAGE_ORIGIN}\"\n"
        )));
    }

    const TIARIS: &str = "https://manage.tiaris.com";
    const CYBEX: &str = "https://manage.cybex.net";

    #[test]
    fn former_production_origin_matches_the_release_tooling() {
        let tooling = include_str!("../../tools/production_origins.py");
        assert_eq!(FORMER_PRODUCTION_MANAGE_ORIGIN, CYBEX);
        assert!(tooling.contains(&format!(
            "\nFORMER_PRODUCTION_MANAGE_ORIGIN = \"{FORMER_PRODUCTION_MANAGE_ORIGIN}\"\n"
        )));
    }

    #[test]
    fn legacy_origin_state_is_accepted_only_by_a_tiaris_build() {
        let legacy = legacy_manage_origin(TIARIS, None);
        assert_eq!(legacy, Some(CYBEX));
        assert!(legacy_pair_allowed(TIARIS, legacy));
        assert_eq!(effective_origin_for(TIARIS, legacy, CYBEX), Some(TIARIS));
        assert_eq!(effective_origin_for(TIARIS, legacy, TIARIS), Some(TIARIS));
        // The compiled build: the default release build carries exactly this alias.
        if REQUIRED_MANAGE_ORIGIN == TIARIS {
            assert_eq!(LEGACY_MANAGE_ORIGIN, Some(CYBEX));
            assert_eq!(effective_manage_origin(CYBEX), Some(TIARIS));
            assert_eq!(effective_manage_origin(TIARIS), Some(TIARIS));
        }
    }

    #[test]
    fn tiaris_origin_state_is_never_mapped_back_to_cybex() {
        let legacy = legacy_manage_origin(CYBEX, None);
        assert_eq!(legacy, None);
        assert_eq!(effective_origin_for(CYBEX, legacy, TIARIS), None);
        // A reverse alias cannot be compiled into a production-origin build.
        assert!(!legacy_pair_allowed(CYBEX, Some(TIARIS)));
    }

    #[test]
    fn unknown_recorded_origin_is_refused() {
        let legacy = legacy_manage_origin(TIARIS, None);
        for stored in [
            "https://dev.tiaris.com",
            "https://manage.cybex.net/",
            "https://manage.tiaris.com/",
            "http://manage.cybex.net",
            "https://MANAGE.cybex.net",
            "",
        ] {
            assert_eq!(
                effective_origin_for(TIARIS, legacy, stored),
                None,
                "{stored}"
            );
        }
        if REQUIRED_MANAGE_ORIGIN == TIARIS {
            assert_eq!(effective_manage_origin("https://dev.tiaris.com"), None);
        }
    }

    #[test]
    fn cybex_build_accepts_nothing_new() {
        let legacy = legacy_manage_origin(CYBEX, None);
        assert!(legacy_pair_allowed(CYBEX, legacy));
        assert_eq!(effective_origin_for(CYBEX, legacy, CYBEX), Some(CYBEX));
        for stored in [
            TIARIS,
            "https://dev.tiaris.com",
            "https://manage.example.test",
        ] {
            assert_eq!(
                effective_origin_for(CYBEX, legacy, stored),
                None,
                "{stored}"
            );
        }
    }

    #[test]
    fn production_builds_refuse_every_other_alias_pair() {
        let dev = "https://manage.example.test";
        let old = "https://old.example.test";
        for (required, legacy) in [
            (TIARIS, None),
            (TIARIS, Some(TIARIS)),
            (TIARIS, Some(dev)),
            (TIARIS, Some("")),
            (CYBEX, Some(TIARIS)),
            (CYBEX, Some(dev)),
            (dev, Some(TIARIS)),
            (dev, Some(CYBEX)),
            (dev, Some(dev)),
        ] {
            assert!(
                !legacy_pair_allowed(required, legacy),
                "{required} {legacy:?}"
            );
        }
        // An explicit override of the release pair names the same pair.
        assert_eq!(legacy_manage_origin(TIARIS, Some(CYBEX)), Some(CYBEX));
        assert_eq!(legacy_manage_origin(TIARIS, Some("")), Some(CYBEX));
        // Proof builds for non-production origins may name one alias of their own.
        assert_eq!(legacy_manage_origin(dev, None), None);
        assert!(legacy_pair_allowed(dev, None));
        assert_eq!(legacy_manage_origin(dev, Some(old)), Some(old));
        assert!(legacy_pair_allowed(dev, Some(old)));
        assert_eq!(effective_origin_for(dev, Some(old), old), Some(dev));
        assert_eq!(effective_origin_for(dev, Some(old), TIARIS), None);
        assert!(legacy_pair_allowed(
            REQUIRED_MANAGE_ORIGIN,
            LEGACY_MANAGE_ORIGIN
        ));
    }

    #[test]
    fn pre_destructive_failure_keeps_raw_diagnostics_local() {
        let failure = PreDestructiveFailure::new(
            "network_preflight_failed",
            "Nest could not verify the approved wired network before disk preparation.",
            anyhow::anyhow!("run arping with secret token should stay local"),
        );
        assert!(
            failure
                .code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        );
        assert!(failure.public_message.len() <= 512);
        assert!(!failure.public_message.contains("arping"));
        assert!(!failure.public_message.contains("secret"));
        assert!(failure.source.to_string().contains("arping"));
    }

    #[test]
    fn failed_bootstrap_releases_state_for_its_read_only_retry() {
        // Tiaris production #20: systemd restarts a failed bootstrap, and the
        // restarted process refuses a STATE mount that is still writable.
        let source = include_str!("mod.rs");
        let prepare = source
            .split_once("pub async fn prepare(")
            .expect("prepare entry point")
            .1
            .split_once("async fn prepare_with_status")
            .expect("prepare body boundary")
            .0;
        let failed = prepare
            .find("status.process_failed();")
            .expect("failure projection");
        let released = prepare
            .find("storage::release_state_mounts(&options.state_mount);")
            .expect("a failed bootstrap releases STATE before it exits");
        assert!(failed < released);
    }

    #[test]
    fn pre_destructive_failure_is_reported_before_plan_acknowledgement() {
        let source = include_str!("mod.rs");
        let prepare = source
            .split_once("pub async fn prepare")
            .expect("prepare entry point")
            .1
            .split_once("struct PreDestructiveFailure")
            .expect("pre-destructive failure boundary")
            .0;
        let preflight = prepare
            .find("prepare_approved_plan(")
            .expect("approved plan preflight");
        let recovery = prepare
            .find("report_failure_and_wait_for_retry(")
            .expect("signed failure recovery");
        let acknowledged = prepare
            .find("authorize_storage_creation(")
            .expect("plan acknowledgement");

        assert!(preflight < recovery);
        assert!(recovery < acknowledged);

        let reporting = source
            .split_once("async fn report_failure_and_wait_for_retry")
            .expect("failure reporting helper")
            .1
            .split_once("async fn wait_for_approved_plan")
            .expect("approved-plan polling boundary")
            .0;
        assert!(reporting.contains("\"failed\""));
        assert!(reporting.contains("client.poll_plan(provisioning_key)"));
        assert!(reporting.contains("plan.id != failed_plan.id"));
    }
}
