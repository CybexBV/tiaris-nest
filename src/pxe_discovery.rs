//! Narrow handoff between signed Management configuration and the privileged
//! appliance PXE supervisor. The main service never gains network privileges.
//!
//! A site has one Nest, so the supervisor answers every UEFI computer and needs
//! only this Nest's identity, whether Tiaris sent its document whole, and the
//! boot file this Nest serves.
//!
//! The file is read by two generations. The supervisor of Nest 0.2.177 needs
//! `peers` (with this Nest's own row) and `clients` in it, and this release's
//! supervisor reads a file that 0.2.177 wrote (the boot file from the own
//! row). So an update serves at once with the file it finds, and a rollback
//! to 0.2.177 finds a file it can read. Drop both lists once no Nest can go
//! back to 0.2.177.
use crate::AppState;
use anyhow::{Result, bail};
use axum::{Json, extract::State};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub const CAPABILITY: &str = "pxe_proxy_v1";
const STATUS_PATH: &str = "/run/tiaris-nest-pxe/status.json";
/// Refresh an unchanged active PXE discovery document once its `received_at`
/// heartbeat is at least this old. Well below `tiaris-nest-pxe`'s 300 s
/// `MAX_AGE` so idle appliances never report `inventory_stale`.
const HEARTBEAT_REFRESH_INTERVAL_SECONDS: i64 = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Desired {
    pub schema: String,
    pub server_device_id: String,
    pub complete: bool,
    /// Unused here; written as Tiaris sent them, for a rollback to 0.2.177.
    #[serde(default)]
    pub peers: Vec<Value>,
    #[serde(default)]
    pub clients: Vec<Value>,
}

/// Written after a sync with Tiaris. Without Tiaris the supervisor keeps
/// serving with the last complete document and reports it as stale
/// (`received_at`). An incomplete document never replaces a complete one:
/// Tiaris could not vouch for the whole of it this time, which is no reason
/// to stop starting computers. A complete one that lacks this Nest's own row
/// keeps the row the file has, with the boot file the Nest serves now. Only
/// `None` withdraws.
pub fn persist(
    state: &AppState,
    desired: Option<&Desired>,
    bootloader_filename: &str,
) -> Result<()> {
    if !crate::appliance::is_managed_appliance() {
        return Ok(());
    }
    persist_at(
        &state.config.manage.state_path,
        desired,
        bootloader_filename,
    )
}

pub async fn persist_async(
    state: &AppState,
    desired: Option<Desired>,
    bootloader_filename: String,
) -> Result<()> {
    if !crate::appliance::is_managed_appliance() {
        return Ok(());
    }
    let state_path = state.config.manage.state_path.clone();
    tokio::task::spawn_blocking(move || {
        persist_at(&state_path, desired.as_ref(), &bootloader_filename)
    })
    .await
    .map_err(|error| anyhow::anyhow!("join PXE discovery write: {error}"))?
}

fn persist_at(
    state_path: &Path,
    desired: Option<&Desired>,
    bootloader_filename: &str,
) -> Result<()> {
    persist_at_timestamp(
        state_path,
        desired,
        bootloader_filename,
        Utc::now().timestamp(),
    )
}

fn persist_at_timestamp(
    state_path: &Path,
    desired: Option<&Desired>,
    bootloader_filename: &str,
    now: i64,
) -> Result<()> {
    let parent = state_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("PXE state directory missing"))?;
    let dir_lock = crate::state_files::dir_sync_lock(parent);
    let _dir_guard = dir_lock.lock().unwrap_or_else(|e| e.into_inner());
    let path = parent.join("pxe-discovery.json");
    let before_meta = fs::symlink_metadata(&path).ok();
    let before_doc = fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let before = before_doc
        .as_ref()
        .and_then(|doc| doc.get("desired"))
        .cloned()
        .unwrap_or_default();
    let mut desired = desired.cloned();
    if let Some(desired) = &mut desired {
        if !desired.complete && before["complete"] == true {
            return Ok(());
        }
        // Tiaris leaves this Nest's row out until the Nest reports again (a
        // new incarnation). The row the file has stays, or a rollback to
        // 0.2.177 would wait for that report before it answers.
        let own = |row: &&Value| row["server_device_id"] == desired.server_device_id.as_str();
        if !desired.peers.iter().any(|row| own(&row)) {
            let kept = before["peers"].as_array().into_iter().flatten().filter(own);
            desired.peers.extend(kept.cloned().map(|mut row| {
                // With the boot file this Nest serves now, not then.
                row["bootloader_filename"] = bootloader_filename.into();
                row
            }));
        }
    }
    let existing_identity = before_meta.as_ref().and_then(|meta| {
        (meta.file_type().is_file()
            && meta.nlink() == 1
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.permissions().mode() & 0o777 == 0o600)
            .then(|| crate::state_files::FileIdentity::from_metadata(meta))
    });
    if let (Some(identity), Some(doc)) = (existing_identity, before_doc.as_ref()) {
        let desired_value = serde_json::to_value(&desired)?;
        let same_content = doc.get("desired") == Some(&desired_value)
            && doc.get("bootloader_filename").and_then(Value::as_str) == Some(bootloader_filename);
        let heartbeat_fresh = desired.is_none()
            || doc
                .get("received_at")
                .and_then(Value::as_i64)
                .is_some_and(|at| at <= now && now - at < HEARTBEAT_REFRESH_INTERVAL_SECONDS);
        if same_content && heartbeat_fresh {
            crate::state_files::confirm_durable_identity(parent, &path, identity)?;
            return Ok(());
        }
    }
    let value = json!({"received_at":now, "desired":desired,
        "bootloader_filename":bootloader_filename});
    let bytes = serde_json::to_vec(&value)?;
    if bytes.len() > 2 * 1024 * 1024 {
        bail!("PXE discovery inventory exceeds bound");
    }
    let temporary = parent.join(format!(".pxe-discovery-{}", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        // The rename itself must survive a power cut: a withdrawal that came
        // back as the older document would answer network starts again.
        crate::state_files::rename_and_sync(parent, &temporary, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Tiaris removed or replaced this Nest: it stops answering network starts.
/// A retired Nest gets no document any more, so nothing else would stop it.
pub fn withdraw(state: &AppState) -> Result<()> {
    persist(state, None, "")
}

pub async fn withdraw_async(state: &AppState) -> Result<()> {
    persist_async(state, None, String::new()).await
}

pub fn status() -> Value {
    read_status(Path::new(STATUS_PATH), Utc::now().timestamp())
        .unwrap_or_else(|| json!({"status":"unavailable","reason":"supervisor_unavailable","operational":false,"eligible":false}))
}

fn read_status(path: &Path, now: i64) -> Option<Value> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    if value.get("schema")?.as_str()? != "tiaris.nest.pxe-status.v1" {
        return None;
    }
    let age = now.checked_sub(value.get("checked_at")?.as_i64()?)?;
    if !(0..=45).contains(&age) {
        return None;
    }
    let status = value.get("status")?.as_str()?;
    if !matches!(status, "active" | "unavailable") {
        return None;
    }
    let reason = value.get("reason")?.as_str()?;
    if reason.len() > 80 || !reason.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
        return None;
    }
    Some(json!({"status":status,"reason":reason,
        "identity": value.get("identity").and_then(Value::as_str).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        "operational":status == "active",
        "eligible":value.get("eligible").and_then(Value::as_bool).unwrap_or(false)}))
}

/// Public, credential-free liveness used only after matching the peer's MAC
/// on the managed interface. Never exposes tenant or boot-client inventories.
pub async fn candidate(State(state): State<AppState>) -> Json<Value> {
    let status = status();
    let ready = crate::readiness::probe(&state).await.ready;
    Json(
        json!({"schema":"tiaris.nest.pxe-candidate.v1", "ready":ready, "identity":status.get("identity"),
        "eligible":ready && status.get("eligible").and_then(Value::as_bool) == Some(true)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// `pxe-discovery.json` as Nest 0.2.177 wrote it (its supervisor reads
    /// `peers` and `clients`). The supervisor's tests read the same file.
    const NEST_0_2_177: &str = include_str!("../protocol/fixtures/pxe-discovery-nest-0.2.177.json");

    fn directory() -> std::path::PathBuf {
        let directory =
            std::env::temp_dir().join(format!("pxe-inventory-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        directory
    }

    fn written(directory: &Path) -> Value {
        serde_json::from_slice(&fs::read(directory.join("pxe-discovery.json")).unwrap()).unwrap()
    }

    fn document(complete: bool) -> Desired {
        Desired {
            schema: "tiaris.nest.pxe-discovery.v1".into(),
            server_device_id: "qualification".into(),
            complete,
            peers: vec![],
            clients: vec![],
        }
    }

    #[test]
    fn inventory_is_atomic_private_and_revoked_when_removed_from_manage() {
        let directory = directory();
        let state = directory.join("manage-state.json");
        persist_at(&state, Some(&document(true)), "snponly.efi").unwrap();
        let value = written(&directory);
        assert_eq!(value["desired"]["server_device_id"], "qualification");
        assert_eq!(value["bootloader_filename"], "snponly.efi");
        assert!(value["received_at"].as_i64().unwrap() <= Utc::now().timestamp());
        assert_eq!(
            fs::metadata(directory.join("pxe-discovery.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        persist_at(&state, None, "").unwrap();
        assert!(written(&directory)["desired"].is_null());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn nest_0_2_177_reads_the_file_after_a_rollback() {
        // Under `desired` the file is what 0.2.177 wrote for the same
        // document from Tiaris: every field, both lists, nothing else. Its
        // supervisor ignores the boot file beside it.
        let before: Value = serde_json::from_str(NEST_0_2_177).unwrap();
        let sent: Desired = serde_json::from_value(before["desired"].clone()).unwrap();
        let directory = directory();
        persist_at(
            &directory.join("manage-state.json"),
            Some(&sent),
            "ipxe.efi",
        )
        .unwrap();
        assert_eq!(written(&directory)["desired"], before["desired"]);
        // Tiaris leaves the row out until the Nest reports again. 0.2.177
        // does not answer without it, so the row the file has stays, with
        // the boot file the Nest serves now.
        let mut without_row = sent;
        without_row.peers.clear();
        let mut kept = before["desired"]["peers"].clone();
        kept[0]["bootloader_filename"] = "snponly.efi".into();
        persist_at(
            &directory.join("manage-state.json"),
            Some(&without_row),
            "snponly.efi",
        )
        .unwrap();
        assert_eq!(written(&directory)["desired"]["peers"], kept);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_incomplete_document_never_replaces_a_complete_one() {
        let directory = directory();
        let state = directory.join("manage-state.json");
        let path = directory.join("pxe-discovery.json");
        // The file an update from 0.2.177 finds is a complete one too.
        fs::write(&path, NEST_0_2_177).unwrap();
        persist_at(&state, Some(&document(false)), "snponly.efi").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), NEST_0_2_177);
        // A withdrawal stops it; after that there is nothing to keep.
        persist_at(&state, None, "").unwrap();
        assert!(written(&directory)["desired"].is_null());
        persist_at(&state, Some(&document(false)), "snponly.efi").unwrap();
        assert_eq!(written(&directory)["desired"]["complete"], false);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn expired_or_future_supervisor_evidence_cannot_claim_availability() {
        let path = std::env::temp_dir().join(format!("pxe-status-{}", uuid::Uuid::new_v4()));
        fs::write(
            &path,
            json!({"schema":"tiaris.nest.pxe-status.v1","checked_at":100,
            "status":"active","reason":"proxy_ready","eligible":true})
            .to_string(),
        )
        .unwrap();
        assert_eq!(read_status(&path, 110).unwrap()["operational"], true);
        assert!(read_status(&path, 146).is_none());
        assert!(read_status(&path, 99).is_none());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn unchanged_inventory_coalesces_heartbeat_writes_under_max_age() {
        let directory = directory();
        let state = directory.join("manage-state.json");
        let path = directory.join("pxe-discovery.json");
        let doc = document(true);
        persist_at_timestamp(&state, Some(&doc), "snponly.efi", 1_000).unwrap();
        let first_ino = fs::metadata(&path).unwrap().ino();
        // Within HEARTBEAT_REFRESH_INTERVAL_SECONDS: unchanged content skips rewrite.
        persist_at_timestamp(&state, Some(&doc), "snponly.efi", 1_060).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), first_ino);
        assert_eq!(written(&directory)["received_at"], 1_000);
        // Once due (>= 100 s): heartbeat is refreshed so supervisor stays fresh (< 300 s).
        persist_at_timestamp(&state, Some(&doc), "snponly.efi", 1_100).unwrap();
        let refreshed_ino = fs::metadata(&path).unwrap().ino();
        assert_ne!(refreshed_ino, first_ino);
        assert_eq!(written(&directory)["received_at"], 1_100);
        // Content change writes immediately even within the heartbeat window.
        persist_at_timestamp(&state, Some(&doc), "ipxe.efi", 1_105).unwrap();
        let changed_ino = fs::metadata(&path).unwrap().ino();
        assert_ne!(changed_ino, refreshed_ino);
        assert_eq!(written(&directory)["bootloader_filename"], "ipxe.efi");
        // Withdrawal writes immediately.
        persist_at_timestamp(&state, None, "", 1_106).unwrap();
        let withdrawn_ino = fs::metadata(&path).unwrap().ino();
        assert_ne!(withdrawn_ino, changed_ino);
        assert!(written(&directory)["desired"].is_null());
        // Repeated withdrawal when already withdrawn skips redundant rewrite.
        persist_at_timestamp(&state, None, "", 1_136).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().ino(), withdrawn_ino);
        fs::remove_dir_all(directory).unwrap();
    }
}
