//! Wire formats of Tiaris Live v1 (contract.md): the plan Manage hands this
//! Nest, the report and final it sends back, and the seat API bodies. Hand-in
//! files follow Tiaris' `protocol/exam_handin.rs` limits exactly.
use std::collections::BTreeSet;

use anyhow::{Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const MAX_FILES: usize = 50;
pub const MAX_BYTES: u64 = 20 * 1024 * 1024;
const MAX_DEPTH: usize = 4;
const PATH_MAX_BYTES: usize = 512;
const NAME_MAX_BYTES: usize = 255;
/// Largest save body: the base64 of 20 MiB plus room for the file list.
pub const SAVE_BODY_MAX_BYTES: usize = (MAX_BYTES as usize).div_ceil(3) * 4 + 131_072;
/// A room has 2–31 PCs (manage.md).
pub const MAX_SEATS: usize = 31;
const MAX_NAME_CHARS: usize = 120;
const MAX_LABEL_CHARS: usize = 64;
/// Manage books 1 to 360 minutes, prepared at most a few hours ahead.
const MAX_SITTING_MINUTES: i64 = 360;
const MAX_PREPARE_MINUTES: i64 = 4 * 60;
/// The only policy v1 runs: offline Writer with hand-in (manage.md), in
/// Tiaris' canonical form; `policy_sha256` is the SHA-256 of these bytes.
pub const WRITER_POLICY: &str = r#"{"allowed_app_ids":["libreoffice-writer"],"connection_hosts":[],"schema_version":3,"start_url":null,"tools":["handin"],"website_rules":[]}"#;

#[derive(Clone, Debug, Deserialize)]
pub struct PlanList {
    pub version: u32,
    pub plans: Vec<Value>,
}

/// One armed sitting. Unknown fields are ignored so Manage can add some.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Plan {
    pub room_id: Uuid,
    pub organization_id: Uuid,
    pub sitting_id: Uuid,
    pub name: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub prepare_at: DateTime<Utc>,
    pub policy: Value,
    pub policy_sha256: String,
    pub seats: Vec<PlanSeat>,
    /// The Live image the room was rehearsed with; the sitting pins it.
    pub image_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct PlanSeat {
    pub mac: String,
    pub label: String,
    pub attempt_id: Option<Uuid>,
    pub accessibility: Option<Value>,
}

impl Plan {
    /// Parses and checks one plan for `organization_id` (this Nest's).
    pub fn parse(value: Value, organization_id: &str) -> Result<Self> {
        let plan: Plan = serde_json::from_value(value)?;
        plan.validate(organization_id)?;
        Ok(plan)
    }

    fn validate(&self, organization_id: &str) -> Result<()> {
        ensure!(
            Uuid::parse_str(organization_id).ok() == Some(self.organization_id),
            "plan belongs to another organization"
        );
        let name = self.name.trim();
        ensure!(
            !name.is_empty()
                && self.name.chars().count() <= MAX_NAME_CHARS
                && !self.name.chars().any(char::is_control),
            "plan name is invalid"
        );
        let minutes = (self.ends_at - self.starts_at).num_seconds();
        ensure!(
            (60..=MAX_SITTING_MINUTES * 60).contains(&minutes),
            "a sitting lasts 1 to {MAX_SITTING_MINUTES} minutes"
        );
        let lead = (self.starts_at - self.prepare_at).num_seconds();
        ensure!(
            (0..=MAX_PREPARE_MINUTES * 60).contains(&lead),
            "plan preparation time is out of range"
        );
        let writer: Value = serde_json::from_str(WRITER_POLICY)?;
        ensure!(
            self.policy == writer,
            "v1 runs only the offline Writer hand-in policy"
        );
        ensure!(
            self.policy_sha256 == sha256_hex(WRITER_POLICY),
            "plan policy digest does not match its policy"
        );
        ensure!(is_sha256_hex(&self.image_id), "plan image ID is invalid");
        ensure!(
            (2..=MAX_SEATS).contains(&self.seats.len()),
            "a plan has 2 to {MAX_SEATS} seats"
        );
        let mut macs = BTreeSet::new();
        let mut labels = BTreeSet::new();
        let mut attempts = BTreeSet::new();
        for seat in &self.seats {
            ensure!(
                is_canonical_mac(&seat.mac),
                "plan seat MAC is not canonical"
            );
            ensure!(macs.insert(seat.mac.as_str()), "plan lists a MAC twice");
            ensure!(
                !seat.label.trim().is_empty()
                    && seat.label.chars().count() <= MAX_LABEL_CHARS
                    && !seat.label.chars().any(char::is_control),
                "plan seat label is invalid"
            );
            ensure!(
                labels.insert(seat.label.as_str()),
                "plan lists a label twice"
            );
            if let Some(attempt) = seat.attempt_id {
                ensure!(attempts.insert(attempt), "plan lists an attempt twice");
            }
            if let Some(accessibility) = &seat.accessibility {
                ensure!(
                    accessibility.is_object(),
                    "plan accessibility must be an object"
                );
                ensure!(
                    seat.attempt_id.is_some(),
                    "a spare seat has no accessibility"
                );
            }
        }
        ensure!(!attempts.is_empty(), "a plan has at least one candidate");
        ensure!(
            attempts.len() < self.seats.len(),
            "a plan keeps at least one spare"
        );
        Ok(())
    }

    /// The digest that identifies this exact plan: a changed copy is ignored.
    pub fn digest(&self) -> String {
        sha256_hex(serde_json::to_vec(self).unwrap_or_default())
    }
}

/// `aa:bb:cc:dd:ee:ff`, lowercase.
pub fn is_canonical_mac(value: &str) -> bool {
    value.len() == 17
        && value.split(':').count() == 6
        && value.split(':').all(|part| {
            part.len() == 2
                && part
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Report {
    pub version: u32,
    pub ready: bool,
    pub staff_url: Option<String>,
    pub sitting_id: Option<Uuid>,
    pub phase: &'static str,
    pub seats: Vec<ReportSeat>,
    /// The pinned image of the held sitting, else the verified current one.
    pub image_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ReportSeat {
    pub mac: String,
    pub attempt_id: Option<Uuid>,
    pub generation: u32,
    pub status: &'static str,
    pub saved_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FinalUpload {
    pub version: u32,
    pub sitting_id: Uuid,
    pub attempt_id: Uuid,
    pub generation: u32,
    pub submission_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub files: Vec<HandinFile>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FinalReceipt {
    pub stored: bool,
    pub submission_id: Uuid,
}

/// Tiaris' `ExamHandinFile`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HandinFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub content_base64: String,
}

/// Whether `path` may name a hand-in file (`valid_handin_path` in Tiaris).
pub fn valid_handin_path(path: &str) -> bool {
    if path.is_empty() || path.len() > PATH_MAX_BYTES {
        return false;
    }
    let components: Vec<&str> = path.split('/').collect();
    components.len() <= MAX_DEPTH
        && components.iter().all(|name| {
            !name.is_empty()
                && name.len() <= NAME_MAX_BYTES
                && !name.starts_with('.')
                && !name.chars().any(|c| c.is_control() || c == '\\')
        })
}

/// Checks every hand-in limit and each file's content against its size and
/// digest. Returns the digest naming this exact file set.
pub fn validate_files(files: &[HandinFile]) -> Result<ContentDigest> {
    if files.len() > MAX_FILES {
        bail!("a save has at most {MAX_FILES} files");
    }
    let mut paths = BTreeSet::new();
    let mut total: u64 = 0;
    for file in files {
        ensure!(valid_handin_path(&file.path), "a file name is not allowed");
        ensure!(paths.insert(file.path.as_str()), "a file is listed twice");
        ensure!(is_sha256_hex(&file.sha256), "a file digest is invalid");
        total = total.saturating_add(file.size);
        ensure!(total <= MAX_BYTES, "a save has at most {MAX_BYTES} bytes");
        ensure!(
            file.content_base64.len() as u64 == file.size.div_ceil(3) * 4,
            "a file does not have its stated size"
        );
        let content = STANDARD
            .decode(file.content_base64.as_bytes())
            .map_err(|_| anyhow::anyhow!("a file is not valid base64"))?;
        ensure!(
            content.len() as u64 == file.size,
            "a file does not have its stated size"
        );
        ensure!(
            sha256_hex(&content) == file.sha256,
            "a file does not match its digest"
        );
    }
    Ok(ContentDigest::of(files, total))
}

/// Names the content of a file set independent of its order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentDigest {
    pub sha256: String,
    pub file_count: u32,
    pub bytes: u64,
}

impl ContentDigest {
    fn of(files: &[HandinFile], bytes: u64) -> Self {
        let mut sorted: Vec<&HandinFile> = files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut hasher = Sha256::new();
        hasher.update(b"tiaris-live-content-v1\n");
        for file in sorted {
            hasher.update(file.path.as_bytes());
            hasher.update(b"\0");
            hasher.update(file.size.to_string().as_bytes());
            hasher.update(b"\0");
            hasher.update(file.sha256.as_bytes());
            hasher.update(b"\n");
        }
        Self {
            sha256: hex::encode(hasher.finalize()),
            file_count: files.len() as u32,
            bytes,
        }
    }

    pub fn empty() -> Self {
        Self::of(&[], 0)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    pub mac: String,
}

#[derive(Debug, Serialize)]
pub struct JoinResponse {
    pub token: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SeatStateResponse {
    pub sitting_id: Uuid,
    pub attempt_id: Option<Uuid>,
    pub generation: u32,
    pub phase: &'static str,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
    pub policy: Option<Value>,
    pub accessibility: Option<Value>,
    pub saved_at: Option<DateTime<Utc>>,
    pub sequence: u64,
    /// Optional, read by the seat client when present (runtime.md §4).
    pub name: String,
    pub label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    pub attempt_id: Uuid,
    pub generation: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RestoreResponse {
    pub sequence: u64,
    pub files: Vec<HandinFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRequest {
    pub attempt_id: Uuid,
    pub generation: u32,
    pub sequence: u64,
    pub is_final: bool,
    pub files: Vec<HandinFile>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct SaveResponse {
    pub sequence: u64,
    pub saved_at: DateTime<Utc>,
    pub is_final: bool,
}

/// The boot context (runtime.md §2), exactly these keys.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootContext {
    pub url: String,
    pub token: String,
    pub mac: String,
    pub ca_pem: String,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) const ORG: &str = "11111111-1111-4111-8111-111111111111";

    pub(crate) fn file(path: &str, content: &[u8]) -> HandinFile {
        HandinFile {
            path: path.to_string(),
            size: content.len() as u64,
            sha256: sha256_hex(content),
            content_base64: STANDARD.encode(content),
        }
    }

    pub(crate) fn plan_value(starts_in_minutes: i64) -> Value {
        let now = Utc::now();
        json!({
            "room_id": "22222222-2222-4222-8222-222222222222",
            "organization_id": ORG,
            "sitting_id": "33333333-3333-4333-8333-333333333333",
            "name": "Mock exam",
            "starts_at": now + chrono::Duration::minutes(starts_in_minutes),
            "ends_at": now + chrono::Duration::minutes(starts_in_minutes + 60),
            "prepare_at": now + chrono::Duration::minutes(starts_in_minutes - 20),
            "policy": {"allowed_app_ids":["libreoffice-writer"],"connection_hosts":[],"schema_version":3,"start_url":null,"tools":["handin"],"website_rules":[]},
            "policy_sha256": sha256_hex(WRITER_POLICY),
            "image_id": "b".repeat(64),
            "seats": [
                {"mac":"02:00:00:00:00:01","label":"A1","attempt_id":"44444444-4444-4444-8444-444444444441","accessibility":null},
                {"mac":"02:00:00:00:00:02","label":"A2","attempt_id":"44444444-4444-4444-8444-444444444442","accessibility":{"screen_reader":true}},
                {"mac":"02:00:00:00:00:03","label":"A3","attempt_id":null,"accessibility":null}
            ],
            "future_field": true
        })
    }

    #[test]
    fn plans_are_checked_before_they_are_held() {
        assert!(Plan::parse(plan_value(30), ORG).is_ok());
        let other_org = "99999999-9999-4999-8999-999999999999";
        assert!(Plan::parse(plan_value(30), other_org).is_err());
        let cases: Vec<(&str, Value)> = vec![
            ("/seats/0/mac", json!("02:00:00:00:00:0A")),
            ("/seats/1/mac", json!("02:00:00:00:00:01")),
            ("/seats/1/label", json!("A1")),
            (
                "/seats/1/attempt_id",
                json!("44444444-4444-4444-8444-444444444441"),
            ),
            ("/seats/2/accessibility", json!({"magnifier": true})),
            ("/policy", json!([])),
            ("/policy/tools", json!([])),
            ("/policy_sha256", json!("a".repeat(64))),
            (
                "/seats/2/attempt_id",
                json!("44444444-4444-4444-8444-444444444443"),
            ),
            ("/name", json!(" ")),
            ("/image_id", json!("B".repeat(64))),
        ];
        for (pointer, replacement) in cases {
            let mut value = plan_value(30);
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert!(Plan::parse(value, ORG).is_err(), "{pointer}");
        }
        let mut late_prepare = plan_value(30);
        late_prepare["prepare_at"] = late_prepare["ends_at"].clone();
        assert!(Plan::parse(late_prepare, ORG).is_err());
        let mut too_long = plan_value(30);
        too_long["ends_at"] = json!(Utc::now() + chrono::Duration::minutes(30 + 361));
        assert!(Plan::parse(too_long, ORG).is_err());
        let mut only_spares = plan_value(30);
        for seat in only_spares["seats"].as_array_mut().unwrap() {
            seat["attempt_id"] = Value::Null;
            seat["accessibility"] = Value::Null;
        }
        assert!(Plan::parse(only_spares, ORG).is_err());
    }

    #[test]
    fn hand_in_limits_match_tiaris() {
        let ok = vec![file("Exam.odt", b"hello"), file("dir/a.txt", b"")];
        let digest = validate_files(&ok).unwrap();
        assert_eq!(digest.file_count, 2);
        assert_eq!(digest.bytes, 5);
        let mut reversed = ok.clone();
        reversed.reverse();
        assert_eq!(validate_files(&reversed).unwrap(), digest);
        for path in [".hidden", "a/../b", "a//b", "a\\b", "a/b/c/d/e", ""] {
            assert!(!valid_handin_path(path), "{path}");
        }
        let mut wrong_digest = file("a", b"x");
        wrong_digest.sha256 = sha256_hex(b"y");
        assert!(validate_files(&[wrong_digest]).is_err());
        let mut padded = file("a", b"x");
        padded.content_base64.push_str("====");
        assert!(validate_files(&[padded]).is_err());
        assert!(validate_files(&[file("a", b"1"), file("a", b"2")]).is_err());
        let many: Vec<_> = (0..51).map(|i| file(&format!("f{i}"), b"")).collect();
        assert!(validate_files(&many).is_err());
        let big = HandinFile {
            path: "big".into(),
            size: MAX_BYTES + 1,
            sha256: "0".repeat(64),
            content_base64: String::new(),
        };
        assert!(validate_files(&[big]).is_err());
        assert_ne!(validate_files(&ok).unwrap(), ContentDigest::empty());
    }
}
