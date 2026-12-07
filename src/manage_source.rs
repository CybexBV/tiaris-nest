use std::collections::HashMap;
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANAGE_SOURCE_URL_TEMPLATE: &str =
    "tarball+file:///usr/share/tiaris-nest/manage-source/{revision}.tar";
pub const MANAGE_SOURCE_METADATA_SCHEMA: &str = "tiaris.nest.manage-source.v1";
const MAX_METADATA_BYTES: u64 = 16 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManageSourceMetadata {
    // Keep fields in lexical order. The package builder emits canonical
    // compact sorted JSON and this order makes the byte comparison explicit.
    filename: String,
    revision: String,
    schema: String,
    sha256: String,
    size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManageSource {
    pub url: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct VerifiedArchiveKey {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

fn verified_archive_cache() -> &'static Mutex<HashMap<VerifiedArchiveKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<VerifiedArchiveKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

const PREFETCH_TIMEOUT: Duration = Duration::from_secs(30);
const PREFETCH_FAILURE_COOLDOWN: Duration = Duration::from_secs(5 * 60);

struct CachedNarHashEntry {
    value: Option<String>,
    cached_at: Instant,
}

fn unpacked_nar_hash_cache() -> &'static Mutex<HashMap<(String, String), CachedNarHashEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String), CachedNarHashEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Non-blocking cache lookup of the unpacked `narHash` for a verified
/// `tarball+file://` source archive. Call [`warm_unpacked_nar_hash`] in async
/// context before command assembly so prefetching never blocks a Tokio worker.
pub fn cached_unpacked_nar_hash_if_present(verified: &VerifiedManageSource) -> Option<String> {
    let key = (verified.url.clone(), verified.sha256.clone());
    unpacked_nar_hash_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .and_then(|entry| entry.value.clone())
}

fn record_unpacked_nar_hash(key: (String, String), resolved: Option<String>, cancelled: bool) {
    if resolved.is_none() && cancelled {
        return;
    }
    let mut cache = unpacked_nar_hash_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if resolved.is_none() && cache.get(&key).is_some_and(|entry| entry.value.is_some()) {
        return;
    }
    if cache.len() >= 32 {
        cache.clear();
    }
    cache.insert(
        key,
        CachedNarHashEntry {
            value: resolved,
            cached_at: Instant::now(),
        },
    );
}

/// Resolve and cache the unpacked directory `narHash` (SRI sha256) of a verified
/// `tarball+file://` source archive off the async runtime thread with a bounded
/// timeout and failure cooldown. Failures are ignored so callers fall back to
/// the plain verified URL.
pub async fn warm_unpacked_nar_hash(nix_binary: &str, verified: &VerifiedManageSource) {
    let key = (verified.url.clone(), verified.sha256.clone());
    {
        let cache = unpacked_nar_hash_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.get(&key) {
            if entry.value.is_some() || entry.cached_at.elapsed() < PREFETCH_FAILURE_COOLDOWN {
                return;
            }
        }
    }
    let nix_binary = nix_binary.to_string();
    let url = verified.url.clone();
    let cancellation = crate::subprocess::current_cancellation();
    let blocking_cancellation = cancellation.clone();
    let resolved = tokio::task::spawn_blocking(move || {
        let mut command = crate::nix_command::std_command(&nix_binary);
        command.args(["flake", "prefetch", "--json", &url]);
        let output = crate::subprocess::blocking_output(
            &mut command,
            PREFETCH_TIMEOUT,
            &blocking_cancellation,
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        parsed
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .filter(|value| crate::build::valid_nar_hash(value))
            .map(str::to_string)
    })
    .await
    .ok()
    .flatten();
    record_unpacked_nar_hash(key, resolved, cancellation.is_cancelled());
}

pub fn normalize_url_template(value: &str, allow_private_fixture: bool) -> Result<String> {
    let value = value.trim();
    if value == MANAGE_SOURCE_URL_TEMPLATE {
        return Ok(value.to_string());
    }
    if !allow_private_fixture {
        bail!("build.manage_source_url_template must use the packaged Tiaris source archive");
    }
    let path = archive_path_from_template(value, &"0".repeat(40))?;
    if path.file_name().and_then(|name| name.to_str()) != Some(&format!("{}.tar", "0".repeat(40))) {
        bail!("build.manage_source_url_template must end in {{revision}}.tar");
    }
    Ok(value.to_string())
}

pub fn verify_revision(
    template: &str,
    revision: &str,
    allow_private_fixture: bool,
) -> Result<VerifiedManageSource> {
    validate_revision(revision)?;
    let template = normalize_url_template(template, allow_private_fixture)?;
    let archive_path = archive_path_from_template(&template, revision)?;
    let expected_filename = format!("{revision}.tar");
    if archive_path.file_name().and_then(|name| name.to_str()) != Some(&expected_filename) {
        bail!("packaged Tiaris source archive filename does not match its revision");
    }
    let metadata_path = archive_path.with_extension("json");
    // The allow flag permits a service-owned development fixture, but it must
    // not weaken or change the ownership contract of the canonical packaged
    // archive. Package-managed source remains immutable and root-owned even
    // when other private development release URLs are enabled.
    let (owner_uid, owner_gid) = if is_private_fixture_template(&template) {
        unsafe { (libc::geteuid(), libc::getegid()) }
    } else {
        (0, 0)
    };
    verify_parent_directory(
        archive_path
            .parent()
            .ok_or_else(|| anyhow!("packaged Tiaris source archive has no parent directory"))?,
        owner_uid,
        owner_gid,
    )?;

    let mut metadata_file =
        open_verified_file(&metadata_path, owner_uid, owner_gid, MAX_METADATA_BYTES)?;
    let mut metadata_body = Vec::new();
    metadata_file
        .by_ref()
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut metadata_body)
        .context("read packaged Tiaris source metadata")?;
    if metadata_body.is_empty() || metadata_body.len() as u64 > MAX_METADATA_BYTES {
        bail!("packaged Tiaris source metadata size is outside its bound");
    }
    let metadata: ManageSourceMetadata =
        serde_json::from_slice(&metadata_body).context("parse packaged Tiaris source metadata")?;
    let mut canonical =
        serde_json::to_vec(&metadata).context("serialize packaged Tiaris source metadata")?;
    canonical.push(b'\n');
    if canonical != metadata_body {
        bail!("packaged Tiaris source metadata is not canonical compact sorted JSON");
    }
    if metadata.schema != MANAGE_SOURCE_METADATA_SCHEMA
        || metadata.revision != revision
        || metadata.filename != expected_filename
        || !is_sha256(&metadata.sha256)
        || metadata.size_bytes == 0
        || metadata.size_bytes > MAX_ARCHIVE_BYTES
    {
        bail!("packaged Tiaris source metadata does not match the requested revision");
    }

    let mut archive = open_verified_file(&archive_path, owner_uid, owner_gid, MAX_ARCHIVE_BYTES)?;
    let archive_meta = archive
        .metadata()
        .context("inspect packaged Tiaris source archive")?;
    let archive_size = archive_meta.len();
    if archive_size != metadata.size_bytes {
        bail!("packaged Tiaris source archive size does not match its metadata");
    }
    let cache_key = VerifiedArchiveKey {
        dev: archive_meta.dev(),
        ino: archive_meta.ino(),
        len: archive_meta.len(),
        mtime: archive_meta.mtime(),
        mtime_nsec: archive_meta.mtime_nsec(),
        ctime: archive_meta.ctime(),
        ctime_nsec: archive_meta.ctime_nsec(),
    };
    let already_verified = verified_archive_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key)
        .is_some_and(|cached_sha| cached_sha == &metadata.sha256);
    if !already_verified {
        let mut hasher = Sha256::new();
        let copied = std::io::copy(&mut archive, &mut hasher)
            .context("hash packaged Tiaris source archive")?;
        if copied != metadata.size_bytes || hex::encode(hasher.finalize()) != metadata.sha256 {
            bail!("packaged Tiaris source archive SHA-256 does not match its metadata");
        }
        let mut cache = verified_archive_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(cache_key, metadata.sha256.clone());
    }

    Ok(VerifiedManageSource {
        url: template.replace("{revision}", revision),
        sha256: metadata.sha256,
        size_bytes: metadata.size_bytes,
    })
}

fn archive_path_from_template(template: &str, revision: &str) -> Result<PathBuf> {
    if template.len() > 4096
        || template.chars().any(char::is_control)
        || template.matches("{revision}").count() != 1
        || !template.starts_with("tarball+file:///")
        || template.contains('?')
        || template.contains('#')
        || template.contains('%')
    {
        bail!(
            "build.manage_source_url_template must be an absolute credential-free tarball+file URL with one {{revision}} placeholder"
        );
    }
    let expanded = template.replace("{revision}", revision);
    let path_text = expanded
        .strip_prefix("tarball+file://")
        .expect("validated tarball file URL");
    if path_text[1..].contains("//") || path_text.ends_with('/') {
        bail!("build.manage_source_url_template path is not canonical and absolute");
    }
    let path = PathBuf::from(path_text);
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        bail!("build.manage_source_url_template path is not canonical and absolute");
    }
    Ok(path)
}

fn validate_revision(revision: &str) -> Result<()> {
    if revision.len() != 40
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("packaged Tiaris source revision must be exact lowercase 40-hex");
    }
    Ok(())
}

fn is_private_fixture_template(template: &str) -> bool {
    template != MANAGE_SOURCE_URL_TEMPLATE
}

fn verify_parent_directory(path: &Path, owner_uid: u32, owner_gid: u32) -> Result<()> {
    let metadata = fs::symlink_metadata(path).with_context(|| {
        format!(
            "inspect packaged Tiaris source directory {}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != owner_uid
        || metadata.gid() != owner_gid
        || metadata.permissions().mode() & 0o777 != 0o755
    {
        bail!("packaged Tiaris source directory metadata is unsafe");
    }
    Ok(())
}

fn open_verified_file(
    path: &Path,
    owner_uid: u32,
    owner_gid: u32,
    maximum_size: u64,
) -> Result<File> {
    let link_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect packaged Tiaris source file {}", path.display()))?;
    if !link_metadata.file_type().is_file()
        || link_metadata.uid() != owner_uid
        || link_metadata.gid() != owner_gid
        || link_metadata.nlink() != 1
        || link_metadata.permissions().mode() & 0o777 != 0o444
        || link_metadata.len() == 0
        || link_metadata.len() > maximum_size
    {
        bail!("packaged Tiaris source file metadata is unsafe");
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .with_context(|| format!("open packaged Tiaris source file {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("inspect opened Tiaris source file {}", path.display()))?;
    if opened.dev() != link_metadata.dev()
        || opened.ino() != link_metadata.ino()
        || opened.uid() != owner_uid
        || opened.gid() != owner_gid
        || opened.nlink() != 1
        || opened.permissions().mode() & 0o777 != 0o444
        || opened.len() != link_metadata.len()
    {
        bail!("packaged Tiaris source file changed while it was opened");
    }
    Ok(file)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture() -> (PathBuf, String, String) {
        let revision = "a".repeat(40);
        let root = std::env::temp_dir().join(format!(
            "tiaris-nest-manage-source-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let archive = root.join(format!("{revision}.tar"));
        let body = b"deterministic Tiaris source archive";
        fs::write(&archive, body).unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o444)).unwrap();
        let metadata = ManageSourceMetadata {
            filename: format!("{revision}.tar"),
            revision: revision.clone(),
            schema: MANAGE_SOURCE_METADATA_SCHEMA.to_string(),
            sha256: hex::encode(Sha256::digest(body)),
            size_bytes: body.len() as u64,
        };
        let metadata_path = root.join(format!("{revision}.json"));
        let mut file = File::create(&metadata_path).unwrap();
        serde_json::to_writer(&mut file, &metadata).unwrap();
        file.write_all(b"\n").unwrap();
        drop(file);
        fs::set_permissions(&metadata_path, fs::Permissions::from_mode(0o444)).unwrap();
        let template = format!("tarball+file://{}/{{revision}}.tar", root.display());
        (root, revision, template)
    }

    #[test]
    fn verifies_exact_local_archive_and_metadata() {
        let (root, revision, template) = fixture();
        let verified = verify_revision(&template, &revision, true).unwrap();
        assert_eq!(verified.url, template.replace("{revision}", &revision));
        assert_eq!(verified.size_bytes, 35);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_corrupt_or_writable_packaged_source() {
        let (root, revision, template) = fixture();
        let archive = root.join(format!("{revision}.tar"));
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            verify_revision(&template, &revision, true)
                .unwrap_err()
                .to_string()
                .contains("metadata is unsafe")
        );
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&archive, b"different bytes").unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(
            verify_revision(&template, &revision, true)
                .unwrap_err()
                .to_string()
                .contains("size does not match")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hardlinked_or_symlinked_packaged_source() {
        use std::os::unix::fs::symlink;

        let (root, revision, template) = fixture();
        let archive = root.join(format!("{revision}.tar"));
        let second_link = root.join("second-link.tar");
        fs::hard_link(&archive, &second_link).unwrap();
        assert!(
            verify_revision(&template, &revision, true)
                .unwrap_err()
                .to_string()
                .contains("metadata is unsafe")
        );
        fs::remove_file(second_link).unwrap();
        fs::remove_file(&archive).unwrap();
        symlink("missing-target", &archive).unwrap();
        assert!(
            verify_revision(&template, &revision, true)
                .unwrap_err()
                .to_string()
                .contains("metadata is unsafe")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn production_template_is_fixed_to_package_storage() {
        assert_eq!(
            normalize_url_template(MANAGE_SOURCE_URL_TEMPLATE, false).unwrap(),
            MANAGE_SOURCE_URL_TEMPLATE
        );
        assert!(normalize_url_template("github:CybexHQ/manage/{revision}", false).is_err());
    }

    #[test]
    fn private_fixture_permission_does_not_change_canonical_package_ownership() {
        let normalized = normalize_url_template(MANAGE_SOURCE_URL_TEMPLATE, true).unwrap();
        assert_eq!(normalized, MANAGE_SOURCE_URL_TEMPLATE);
        assert!(!is_private_fixture_template(&normalized));

        let private = "tarball+file:///tmp/tiaris-nest-test/{revision}.tar";
        assert!(is_private_fixture_template(
            &normalize_url_template(private, true).unwrap()
        ));
    }

    #[tokio::test]
    async fn cancelled_or_failing_prefetch_does_not_clobber_or_cooldown_cache() {
        let verified = VerifiedManageSource {
            url: "tarball+file:///tmp/tiaris-nest-nonexistent-prefetch-test.tar".to_string(),
            sha256: "b".repeat(64),
            size_bytes: 16,
        };
        let key = (verified.url.clone(), verified.sha256.clone());

        // Pre-cancelled prefetch must not insert a 5-minute negative cooldown entry.
        let cancelled = tokio_util::sync::CancellationToken::new();
        cancelled.cancel();
        crate::subprocess::BUILD_CANCELLATION
            .scope(cancelled, async {
                warm_unpacked_nar_hash("/nonexistent/nix", &verified).await;
            })
            .await;
        assert!(
            !unpacked_nar_hash_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&key),
            "cancelled prefetch must not cache a negative cooldown"
        );

        // An existing valid narHash must never be overwritten with None by a racing failure.
        let good = format!("sha256-{}", "A".repeat(43) + "=");
        record_unpacked_nar_hash(key.clone(), Some(good.clone()), false);
        record_unpacked_nar_hash(key.clone(), None, false);
        assert_eq!(cached_unpacked_nar_hash_if_present(&verified), Some(good));
        unpacked_nar_hash_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }
}
