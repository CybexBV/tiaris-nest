//! Admission of a root-staged Live image (`tools/live_image.py`).
//!
//! `<image_root>/current` names `images/<ID>/`, where `<ID>` is the SHA-256 of
//! its `live-manifest.json`. That manifest is signed by a release key and
//! names every file by size and digest, including the runtime's build record
//! `manifest.json`, which gives the kernel command line and the trust anchors
//! the image's seat client accepts. The Nest re-reads every byte before it
//! uses an image: root-owned, never a symlink, never writable by others.
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::wire::is_sha256_hex;

const DOMAIN: &[u8] = b"TIARIS-LIVE-IMAGE-V1\n";
const SCHEMA: &str = "tiaris.live.image.v1";
const BUILD_SCHEMA: &str = "tiaris.live.image-manifest.v1";
pub const SIGNED_MANIFEST: &str = "live-manifest.json";
pub const BUILD_RECORD: &str = "manifest.json";
pub const SQUASHFS: &str = "live.squashfs";
pub const EFI: &str = "live.efi";
const MIB: u64 = 1024 * 1024;
const MAX_SIGNED_MANIFEST_BYTES: u64 = 16 * 1024;
const LIVE_URL_PARAMETER: &str = "tiaris.live_url={live_url}";
const CONTEXT_PATH: &str = "etc/tiaris-live/context.json";

/// Every file the Nest serves or reads, with its largest allowed size.
/// `live.efi` is optional; the others are required.
const COMPONENTS: [(&str, u64, bool); 5] = [
    ("bzImage", 64 * MIB, true),
    ("initrd", 256 * MIB, true),
    (SQUASHFS, 8 * 1024 * MIB, true),
    (BUILD_RECORD, 64 * 1024, true),
    (EFI, 512 * MIB, false),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub sha256: String,
    pub size_bytes: u64,
}

/// A verified image: what the boot routes serve and what the TLS check needs.
#[derive(Clone, Debug)]
pub struct AdmittedImage {
    pub id: String,
    pub dir: PathBuf,
    pub components: BTreeMap<String, Component>,
    /// The command line without its terminal `tiaris.live_url=` parameter.
    pub kernel_params: String,
    pub anchors_sha256: Vec<String>,
    stamps: Vec<(String, Stamp)>,
}

/// What changes when a file is replaced or rewritten in place.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

impl AdmittedImage {
    pub fn squashfs_sha256(&self) -> &str {
        &self.components[SQUASHFS].sha256
    }

    pub fn has_efi(&self) -> bool {
        self.components.contains_key(EFI)
    }

    /// Whether every file is still the one that was verified (a cheap stat).
    pub fn still_intact(&self) -> bool {
        self.stamps.iter().all(|(name, stamp)| {
            fs::symlink_metadata(self.dir.join(name))
                .is_ok_and(|metadata| metadata.is_file() && Stamp::of(&metadata) == *stamp)
        })
    }

    /// The component a request may name, by name.
    pub fn component(&self, name: &str) -> Option<&Component> {
        (name != BUILD_RECORD && name != SIGNED_MANIFEST)
            .then(|| self.components.get(name))
            .flatten()
    }
}

/// The image ID `current` names, or `None` when Live is not switched on.
pub fn current_id(image_root: &Path, owner: u32) -> Result<Option<String>> {
    let path = image_root.join("current");
    let file = match open_trusted(&path, owner) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut text = String::new();
    file.take(80).read_to_string(&mut text)?;
    let id = text.strip_suffix('\n').unwrap_or(&text);
    ensure!(
        is_sha256_hex(id),
        "the current Live image pointer is invalid"
    );
    Ok(Some(id.to_string()))
}

/// Whether root switched Live on (cheap; does not verify the image).
pub fn opted_in(image_root: &Path) -> bool {
    fs::symlink_metadata(image_root.join("current")).is_ok_and(|m| m.is_file())
}

/// Verifies image `id` completely (reads every byte).
pub fn admit(
    image_root: &Path,
    id: &str,
    owner: u32,
    trusted_keys: &[String],
) -> Result<AdmittedImage> {
    ensure!(is_sha256_hex(id), "Live image ID is invalid");
    trusted_dir(image_root, owner)?;
    let images = image_root.join("images");
    trusted_dir(&images, owner)?;
    let dir = images.join(id);
    trusted_dir(&dir, owner)?;

    let mut raw = Vec::new();
    open_trusted(&dir.join(SIGNED_MANIFEST), owner)?
        .take(MAX_SIGNED_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 <= MAX_SIGNED_MANIFEST_BYTES,
        "Live manifest is too large"
    );
    ensure!(
        hex::encode(Sha256::digest(&raw)) == id,
        "Live manifest does not match its image ID"
    );
    let signed = verify_signed_manifest(&raw, trusted_keys)?;
    let components = signed_components(&signed)?;

    let mut stamps = Vec::new();
    for (name, component) in &components {
        let path = dir.join(name);
        stamps.push((name.clone(), verify_file(&path, owner, component)?));
    }
    let manifest_path = dir.join(SIGNED_MANIFEST);
    stamps.push((
        SIGNED_MANIFEST.to_string(),
        Stamp::of(&fs::symlink_metadata(&manifest_path)?),
    ));

    let mut build = Vec::new();
    open_trusted(&dir.join(BUILD_RECORD), owner)?
        .take(64 * 1024 + 1)
        .read_to_end(&mut build)?;
    ensure!(
        hex::encode(Sha256::digest(&build)) == components[BUILD_RECORD].sha256,
        "Live build record changed"
    );
    let (kernel_params, anchors_sha256) = build_details(&build, &signed, &components)?;
    Ok(AdmittedImage {
        id: id.to_string(),
        dir,
        components,
        kernel_params,
        anchors_sha256,
        stamps,
    })
}

fn verify_signed_manifest(raw: &[u8], trusted_keys: &[String]) -> Result<Value> {
    let mut record: Value = serde_json::from_slice(raw).context("Live manifest is not JSON")?;
    ensure!(
        canonical_bytes(&record)? == raw,
        "Live manifest is not canonical"
    );
    let object = record
        .as_object_mut()
        .ok_or_else(|| anyhow!("Live manifest must be an object"))?;
    let signature = object
        .remove("signature")
        .and_then(|value| value.as_str().map(str::to_string))
        .ok_or_else(|| anyhow!("Live manifest has no signature"))?;
    let signature = canonical_base64(&signature, 64).context("Live signature")?;
    let signature = Signature::from_bytes(signature.as_slice().try_into()?);
    let mut message = DOMAIN.to_vec();
    message.extend(canonical_bytes(&record)?);
    ensure!(!trusted_keys.is_empty(), "no Live signing key is trusted");
    let mut verified = false;
    for key in trusted_keys {
        let key = canonical_base64(key, 32).context("trusted Live key")?;
        let key = VerifyingKey::from_bytes(key.as_slice().try_into()?)?;
        if !key.is_weak() && key.verify_strict(&message, &signature).is_ok() {
            verified = true;
            break;
        }
    }
    ensure!(verified, "Live manifest signature is not trusted");
    let keys: Vec<&str> = record
        .as_object()
        .map(|object| object.keys().map(String::as_str).collect())
        .unwrap_or_default();
    ensure!(
        keys == [
            "architecture",
            "components",
            "manage_revision",
            "nixpkgs_revision",
            "schema"
        ],
        "Live manifest has unexpected fields"
    );
    ensure!(
        record["schema"] == SCHEMA && record["architecture"] == "x86_64-linux",
        "Live manifest has an unknown schema"
    );
    for field in ["manage_revision", "nixpkgs_revision"] {
        ensure!(
            record[field].as_str().is_some_and(is_revision),
            "Live manifest {field} is not a full revision"
        );
    }
    Ok(record)
}

fn signed_components(record: &Value) -> Result<BTreeMap<String, Component>> {
    let listed = record["components"]
        .as_object()
        .ok_or_else(|| anyhow!("Live manifest has no components"))?;
    for name in listed.keys() {
        ensure!(
            COMPONENTS.iter().any(|(known, _, _)| known == name),
            "Live manifest names an unknown component"
        );
    }
    let mut components = BTreeMap::new();
    for (name, limit, required) in COMPONENTS {
        let Some(value) = listed.get(name) else {
            ensure!(!required, "Live manifest lacks {name}");
            continue;
        };
        let object = value
            .as_object()
            .filter(|object| object.len() == 2)
            .ok_or_else(|| anyhow!("Live component {name} is malformed"))?;
        let sha256 = object
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|value| is_sha256_hex(value))
            .ok_or_else(|| anyhow!("Live component {name} digest is invalid"))?;
        let size_bytes = object
            .get("size_bytes")
            .and_then(Value::as_u64)
            .filter(|size| (1..=limit).contains(size))
            .ok_or_else(|| anyhow!("Live component {name} size is invalid"))?;
        components.insert(
            name.to_string(),
            Component {
                sha256: sha256.to_string(),
                size_bytes,
            },
        );
    }
    Ok(components)
}

/// The runtime's build record: the command line and the trust anchors.
fn build_details(
    raw: &[u8],
    signed: &Value,
    components: &BTreeMap<String, Component>,
) -> Result<(String, Vec<String>)> {
    let build: Value = serde_json::from_slice(raw).context("Live build record is not JSON")?;
    ensure!(
        build["schema"] == BUILD_SCHEMA
            && build["architecture"] == signed["architecture"]
            && build["live_protocol"] == 1
            && build["format"] == "live-squashfs-v1"
            && build["manage_source_revision"] == signed["manage_revision"]
            && build["nixpkgs_revision"] == signed["nixpkgs_revision"],
        "Live build has incompatible provenance"
    );
    let mut expected = serde_json::Map::new();
    for (name, component) in components {
        if name == BUILD_RECORD || name == EFI {
            continue;
        }
        expected.insert(
            name.clone(),
            serde_json::json!({"sha256": component.sha256, "size_bytes": component.size_bytes}),
        );
    }
    ensure!(
        build["components"] == Value::Object(expected),
        "Live components differ from the build record"
    );
    if let Some(context) = build.get("context") {
        ensure!(
            context["cpio_path"] == CONTEXT_PATH,
            "Live build expects its context elsewhere"
        );
    }
    let template = build["kernel_cmdline_template"]
        .as_str()
        .ok_or_else(|| anyhow!("Live build has no command line"))?;
    let kernel_params = kernel_params(template)?;
    let anchors = build["trust"]["anchors_sha256"]
        .as_array()
        .filter(|anchors| !anchors.is_empty() && anchors.len() <= 16)
        .ok_or_else(|| anyhow!("Live build names no trust anchors"))?
        .iter()
        .map(|anchor| {
            anchor
                .as_str()
                .filter(|value| is_sha256_hex(value))
                .map(str::to_string)
                .ok_or_else(|| anyhow!("Live trust anchor digest is invalid"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((kernel_params, anchors))
}

/// The template up to its terminal `tiaris.live_url={live_url}`, checked so it
/// cannot change the iPXE script around it.
pub(crate) fn kernel_params(template: &str) -> Result<String> {
    ensure!(
        template.len() <= 2048
            && template.bytes().all(|b| (0x20..0x7f).contains(&b))
            && template.matches("{live_url}").count() == 1,
        "Live command line template is invalid"
    );
    let words: Vec<&str> = template
        .split(' ')
        .filter(|word| !word.is_empty())
        .collect();
    ensure!(
        words.last() == Some(&LIVE_URL_PARAMETER),
        "Live command line must end with {LIVE_URL_PARAMETER}"
    );
    let params = words[..words.len() - 1].join(" ");
    ensure!(
        !params.chars().any(|c| matches!(
            c,
            '$' | '"' | '\'' | '\\' | '`' | ';' | '|' | '&' | '#' | '{' | '}'
        )),
        "Live command line has characters iPXE would interpret"
    );
    Ok(params)
}

fn is_revision(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn verify_file(path: &Path, owner: u32, expected: &Component) -> Result<Stamp> {
    let mut file = open_trusted(path, owner)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.size() == expected.size_bytes,
        "Live file {} has the wrong size",
        file_name(path)
    );
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut read = 0_u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        ensure!(read <= expected.size_bytes, "Live file grew while reading");
        hasher.update(&buffer[..n]);
    }
    ensure!(
        read == expected.size_bytes && hex::encode(hasher.finalize()) == expected.sha256,
        "Live file {} does not match its signed digest",
        file_name(path)
    );
    let after = fs::symlink_metadata(path)?;
    ensure!(
        Stamp::of(&after) == Stamp::of(&metadata),
        "Live file changed while reading"
    );
    Ok(Stamp::of(&metadata))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A regular file owned by `owner` that nobody else may write, opened without
/// following a symlink.
fn open_trusted(path: &Path, owner: u32) -> Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        bail!(
            "Live file {} is not a trusted regular file",
            file_name(path)
        );
    }
    Ok(file)
}

fn trusted_dir(path: &Path, owner: u32) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("Live image directory {} is missing", file_name(path)))?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        bail!("Live image directory {} is not trusted", file_name(path));
    }
    Ok(())
}

/// Sorted keys, `,`/`:` separators, UTF-8, one trailing LF (Python
/// `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
pub(crate) fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&sorted(value.clone()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let ordered: BTreeMap<String, Value> =
                map.into_iter().map(|(k, v)| (k, sorted(v))).collect();
            Value::Object(ordered.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.into_iter().map(sorted).collect()),
        other => other,
    }
}

fn canonical_base64(value: &str, length: usize) -> Result<Vec<u8>> {
    let decoded = STANDARD
        .decode(value.as_bytes())
        .map_err(|_| anyhow!("not standard Base64"))?;
    ensure!(
        decoded.len() == length && STANDARD.encode(&decoded) == value,
        "not canonical Base64 of {length} bytes"
    );
    Ok(decoded)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;

    pub(crate) struct Staged {
        pub id: String,
        pub public_key: String,
    }

    pub(crate) fn owner() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
    }

    fn component(bytes: &[u8]) -> Value {
        serde_json::json!({"sha256": hex::encode(Sha256::digest(bytes)), "size_bytes": bytes.len()})
    }

    /// Stages a signed image the way `tools/live_image.py stage` does.
    pub(crate) fn stage(root: &Path, anchors: &[String], efi: bool) -> Staged {
        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let public_key = STANDARD.encode(key.verifying_key().to_bytes());
        stage_with(root, anchors, efi, &key, |_| {}, public_key)
    }

    pub(crate) fn stage_with(
        root: &Path,
        anchors: &[String],
        efi: bool,
        key: &SigningKey,
        tweak: impl FnOnce(&mut Value),
        public_key: String,
    ) -> Staged {
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("bzImage", b"kernel".to_vec()),
            ("initrd", b"initrd".to_vec()),
            (SQUASHFS, b"squashfs".to_vec()),
        ];
        let rev = "1".repeat(40);
        let mut build_components = serde_json::Map::new();
        for (name, bytes) in &files {
            build_components.insert(name.to_string(), component(bytes));
        }
        let build = serde_json::json!({
            "schema": BUILD_SCHEMA, "architecture": "x86_64-linux", "format": "live-squashfs-v1",
            "live_protocol": 1, "manage_source_revision": rev, "nixpkgs_revision": rev,
            "kernel_cmdline_template": "init=/nix/store/x-nixos/init quiet tiaris.live_url={live_url}",
            "context": {"cpio_path": CONTEXT_PATH, "max_bytes": 65536, "mode": "0600"},
            "trust": {"anchors_sha256": anchors},
            "components": build_components,
        });
        let build_bytes = canonical_bytes(&build).unwrap();
        let mut components = build_components.clone();
        components.insert(BUILD_RECORD.into(), component(&build_bytes));
        if efi {
            components.insert(EFI.into(), component(b"uki"));
        }
        let mut record = serde_json::json!({
            "schema": SCHEMA, "architecture": "x86_64-linux",
            "manage_revision": rev, "nixpkgs_revision": rev, "components": components,
        });
        tweak(&mut record);
        let mut message = DOMAIN.to_vec();
        message.extend(canonical_bytes(&record).unwrap());
        record["signature"] = Value::String(STANDARD.encode(key.sign(&message).to_bytes()));
        let signed = canonical_bytes(&record).unwrap();
        let id = hex::encode(Sha256::digest(&signed));
        let dir = root.join("images").join(&id);
        fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in &files {
            write(&dir.join(name), bytes);
        }
        write(&dir.join(BUILD_RECORD), &build_bytes);
        if efi {
            write(&dir.join(EFI), b"uki");
        }
        write(&dir.join(SIGNED_MANIFEST), &signed);
        for path in [root.to_path_buf(), root.join("images"), dir.clone()] {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = fs::remove_file(root.join("current"));
        write(&root.join("current"), format!("{id}\n").as_bytes());
        Staged { id, public_key }
    }

    fn temp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("live-image-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_signed_staged_image_is_admitted_with_its_build_details() {
        let root = temp();
        let staged = stage(&root, &["e".repeat(64)], true);
        assert_eq!(current_id(&root, owner()).unwrap(), Some(staged.id.clone()));
        let image = admit(&root, &staged.id, owner(), &[staged.public_key.clone()]).unwrap();
        assert_eq!(image.kernel_params, "init=/nix/store/x-nixos/init quiet");
        assert_eq!(image.anchors_sha256, vec!["e".repeat(64)]);
        assert!(image.has_efi() && image.still_intact());
        assert!(image.component(BUILD_RECORD).is_none());
        assert!(image.component("bzImage").is_some());
        assert_eq!(
            image.squashfs_sha256(),
            hex::encode(Sha256::digest(b"squashfs"))
        );

        // A file replaced after admission is noticed by the cheap check.
        let path = image.dir.join("initrd");
        fs::set_permissions(&image.dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(&path).unwrap();
        write(&path, b"initrd");
        assert!(!image.still_intact());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn untrusted_or_altered_images_are_refused() {
        let other = STANDARD.encode(
            SigningKey::from_bytes(&[9_u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let root = temp();
        let staged = stage(&root, &["e".repeat(64)], false);
        assert!(admit(&root, &staged.id, owner(), &[other]).is_err());
        assert!(admit(&root, &staged.id, owner() + 1, &[staged.public_key.clone()]).is_err());
        let dir = root.join("images").join(&staged.id);
        fs::set_permissions(dir.join("live.squashfs"), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(admit(&root, &staged.id, owner(), &[staged.public_key.clone()]).is_err());
        fs::set_permissions(dir.join("live.squashfs"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(dir.join("live.squashfs"), b"squashfX").unwrap();
        assert!(admit(&root, &staged.id, owner(), &[staged.public_key.clone()]).is_err());
        fs::remove_dir_all(&root).unwrap();

        let key = SigningKey::from_bytes(&[7_u8; 32]);
        let public = STANDARD.encode(key.verifying_key().to_bytes());
        for tweak in [
            (|record: &mut Value| record["extra"] = Value::Bool(true)) as fn(&mut Value),
            |record| record["schema"] = "tiaris.live.image.v2".into(),
            |record| {
                record["components"]["unknown"] =
                    serde_json::json!({"sha256":"0".repeat(64),"size_bytes":1})
            },
        ] {
            let root = temp();
            let staged = stage_with(&root, &["e".repeat(64)], false, &key, tweak, public.clone());
            assert!(admit(&root, &staged.id, owner(), &[public.clone()]).is_err());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn the_command_line_must_end_with_the_live_url() {
        assert_eq!(
            kernel_params("init=/x quiet tiaris.live_url={live_url}").unwrap(),
            "init=/x quiet"
        );
        for bad in [
            "tiaris.live_url={live_url} quiet",
            "init=/x",
            "x=${net0/mac} tiaris.live_url={live_url}",
            "a;b tiaris.live_url={live_url}",
            "a\tb tiaris.live_url={live_url}",
        ] {
            assert!(kernel_params(bad).is_err(), "{bad}");
        }
    }
}
