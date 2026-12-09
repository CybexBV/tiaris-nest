//! Build-time closure SBOM extraction (`tiaris.closure-sbom.v1`).
//!
//! Extracts package names, versions, and nixpkgs-patched CVE IDs from a built
//! closure's runtime store paths while the build's out-link and `.drv` files
//! are still in `/nix/store`, before daily garbage collection can remove them.
//! Records are stored as bounded, schema-versioned state files under
//! `<state_dir>/sboms/` (no SQLite migrations).
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::findings::{
    absolute_store_path, closure_derivers, lower_background_priority, nix_store_binary,
    valid_store_path,
};
use crate::{config::AppConfig, state_files, subprocess::run_bounded_command};

pub(crate) const SCHEMA: &str = "tiaris.closure-sbom.v1";
/// Bump whenever SBOM extraction semantics improve so cached records for the
/// same toplevel store path are re-extracted on the next build.
pub(crate) const EXTRACTOR_VERSION: u32 = 1;

/// Maximum serialized SBOM file size (4 MiB).
const MAX_SBOM_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum retained SBOM files under `<state_dir>/sboms/`.
const MAX_SBOM_RECORDS: usize = 256;
/// Overall budget for one closure SBOM extraction (across all `nix` chunks).
const SBOM_EXTRACT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Per-command budget inside `SBOM_EXTRACT_TIMEOUT`.
const NIX_STEP_TIMEOUT: Duration = Duration::from_secs(2 * 60);
const NIX_STDOUT_MAX_BYTES: usize = 64 * 1024 * 1024;
const NIX_STDERR_MAX_BYTES: usize = 64 * 1024;
const VALID_DERIVERS_CHUNK: usize = 1000;
const DERIVATION_SHOW_CHUNK: usize = 250;

/// Output suffixes Nix appends to store path names (`curl-8.16.0-bin`).
const OUTPUT_SUFFIXES: [&str; 12] = [
    "-bin", "-dev", "-lib", "-man", "-doc", "-info", "-debug", "-static", "-data", "-modules",
    "-out", "-devdoc",
];

/// Store path prefixes that identify NixOS system glue rather than upstream packages.
const IGNORED_PREFIXES: [&str; 8] = [
    "nixos-system-",
    "system-path",
    "etc-",
    "unit-",
    "initrd-",
    "stage-1-",
    "stage-2-",
    "X-Restart-Triggers-",
];

/// Synthetic NixOS wrapper/companion derivation names lacking `pname`/`version`
/// that otherwise mask patched CVEs or emit bogus versions (e.g. `dbus-1` from
/// `makeDBusConf`, `linux-6.18.40-modules`, `python3-3.12.8-env`).
const IGNORED_SYNTHETIC_SUFFIXES: [&str; 3] = ["-env", "-modules", "-modules-shrunk"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClosureSbom {
    #[serde(default)]
    pub(crate) extractor_version: u32,
    pub(crate) toplevel_store_path: String,
    pub(crate) extracted_at: String,
    pub(crate) closure_path_count: usize,
    pub(crate) deriver_resolved_count: usize,
    pub(crate) packages: Vec<SbomPackage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SbomPackage {
    pub(crate) path: String,
    pub(crate) pname: String,
    pub(crate) version: String,
    /// Full parsed derivation name when it differs from `pname`
    /// (for example `python3.12-requests` when `pname` is `requests`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) drv_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) patched_cves: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DerivationMeta {
    outputs: BTreeSet<String>,
    package: Option<ParsedPackage>,
    patched_cves: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedPackage {
    pname: String,
    version: String,
    drv_name: Option<String>,
}

fn sboms_dir(data_dir: &Path) -> PathBuf {
    super::state_dir(data_dir).join("sboms")
}

fn sbom_file_name(toplevel_store_path: &str) -> String {
    let digest = Sha256::digest(toplevel_store_path.as_bytes());
    format!("{}.json", hex::encode(digest))
}

impl ClosureSbom {
    fn is_valid_for(&self, toplevel_store_path: &str) -> bool {
        self.extractor_version == EXTRACTOR_VERSION
            && self.toplevel_store_path == toplevel_store_path
            && valid_store_path(&self.toplevel_store_path)
            && DateTime::parse_from_rfc3339(&self.extracted_at).is_ok()
            && self.deriver_resolved_count <= self.closure_path_count
    }
}

/// Reads an existing valid SBOM for `toplevel_store_path`, if present.
pub(crate) fn read(data_dir: &Path, toplevel_store_path: &str) -> Option<ClosureSbom> {
    if !valid_store_path(toplevel_store_path) {
        return None;
    }
    let dir = sboms_dir(data_dir);
    let name = sbom_file_name(toplevel_store_path);
    state_files::read::<ClosureSbom>(&dir, &name, SCHEMA, MAX_SBOM_BYTES)
        .filter(|sbom| sbom.is_valid_for(toplevel_store_path))
}

async fn read_async(data_dir: PathBuf, toplevel_store_path: String) -> Option<ClosureSbom> {
    tokio::task::spawn_blocking(move || read(&data_dir, &toplevel_store_path))
        .await
        .ok()
        .flatten()
}

/// Best-effort build-time SBOM extraction. Never fails a build job.
pub(crate) async fn record_for_built_closure(config: &AppConfig, toplevel_store_path: &str) {
    if !valid_store_path(toplevel_store_path) {
        warn!(
            toplevel = %toplevel_store_path,
            "skipping closure SBOM extraction: output is not a valid store path"
        );
        return;
    }
    if read_async(
        config.paths.data_dir.clone(),
        toplevel_store_path.to_string(),
    )
    .await
    .is_some()
    {
        return;
    }
    let started = Instant::now();
    match extract_and_store(
        &config.build.nix_binary,
        &config.paths.data_dir,
        toplevel_store_path,
    )
    .await
    {
        Ok(sbom) => {
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            info!(
                toplevel = %sbom.toplevel_store_path,
                closure_path_count = sbom.closure_path_count,
                deriver_resolved_count = sbom.deriver_resolved_count,
                package_count = sbom.packages.len(),
                elapsed_ms,
                "recorded build-time closure SBOM"
            );
        }
        Err(error) => {
            warn!(
                toplevel = %toplevel_store_path,
                error = %format!("{error:#}"),
                "build-time closure SBOM extraction failed; build remains succeeded"
            );
        }
    }
}

async fn extract_and_store(
    nix_binary: &str,
    data_dir: &Path,
    toplevel_store_path: &str,
) -> Result<ClosureSbom> {
    let sbom = extract_closure_sbom(nix_binary, toplevel_store_path).await?;
    save(data_dir, &sbom).await?;
    Ok(sbom)
}

async fn save(data_dir: &Path, sbom: &ClosureSbom) -> Result<()> {
    let dir = sboms_dir(data_dir);
    let _guard = state_files::lock(&dir).await;
    let sbom = sbom.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let name = sbom_file_name(&sbom.toplevel_store_path);
        state_files::write(&dir, &name, SCHEMA, MAX_SBOM_BYTES, &sbom)?;
        prune_excess(&dir, MAX_SBOM_RECORDS);
        Ok(())
    })
    .await
    .context("join closure SBOM save task")?
}

fn prune_excess(dir: &Path, max_records: usize) {
    let names = state_files::list(dir, ".json", max_records.saturating_add(1024));
    if names.len() <= max_records {
        return;
    }
    let mut entries: Vec<(SystemTime, String)> = names
        .into_iter()
        .map(|name| {
            let mtime = std::fs::symlink_metadata(dir.join(&name))
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            (mtime, name)
        })
        .collect();
    // Sort newest first by file mtime; anything past `max_records` is pruned
    // without deserializing every cached SBOM JSON file.
    entries.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    for (_, name) in entries.into_iter().skip(max_records) {
        if let Err(error) = state_files::remove(dir, &name) {
            warn!(record = %name, error = %format!("{error:#}"), "could not prune old SBOM record");
        }
    }
}

async fn extract_closure_sbom(nix_binary: &str, toplevel_store_path: &str) -> Result<ClosureSbom> {
    extract_closure_sbom_with(nix_binary, toplevel_store_path, |candidates| async move {
        tokio::task::spawn_blocking(move || {
            candidates
                .into_iter()
                .filter(|drv| Path::new(drv).exists())
                .collect()
        })
        .await
        .unwrap_or_default()
    })
    .await
}

async fn extract_closure_sbom_with<F, Fut>(
    nix_binary: &str,
    toplevel_store_path: &str,
    filter_existing_derivers: F,
) -> Result<ClosureSbom>
where
    F: Fn(Vec<String>) -> Fut,
    Fut: std::future::Future<Output = BTreeSet<String>>,
{
    tokio::time::timeout(
        SBOM_EXTRACT_TIMEOUT,
        extract_closure_sbom_inner(nix_binary, toplevel_store_path, filter_existing_derivers),
    )
    .await
    .map_err(|_| anyhow::anyhow!("closure SBOM extraction exceeded overall timeout"))?
}

async fn extract_closure_sbom_inner<F, Fut>(
    nix_binary: &str,
    toplevel_store_path: &str,
    filter_existing_derivers: F,
) -> Result<ClosureSbom>
where
    F: Fn(Vec<String>) -> Fut,
    Fut: std::future::Future<Output = BTreeSet<String>>,
{
    if !valid_store_path(toplevel_store_path) {
        bail!("toplevel is not a valid store path");
    }
    let path_info = run_nix_json(
        nix_binary,
        &["path-info", "--recursive", "--json", toplevel_store_path],
        "nix path-info for closure SBOM",
    )
    .await?;
    let closure = closure_derivers(&path_info)?;
    if closure.is_empty() {
        bail!("nix path-info returned an empty closure");
    }

    let candidate_recorded: Vec<String> = closure
        .iter()
        .filter_map(|(_, deriver)| deriver.as_deref())
        .filter(|drv| valid_drv_path(drv))
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut present_derivers = if candidate_recorded.is_empty() {
        BTreeSet::new()
    } else {
        filter_existing_derivers(candidate_recorded).await
    };
    let mut missing_paths = Vec::new();
    for (path, deriver) in &closure {
        match deriver.as_deref() {
            Some(drv) if present_derivers.contains(drv) => {}
            _ => missing_paths.push(path.clone()),
        }
    }

    if !missing_paths.is_empty() {
        let recovered: Vec<String> = query_valid_derivers(nix_binary, &missing_paths)
            .await?
            .into_iter()
            .collect();
        if !recovered.is_empty() {
            present_derivers.extend(filter_existing_derivers(recovered).await);
        }
    }

    let deriver_list: Vec<String> = present_derivers.into_iter().collect();
    let mut derivations = BTreeMap::new();
    for chunk in deriver_list.chunks(DERIVATION_SHOW_CHUNK) {
        let mut args = Vec::with_capacity(chunk.len() + 2);
        args.push("derivation");
        args.push("show");
        args.extend(chunk.iter().map(String::as_str));
        let shown = run_nix_json(nix_binary, &args, "nix derivation show for closure SBOM").await?;
        parse_derivation_show_into(&shown, &mut derivations);
    }

    let extracted_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    Ok(assemble_sbom(
        toplevel_store_path,
        extracted_at,
        &closure,
        &derivations,
    ))
}

fn valid_drv_path(path: &str) -> bool {
    valid_store_path(path) && path.ends_with(".drv")
}

fn sbom_command(program: &str) -> tokio::process::Command {
    let mut command = crate::nix_command::tokio_command(program);
    command.stdin(std::process::Stdio::null());
    // SAFETY: only async-signal-safe libc calls between fork and exec.
    unsafe {
        command.pre_exec(|| {
            lower_background_priority();
            Ok(())
        });
    }
    command
}

async fn run_nix_json(nix_binary: &str, args: &[&str], label: &'static str) -> Result<Value> {
    let mut command = sbom_command(nix_binary);
    command.args(args);
    let output = run_bounded_command(
        command,
        NIX_STEP_TIMEOUT,
        NIX_STDOUT_MAX_BYTES,
        NIX_STDERR_MAX_BYTES,
        label,
    )
    .await?;
    if !output.status.success() {
        bail!(
            "{label} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    serde_json::from_slice(&output.stdout).with_context(|| format!("parse JSON from {label}"))
}

async fn query_valid_derivers(nix_binary: &str, paths: &[String]) -> Result<BTreeSet<String>> {
    let nix_store = nix_store_binary(nix_binary);
    let mut derivers = BTreeSet::new();
    for chunk in paths.chunks(VALID_DERIVERS_CHUNK) {
        let mut command = sbom_command(&nix_store);
        command.args(["--query", "--valid-derivers"]).args(chunk);
        let output = run_bounded_command(
            command,
            NIX_STEP_TIMEOUT,
            NIX_STDOUT_MAX_BYTES,
            NIX_STDERR_MAX_BYTES,
            "nix-store --valid-derivers for closure SBOM",
        )
        .await?;
        if !output.status.success() {
            bail!(
                "nix-store --valid-derivers failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let trimmed = line.trim();
            if valid_drv_path(trimmed) {
                derivers.insert(trimmed.to_string());
            }
        }
    }
    Ok(derivers)
}

fn parse_derivation_show_into(shown: &Value, target: &mut BTreeMap<String, DerivationMeta>) {
    let map = shown.get("derivations").unwrap_or(shown);
    for (drv_key, drv_json) in map.as_object().into_iter().flatten() {
        let drv_path = absolute_store_path(drv_key);
        let meta = extract_derivation_meta(&drv_path, drv_json);
        target.insert(drv_path, meta);
    }
}

fn assemble_sbom(
    toplevel_store_path: &str,
    extracted_at: String,
    closure: &[(String, Option<String>)],
    derivations: &BTreeMap<String, DerivationMeta>,
) -> ClosureSbom {
    // Map declared outputs back to their derivation for paths whose recorded
    // deriver was absent and recovered via `--valid-derivers`.
    let mut output_to_drv: BTreeMap<&str, &str> = BTreeMap::new();
    for (drv_path, meta) in derivations {
        for output in &meta.outputs {
            output_to_drv
                .entry(output.as_str())
                .or_insert(drv_path.as_str());
        }
    }

    let mut deriver_resolved_count = 0usize;
    let mut packages = Vec::new();
    for (path, recorded_deriver) in closure {
        let resolved_drv = recorded_deriver
            .as_deref()
            .filter(|drv| derivations.contains_key(*drv))
            .or_else(|| output_to_drv.get(path.as_str()).copied());

        if let Some(drv_path) = resolved_drv {
            deriver_resolved_count += 1;
            if let Some(meta) = derivations.get(drv_path) {
                if let Some(pkg) = &meta.package {
                    packages.push(SbomPackage {
                        path: path.clone(),
                        pname: pkg.pname.clone(),
                        version: pkg.version.clone(),
                        drv_name: pkg.drv_name.clone(),
                        patched_cves: meta.patched_cves.clone(),
                    });
                }
            }
        } else if let Some(pkg) = parse_store_path_package(path) {
            packages.push(SbomPackage {
                path: path.clone(),
                pname: pkg.pname,
                version: pkg.version,
                drv_name: pkg.drv_name,
                patched_cves: Vec::new(),
            });
        }
    }

    packages.sort_by(|left, right| {
        left.pname
            .cmp(&right.pname)
            .then_with(|| left.version.cmp(&right.version))
            .then_with(|| left.path.cmp(&right.path))
    });

    ClosureSbom {
        extractor_version: EXTRACTOR_VERSION,
        toplevel_store_path: toplevel_store_path.to_string(),
        extracted_at,
        closure_path_count: closure.len(),
        deriver_resolved_count,
        packages,
    }
}

fn extract_derivation_meta(drv_path: &str, drv_json: &Value) -> DerivationMeta {
    let mut outputs = BTreeSet::new();
    if let Some(map) = drv_json.get("outputs").and_then(Value::as_object) {
        for output in map.values() {
            if let Some(path) = output.get("path").and_then(Value::as_str) {
                outputs.insert(absolute_store_path(path));
            }
        }
    }

    let env = drv_json.get("env").and_then(Value::as_object);
    let parsed_json_attr: Option<Value> = env
        .and_then(|map| map.get("__json"))
        .and_then(Value::as_str)
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
    let structured = drv_json
        .get("structuredAttrs")
        .and_then(Value::as_object)
        .or_else(|| parsed_json_attr.as_ref().and_then(Value::as_object));

    let attr_str = |key: &str| -> Option<String> {
        structured
            .and_then(|map| map.get(key))
            .and_then(Value::as_str)
            .or_else(|| env.and_then(|map| map.get(key)).and_then(Value::as_str))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };

    let raw_name = attr_str("name")
        .or_else(|| {
            drv_json
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        })
        .or_else(|| drv_basename(drv_path));

    let package = resolve_package_identity(
        attr_str("pname").as_deref(),
        attr_str("version").as_deref(),
        raw_name.as_deref(),
    );

    let mut cves = BTreeSet::new();
    if let Some(value) = structured.and_then(|map| map.get("patches")) {
        collect_cves_from_value(value, &mut cves);
    }
    if let Some(value) = env.and_then(|map| map.get("patches")) {
        collect_cves_from_value(value, &mut cves);
    }

    DerivationMeta {
        outputs,
        package,
        patched_cves: cves.into_iter().collect(),
    }
}

fn drv_basename(drv_path: &str) -> Option<String> {
    let stem = drv_path.strip_prefix("/nix/store/")?;
    if stem.len() <= 33 || stem.as_bytes()[32] != b'-' {
        return None;
    }
    let name = &stem[33..];
    let name = name.strip_suffix(".drv").unwrap_or(name);
    (!name.is_empty()).then(|| name.to_string())
}

fn is_ignored_name(name: &str) -> bool {
    IGNORED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn is_ignored_synthetic_name(name: &str) -> bool {
    name == "dbus-1"
        || IGNORED_SYNTHETIC_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn strip_ecosystem_prefix(pname: &str) -> Option<&str> {
    for prefix in ["python", "perl"] {
        let Some(rest) = pname.strip_prefix(prefix) else {
            continue;
        };
        let bytes = rest.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
            idx += 1;
        }
        // Nixpkgs ecosystem prefixes always include an interpreter minor
        // version (`python3.12-requests`, `perl5.40.0-URI`), whereas bare
        // `python3-minimal` is the interpreter package itself.
        let version_seg = &rest[..idx];
        let has_dotted_version = version_seg.contains('.')
            && !version_seg.starts_with('.')
            && !version_seg.ends_with('.');
        if has_dotted_version && idx < bytes.len() && bytes[idx] == b'-' {
            let stripped = &rest[idx + 1..];
            if !stripped.is_empty() {
                return Some(stripped);
            }
        }
    }
    None
}

fn resolve_package_identity(
    env_pname: Option<&str>,
    env_version: Option<&str>,
    raw_name: Option<&str>,
) -> Option<ParsedPackage> {
    if raw_name.is_some_and(is_ignored_name) || env_pname.is_some_and(is_ignored_name) {
        return None;
    }
    if env_pname.is_none()
        && env_version.is_none()
        && raw_name.is_some_and(is_ignored_synthetic_name)
    {
        return None;
    }
    let parsed_raw = raw_name.and_then(parse_drv_name);
    let (pname, version) = match (env_pname, env_version) {
        (Some(pname), Some(version)) => (pname.to_string(), version.to_string()),
        (Some(pname), None) => {
            let (_, version) = parsed_raw.as_ref()?;
            (pname.to_string(), version.clone())
        }
        (None, Some(version)) => {
            let (name, _) = parsed_raw.as_ref()?;
            (name.clone(), version.to_string())
        }
        (None, None) => parsed_raw.clone()?,
    };
    if pname.is_empty() || version.is_empty() || is_ignored_name(&pname) {
        return None;
    }
    let drv_name = parsed_raw
        .map(|(parsed_name, _)| parsed_name)
        .filter(|parsed_name| !parsed_name.is_empty() && parsed_name != &pname);
    Some(ParsedPackage {
        pname,
        version,
        drv_name,
    })
}

/// Nix `builtins.parseDrvName`: version begins at the first `-` followed by a
/// non-ASCII-alphabetic character.
fn parse_drv_name(name: &str) -> Option<(String, String)> {
    let bytes = name.as_bytes();
    let split = (0..bytes.len().saturating_sub(1))
        .find(|&index| bytes[index] == b'-' && !bytes[index + 1].is_ascii_alphabetic())?;
    let pname = &name[..split];
    let version = &name[split + 1..];
    if pname.is_empty() || version.is_empty() {
        return None;
    }
    Some((pname.to_string(), version.to_string()))
}

fn parse_store_path_package(store_path: &str) -> Option<ParsedPackage> {
    let stem = store_path.strip_prefix("/nix/store/")?;
    if stem.len() <= 33 || stem.as_bytes()[32] != b'-' {
        return None;
    }
    let name = &stem[33..];
    if name.ends_with(".drv") || is_ignored_name(name) || is_ignored_synthetic_name(name) {
        return None;
    }
    let (raw_pname, raw_version) = parse_drv_name(name)?;
    let mut version = raw_version.as_str();
    while let Some(stripped) = OUTPUT_SUFFIXES
        .iter()
        .find_map(|suffix| version.strip_suffix(suffix))
    {
        version = stripped;
    }
    if raw_pname.is_empty() || version.is_empty() {
        return None;
    }
    let (pname, drv_name) = match strip_ecosystem_prefix(&raw_pname) {
        Some(stripped) => (stripped.to_string(), Some(raw_pname)),
        None => (raw_pname, None),
    };
    Some(ParsedPackage {
        pname,
        version: version.to_string(),
        drv_name,
    })
}

fn collect_cves_from_value(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(text) => extract_cve_ids(text, out),
        Value::Array(items) => {
            for item in items {
                collect_cves_from_value(item, out);
            }
        }
        _ => {}
    }
}

/// Scans `text` for case-insensitive `CVE-YYYY-NNNN...` tokens bounded by
/// non-alphanumeric characters and normalizes them to uppercase.
pub(crate) fn extract_cve_ids(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 13 <= bytes.len() {
        if bytes[i..i + 4].eq_ignore_ascii_case(b"cve-")
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && bytes[i + 8] == b'-'
        {
            let year_bytes = &bytes[i + 4..i + 8];
            let num_start = i + 9;
            let mut num_end = num_start;
            while num_end < bytes.len() && bytes[num_end].is_ascii_digit() {
                num_end += 1;
            }
            let num_len = num_end - num_start;
            let bounded_end = num_end == bytes.len() || !bytes[num_end].is_ascii_alphanumeric();
            let year_ok = std::str::from_utf8(year_bytes)
                .ok()
                .and_then(|year| year.parse::<u16>().ok())
                .is_some_and(|year| year >= 1999);
            if (4..=12).contains(&num_len) && bounded_end && year_ok {
                let year = std::str::from_utf8(year_bytes).expect("ascii digits");
                let num = std::str::from_utf8(&bytes[num_start..num_end]).expect("ascii digits");
                out.insert(format!("CVE-{year}-{num}"));
                i = num_end;
                continue;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests;
