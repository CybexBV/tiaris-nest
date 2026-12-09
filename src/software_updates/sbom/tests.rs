use std::{fs, os::unix::fs::PermissionsExt, time::UNIX_EPOCH};

use serde_json::json;

use super::*;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tiaris-nest-sbom-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const TOPLEVEL: &str = "/nix/store/1111111111111111111111111111111a-nixos-system-tiaris-26.11";
const OPENSSL_OUT: &str = "/nix/store/2222222222222222222222222222222a-openssl-3.4.1";
const OPENSSL_BIN: &str = "/nix/store/2222222222222222222222222222222b-openssl-3.4.1-bin";
const OPENSSL_DRV: &str = "/nix/store/2222222222222222222222222222222c-openssl-3.4.1.drv";
const OPENSSL_DRV_BASE: &str = "2222222222222222222222222222222c-openssl-3.4.1.drv";
const OPENSSL_OUT_BASE: &str = "2222222222222222222222222222222a-openssl-3.4.1";
const OPENSSL_BIN_BASE: &str = "2222222222222222222222222222222b-openssl-3.4.1-bin";
const REQUESTS_OUT: &str = "/nix/store/3333333333333333333333333333333a-python3.12-requests-2.32.3";
const REQUESTS_DRV: &str =
    "/nix/store/3333333333333333333333333333333b-python3.12-requests-2.32.3.drv";
const CURL_OUT: &str = "/nix/store/4444444444444444444444444444444a-curl-8.16.0";
const CURL_DRV: &str = "/nix/store/4444444444444444444444444444444b-curl-8.16.0.drv";
const GLIBC_OUT: &str = "/nix/store/5555555555555555555555555555555a-glibc-2.40-bin";
const ETC_OUT: &str = "/nix/store/6666666666666666666666666666666a-etc-tiaris-policy";
const ETC_DRV: &str = "/nix/store/6666666666666666666666666666666b-etc-tiaris-policy.drv";
const DBUS_CONF_OUT: &str = "/nix/store/7777777777777777777777777777777a-dbus-1";
const DBUS_CONF_DRV: &str = "/nix/store/7777777777777777777777777777777b-dbus-1.drv";
const LINUX_MOD_OUT: &str = "/nix/store/8888888888888888888888888888888a-linux-6.18.40-modules";
const LINUX_MOD_DRV: &str = "/nix/store/8888888888888888888888888888888b-linux-6.18.40-modules.drv";
const PY_ENV_OUT: &str = "/nix/store/9999999999999999999999999999999a-python3-3.12.8-env";
const PY_ENV_DRV: &str = "/nix/store/9999999999999999999999999999999b-python3-3.12.8-env.drv";
const PY_MINIMAL_OUT: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-python3-minimal-3.12.8";

#[test]
fn cve_extraction_handles_case_separators_and_boundaries() {
    let cases = [
        (
            "/nix/store/aaaa-CVE-2025-12345.patch /nix/store/bbbb-fix_cve-2024-9999_v2.diff",
            vec!["CVE-2024-9999", "CVE-2025-12345"],
        ),
        (
            "CVE-2026-0001+CVE-2026-1234567.patch CVE-2026-0001",
            vec!["CVE-2026-0001", "CVE-2026-1234567"],
        ),
        // Reject partial prefix, too-short id, pre-1999 year, and trailing alnum.
        (
            "XCVE-2025-1234 CVE-2025-123 CVE-1998-1234 CVE-2025-1234a",
            vec![],
        ),
    ];
    for (input, expected) in cases {
        let mut found = BTreeSet::new();
        extract_cve_ids(input, &mut found);
        let actual: Vec<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(actual, expected, "input={input}");
    }
}

#[test]
fn derivation_extraction_covers_nix224_bare_basenames_structured_attrs_and_synthetic_exclusions() {
    let closure = vec![
        (TOPLEVEL.to_string(), None),
        (OPENSSL_OUT.to_string(), Some(OPENSSL_DRV.to_string())),
        // Multi-output path whose recorded deriver is absent, recovered via declared outputs.
        (OPENSSL_BIN.to_string(), None),
        (REQUESTS_OUT.to_string(), Some(REQUESTS_DRV.to_string())),
        (CURL_OUT.to_string(), Some(CURL_DRV.to_string())),
        // Path with no surviving deriver falls back to store path parsing (stripping `-bin`).
        (GLIBC_OUT.to_string(), None),
        // NixOS config and synthetic wrapper derivations are omitted from packages.
        (ETC_OUT.to_string(), Some(ETC_DRV.to_string())),
        (DBUS_CONF_OUT.to_string(), Some(DBUS_CONF_DRV.to_string())),
        (LINUX_MOD_OUT.to_string(), Some(LINUX_MOD_DRV.to_string())),
        (PY_ENV_OUT.to_string(), Some(PY_ENV_DRV.to_string())),
    ];

    // Mix Nix 2.24+ bare-basename keys/outputs, plain `env`, `__json` string,
    // and unpacked `structuredAttrs` object shapes.
    let shown = json!({
        "derivations": {
            OPENSSL_DRV_BASE: {
                "outputs": {
                    "out": { "path": OPENSSL_OUT_BASE },
                    "bin": { "path": OPENSSL_BIN_BASE }
                },
                "env": {
                    "name": "openssl-3.4.1",
                    "pname": "openssl",
                    "version": "3.4.1",
                    "patches": "/nix/store/xxxx-CVE-2025-11111.patch /nix/store/yyyy-cve-2025-22222.patch"
                }
            },
            REQUESTS_DRV: {
                "outputs": { "out": { "path": REQUESTS_OUT } },
                "env": {
                    "__json": json!({
                        "name": "python3.12-requests-2.32.3",
                        "pname": "requests",
                        "version": "2.32.3",
                        "patches": ["/nix/store/zzzz-CVE-2024-35195.patch"]
                    }).to_string()
                }
            },
            CURL_DRV: {
                "outputs": { "out": { "path": CURL_OUT } },
                "structuredAttrs": {
                    "name": "curl-8.16.0",
                    "patches": [
                        "/nix/store/aaaa-CVE-2025-90001.patch",
                        "/nix/store/bbbb-unrelated.patch"
                    ]
                }
            },
            ETC_DRV: {
                "outputs": { "out": { "path": ETC_OUT } },
                "env": { "name": "etc-tiaris-policy" }
            },
            DBUS_CONF_DRV: {
                "outputs": { "out": { "path": DBUS_CONF_OUT } },
                "env": { "name": "dbus-1" }
            },
            LINUX_MOD_DRV: {
                "outputs": { "out": { "path": LINUX_MOD_OUT } },
                "env": { "name": "linux-6.18.40-modules" }
            },
            PY_ENV_DRV: {
                "outputs": { "out": { "path": PY_ENV_OUT } },
                "env": { "name": "python3-3.12.8-env" }
            }
        }
    });

    let mut derivations = BTreeMap::new();
    parse_derivation_show_into(&shown, &mut derivations);
    let sbom = assemble_sbom(
        TOPLEVEL,
        "2026-12-09T18:00:00Z".to_string(),
        &closure,
        &derivations,
    );

    assert_eq!(sbom.extractor_version, EXTRACTOR_VERSION);
    assert_eq!(sbom.closure_path_count, 10);
    // 8 resolved (openssl out+bin, requests, curl, etc, dbus-1, linux-modules, py-env); toplevel and glibc unresolved.
    assert_eq!(sbom.deriver_resolved_count, 8);
    assert_eq!(
        sbom.packages,
        vec![
            SbomPackage {
                path: CURL_OUT.to_string(),
                pname: "curl".to_string(),
                version: "8.16.0".to_string(),
                drv_name: None,
                patched_cves: vec!["CVE-2025-90001".to_string()],
            },
            SbomPackage {
                path: GLIBC_OUT.to_string(),
                pname: "glibc".to_string(),
                version: "2.40".to_string(),
                drv_name: None,
                patched_cves: vec![],
            },
            SbomPackage {
                path: OPENSSL_OUT.to_string(),
                pname: "openssl".to_string(),
                version: "3.4.1".to_string(),
                drv_name: None,
                patched_cves: vec!["CVE-2025-11111".to_string(), "CVE-2025-22222".to_string()],
            },
            SbomPackage {
                path: OPENSSL_BIN.to_string(),
                pname: "openssl".to_string(),
                version: "3.4.1".to_string(),
                drv_name: None,
                patched_cves: vec!["CVE-2025-11111".to_string(), "CVE-2025-22222".to_string()],
            },
            SbomPackage {
                path: REQUESTS_OUT.to_string(),
                pname: "requests".to_string(),
                version: "2.32.3".to_string(),
                drv_name: Some("python3.12-requests".to_string()),
                patched_cves: vec!["CVE-2024-35195".to_string()],
            },
        ]
    );
}

#[test]
fn all_substituted_store_path_fallback_strips_ecosystem_prefixes_and_skips_synthetic_glue() {
    let closure = vec![
        (TOPLEVEL.to_string(), None),
        (REQUESTS_OUT.to_string(), None),
        (PY_MINIMAL_OUT.to_string(), None),
        (GLIBC_OUT.to_string(), None),
        (DBUS_CONF_OUT.to_string(), None),
        (LINUX_MOD_OUT.to_string(), None),
        (PY_ENV_OUT.to_string(), None),
    ];
    let sbom = assemble_sbom(
        TOPLEVEL,
        "2026-12-09T18:00:00Z".to_string(),
        &closure,
        &BTreeMap::new(),
    );
    assert_eq!(sbom.deriver_resolved_count, 0);
    assert_eq!(
        sbom.packages,
        vec![
            SbomPackage {
                path: GLIBC_OUT.to_string(),
                pname: "glibc".to_string(),
                version: "2.40".to_string(),
                drv_name: None,
                patched_cves: vec![],
            },
            SbomPackage {
                path: PY_MINIMAL_OUT.to_string(),
                pname: "python3-minimal".to_string(),
                version: "3.12.8".to_string(),
                drv_name: None,
                patched_cves: vec![],
            },
            SbomPackage {
                path: REQUESTS_OUT.to_string(),
                pname: "requests".to_string(),
                version: "2.32.3".to_string(),
                drv_name: Some("python3.12-requests".to_string()),
                patched_cves: vec![],
            },
        ]
    );
}

#[tokio::test]
async fn sbom_state_files_roundtrip_validate_version_and_prune_oldest_by_mtime() {
    let temp = TempDir::new("store");
    let data_dir = temp.path();

    let first = ClosureSbom {
        extractor_version: EXTRACTOR_VERSION,
        toplevel_store_path: TOPLEVEL.to_string(),
        extracted_at: "2026-12-09T10:00:00Z".to_string(),
        closure_path_count: 2,
        deriver_resolved_count: 2,
        packages: vec![SbomPackage {
            path: OPENSSL_OUT.to_string(),
            pname: "openssl".to_string(),
            version: "3.4.1".to_string(),
            drv_name: None,
            patched_cves: vec!["CVE-2025-11111".to_string()],
        }],
    };
    save(data_dir, &first).await.unwrap();
    assert_eq!(read(data_dir, TOPLEVEL), Some(first.clone()));

    let dir = sboms_dir(data_dir);
    let second_top = "/nix/store/1111111111111111111111111111111b-nixos-system-tiaris-26.11";
    let third_top = "/nix/store/1111111111111111111111111111111c-nixos-system-tiaris-26.11";
    for (top, ts) in [
        (second_top, "2026-12-09T11:00:00Z"),
        (third_top, "2026-12-09T12:00:00Z"),
    ] {
        let mut record = first.clone();
        record.toplevel_store_path = top.to_string();
        record.extracted_at = ts.to_string();
        save(data_dir, &record).await.unwrap();
    }

    // Pin deterministic file mtimes without sleeping so pruning by mtime is exact.
    for (top, secs) in [
        (TOPLEVEL, 1_700_000_100u64),
        (second_top, 1_700_000_200u64),
        (third_top, 1_700_000_300u64),
    ] {
        let file = fs::File::options()
            .write(true)
            .open(dir.join(sbom_file_name(top)))
            .unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    prune_excess(&dir, 2);
    assert_eq!(read(data_dir, TOPLEVEL), None);
    assert!(read(data_dir, second_top).is_some());
    assert!(read(data_dir, third_top).is_some());

    // Outdated extractor_version or invalid RFC3339 timestamp is treated as absent.
    let mut outdated = first.clone();
    outdated.toplevel_store_path = second_top.to_string();
    outdated.extractor_version = 0;
    save(data_dir, &outdated).await.unwrap();
    assert_eq!(read(data_dir, second_top), None);

    let mut bad_ts = first;
    bad_ts.toplevel_store_path = third_top.to_string();
    bad_ts.extracted_at = "not-a-timestamp".to_string();
    save(data_dir, &bad_ts).await.unwrap();
    assert_eq!(read(data_dir, third_top), None);
}

#[tokio::test]
async fn extract_and_store_runs_fake_nix_commands_and_skips_when_already_saved() {
    let temp = TempDir::new("exec");
    let bin_dir = temp.path().join("bin");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();

    // Fake `nix` and `nix-store` cover path-info, valid-derivers recovery,
    // and derivation show end-to-end.
    let counter = temp.path().join("calls");
    let nix_path = bin_dir.join("nix");
    let nix_store_path = bin_dir.join("nix-store");
    let nix_script = format!(
        r#"#!/bin/sh
set -eu
echo "$1" >> "{counter}"
if [ "$1" = "path-info" ]; then
  printf '{{"{top}":{{"deriver":null}},"{openssl}":{{"deriver":"{openssl_drv}"}},"{openssl_bin}":{{"deriver":null}}}}'
  exit 0
fi
if [ "$1" = "derivation" ] && [ "$2" = "show" ]; then
  printf '{{"derivations":{{"{openssl_drv}":{{"outputs":{{"out":{{"path":"{openssl}"}},"bin":{{"path":"{openssl_bin}"}}}},"env":{{"name":"openssl-3.4.1","pname":"openssl","version":"3.4.1","patches":"/nix/store/aaaa-CVE-2025-11111.patch"}}}}}}}}'
  exit 0
fi
exit 1
"#,
        counter = counter.display(),
        top = TOPLEVEL,
        openssl = OPENSSL_OUT,
        openssl_bin = OPENSSL_BIN,
        openssl_drv = OPENSSL_DRV,
    );
    fs::write(&nix_path, nix_script).unwrap();
    fs::set_permissions(&nix_path, fs::Permissions::from_mode(0o755)).unwrap();

    let nix_store_script = format!("#!/bin/sh\nprintf '{OPENSSL_DRV}\\n'\n");
    fs::write(&nix_store_path, nix_store_script).unwrap();
    fs::set_permissions(&nix_store_path, fs::Permissions::from_mode(0o755)).unwrap();

    let sbom = extract_closure_sbom_with(nix_path.to_str().unwrap(), TOPLEVEL, |drvs| async move {
        drvs.into_iter().filter(|drv| drv == OPENSSL_DRV).collect()
    })
    .await
    .unwrap();
    save(&data_dir, &sbom).await.unwrap();
    assert_eq!(sbom.closure_path_count, 3);
    assert_eq!(sbom.deriver_resolved_count, 2);
    assert_eq!(sbom.packages.len(), 2);
    assert_eq!(sbom.packages[0].pname, "openssl");
    assert_eq!(sbom.packages[0].patched_cves, vec!["CVE-2025-11111"]);
    assert_eq!(sbom.packages[1].path, OPENSSL_BIN);
    assert_eq!(sbom.packages[1].patched_cves, vec!["CVE-2025-11111"]);
    assert_eq!(read(&data_dir, TOPLEVEL), Some(sbom));

    // Running `record_for_built_closure` again skips Nix completely.
    let calls_before = fs::read_to_string(&counter).unwrap().lines().count();
    let mut config = AppConfig::default();
    config.build.nix_binary = nix_path.display().to_string();
    config.paths.data_dir = data_dir.clone();
    record_for_built_closure(&config, TOPLEVEL).await;
    let calls_after = fs::read_to_string(&counter).unwrap().lines().count();
    assert_eq!(calls_before, calls_after);
}
