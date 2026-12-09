use std::os::unix::fs::PermissionsExt;

use chrono::Timelike;
use serde_json::json;

use super::*;

const COMMIT: &str = "6f06d204d8f2d8761d9da78778745974a3216381";
const NAR_HASH: &str = "sha256-loLMnbbS4KhmG2ln9EY6f0YMNCA273Yx02oWYQ9IMeE=";
// What the release pin builds on a Nest, and the same at the commit.
const PIN_AGENT_DRV: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tiaris-agent-0.1.0.drv";
const PIN_INITRD_DRV: &str = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-initrd-linux-6.18.40.drv";
const AGENT_DRV: &str = "/nix/store/cccccccccccccccccccccccccccccccc-tiaris-agent-0.1.0.drv";
const INITRD_DRV: &str = "/nix/store/dddddddddddddddddddddddddddddddd-initrd-linux-6.18.59.drv";
// New at the commit: a generated unit, a download and a real compile.
const UNITS_DRV: &str = "/nix/store/ffffffffffffffffffffffffffffffff-unit-new.service.drv";
const FETCH_DRV: &str =
    "/nix/store/gggggggggggggggggggggggggggggggg-firefox-145.0.source.tar.xz.drv";
const FIREFOX_DRV: &str = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-firefox-unwrapped-145.0.drv";

async fn pool() -> SqlitePool {
    let pool = crate::db::connect_with_url("sqlite::memory:")
        .await
        .unwrap();
    crate::db::migrate(&pool).await.unwrap();
    pool
}

/// The job database and a private Nest state directory, removed on drop.
struct Stores {
    pool: SqlitePool,
    data: PathBuf,
}

impl Drop for Stores {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

async fn stores(name: &str) -> Stores {
    let data = std::env::temp_dir().join(format!(
        "tiaris-nest-software-update-state-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&data);
    Stores {
        pool: pool().await,
        data,
    }
}

/// The stored record of `commit`, changed by `change`, written back.
fn tamper(data: &Path, commit: &str, change: impl FnOnce(&mut Value)) {
    let dir = detected_dir(data);
    let name = format!("{commit}.json");
    let mut record: Value =
        crate::state_files::read(&dir, &name, DETECTED_SCHEMA, MAX_DETECTED_RECORD_BYTES).unwrap();
    change(&mut record);
    crate::state_files::write(
        &dir,
        &name,
        DETECTED_SCHEMA,
        MAX_DETECTED_RECORD_BYTES,
        &record,
    )
    .unwrap();
}

fn evaluated_release(release: &str) -> Value {
    json!({ "release": release, "kernel_version": "6.18.59" })
}

struct FakeNix {
    root: PathBuf,
    config: AppConfig,
}

/// A `nix` that answers the check's evaluation, dry runs and derivation
/// queries from files, so every outcome is reached without real Nix. Every
/// reference lists `PIN_AGENT_DRV` and `PIN_INITRD_DRV` at the release pin
/// and `commit_listing` at the commit.
fn fake_nix(name: &str, release: Option<Value>, commit_listing: &[&str]) -> FakeNix {
    let root = std::env::temp_dir().join(format!(
        "tiaris-nest-software-updates-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    if let Some(release) = release {
        std::fs::write(root.join("release.json"), release.to_string()).unwrap();
    }
    let listing = |paths: &[&str]| {
        format!(
            "these {} derivations will be built:\n{}\n",
            paths.len(),
            paths
                .iter()
                .map(|path| format!("  {path}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    std::fs::write(
        root.join("pin-listing"),
        listing(&[PIN_AGENT_DRV, PIN_INITRD_DRV]),
    )
    .unwrap();
    std::fs::write(root.join("commit-listing"), listing(commit_listing)).unwrap();
    std::fs::write(root.join("references.json"), r#"["standard"]"#).unwrap();
    let compile = json!({"outputs": {"out": {"path": "out"}}, "env": {"buildPhase": "make"}});
    let derivations = json!({
        PIN_AGENT_DRV: compile.clone(),
        PIN_INITRD_DRV: compile.clone(),
        AGENT_DRV: compile.clone(),
        INITRD_DRV: compile.clone(),
        FIREFOX_DRV: compile,
        // A generated unit whose script the release pin never saw.
        UNITS_DRV: {"outputs": {"out": {"path": "out"}},
            "env": {"preferLocalBuild": "1", "buildCommand": "mkdir -p $out\necho changed\n"}},
        FETCH_DRV: {"outputs": {"out": {"path": "out", "method": "flat",
            "hashAlgo": "sha256", "hash": "0".repeat(64)}}, "env": {}},
    });
    std::fs::write(root.join("derivations.json"), derivations.to_string()).unwrap();
    let script = format!(
        r#"#!/bin/sh
set -eu
root='{root}'
printf '%s\n' "$*" >> "$root/calls"
for argument in "$@"; do
  case "$argument" in
    local\?root=*)
      store="${{argument#local?root=}}"
      ls -d "$(dirname "$store")"/dry-run-store-* | wc -l >> "$root/stores"
      ;;
  esac
done
case " $* " in
  *" eval "*referenceBlueprints*)
    cat "$root/references.json"
    ;;
  *" eval "*)
    [ -f "$root/release.json" ] || exit 3
    cat "$root/release.json"
    ;;
  *" derivation show "*)
    cat "$root/derivations.json"
    ;;
  *" build "*/pin-flake#*)
    [ -f "$root/fail-dry-run" ] && exit 4
    cat "$root/pin-listing" >&2
    ;;
  *" build "*)
    [ -f "$root/fail-dry-run" ] && exit 4
    cat "$root/commit-listing" >&2
    ;;
  *) exit 5 ;;
esac
"#,
        root = root.display()
    );
    let program = root.join("nix");
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = AppConfig::default();
    config.build.nix_binary = program.display().to_string();
    config.build.work_dir = root.join("work");
    config.paths.data_dir = root.join("data");
    FakeNix { root, config }
}

async fn evaluate(fake: &FakeNix) -> Result<DetectedOutcome> {
    evaluate_with(fake, false).await
}

async fn evaluate_with(fake: &FakeNix, keep_root: bool) -> Result<DetectedOutcome> {
    evaluate_at(fake, &RELEASE_PIN, keep_root).await
}

/// The check of `COMMIT` against `pin`.
async fn evaluate_at(fake: &FakeNix, pin: &ReleasePin, keep_root: bool) -> Result<DetectedOutcome> {
    let metadata = FlakeMetadata {
        path: "/nix/store/ydk30pf7qngrw0ws113m9p005p681rxy-source".to_string(),
        last_modified: 1_793_294_725,
        nar_hash: NAR_HASH.to_string(),
    };
    let work = fake.root.join("evaluation");
    // A fake checked twice starts from a clean work folder each time.
    let _ = std::fs::remove_dir_all(&work);
    create_private_dir(&work).unwrap();
    let outcome = evaluate_commit_in(
        &fake.config,
        pin,
        COMMIT,
        &metadata,
        "tarball+file:///usr/share/tiaris-nest/manage-source/0000000000000000000000000000000000000000.tar",
        &work,
    )
    .await;
    let leftovers = std::fs::read_dir(&fake.config.build.work_dir)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("dry-run-store-")
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "private stores must be removed");
    if !keep_root {
        let _ = std::fs::remove_dir_all(&fake.root);
    }
    outcome
}

#[tokio::test]
async fn a_commit_that_builds_only_what_the_release_pin_builds_is_ready() {
    // The Tiaris packages and the initrd are built on a Nest at the release
    // pin too. A new generated unit (a build script the pin never saw) and a
    // download are not a compile: they do not hold the commit back.
    let fake = fake_nix(
        "ready",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV, INITRD_DRV, UNITS_DRV, FETCH_DRV],
    );
    let outcome = evaluate(&fake).await.unwrap();
    assert_eq!(outcome, DetectedOutcome::ready("6.18.59".to_string()));
}

#[tokio::test]
async fn a_compile_the_release_pin_does_not_do_blocks_with_its_name() {
    let fake = fake_nix(
        "source",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV, UNITS_DRV, FIREFOX_DRV],
    );
    let outcome = evaluate(&fake).await.unwrap();
    assert_eq!(outcome.reason, Some(REASON_SOURCE_BUILD_REQUIRED));
    assert_eq!(outcome.details, vec!["firefox-unwrapped-145.0"]);
    assert_eq!(outcome.kernel_version, "6.18.59");
}

#[tokio::test]
async fn evaluation_failures_block_with_evaluation_failed() {
    let fake = fake_nix("eval", None, &[]);
    let outcome = evaluate(&fake).await.unwrap();
    assert_eq!(outcome.reason, Some(REASON_EVALUATION_FAILED));
    assert_eq!(outcome.details, vec!["nixpkgs"]);

    let fake = fake_nix(
        "dry-run",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV],
    );
    std::fs::write(fake.root.join("fail-dry-run"), "").unwrap();
    let outcome = evaluate(&fake).await.unwrap();
    assert_eq!(outcome.reason, Some(REASON_EVALUATION_FAILED));
    assert_eq!(outcome.details, vec!["tiaris-packages"]);

    let fake = fake_nix(
        "unsafe-references",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV],
    );
    std::fs::write(fake.root.join("references.json"), r#"["../../etc"]"#).unwrap();
    let outcome = evaluate(&fake).await.unwrap();
    assert_eq!(outcome.reason, Some(REASON_EVALUATION_FAILED));
    assert_eq!(outcome.details, vec!["reference blueprints"]);
}

#[tokio::test]
async fn a_commit_of_another_nixos_release_is_never_recorded() {
    // Never this Nest's own release, whatever its pin.
    let fake = fake_nix("release", Some(evaluated_release("99.11")), &[]);
    let error = evaluate(&fake).await.unwrap_err().to_string();
    assert!(error.contains("does not cross releases"), "{error}");
}

#[tokio::test]
async fn a_commit_of_the_earlier_release_is_checked_against_its_own_pin() {
    // During a move a refused commit of the earlier release is checked
    // against that release's pin, and only there.
    let Some(earlier) = release_pin::release_pins().find(|pin| pin.release != RELEASE_PIN.release)
    else {
        return;
    };
    let fake = fake_nix(
        "earlier-release",
        Some(evaluated_release(earlier.release)),
        &[AGENT_DRV, INITRD_DRV],
    );
    let root = fake.root.clone();
    assert_eq!(
        evaluate_at(&fake, earlier, true).await.unwrap(),
        DetectedOutcome::ready("6.18.59".to_string())
    );
    let error = evaluate_at(&fake, &RELEASE_PIN, false)
        .await
        .unwrap_err()
        .to_string();
    let _ = std::fs::remove_dir_all(&root);
    assert!(error.contains("does not cross releases"), "{error}");
}

/// A Blueprint job this Nest finished with `error_kind`.
async fn finished_job(pool: &SqlitePool, commit: &str, blueprint: bool, error_kind: &str) {
    let mut spec = json!({"nixpkgs_commit": commit});
    if blueprint {
        spec["build_input"] = json!({"kind": "blueprint"});
    }
    sqlx::query(
        "INSERT INTO nest_build_jobs (requested_artifact_type, build_spec, cache_metadata, status, created_at, updated_at)
         VALUES ('nixos_closure', ?, ?, 'failed', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z')",
    )
    .bind(spec.to_string())
    .bind(json!({"error_kind": error_kind}).to_string())
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_replacement_nest_checks_the_commits_it_refused_itself() {
    // A school released Blueprints on commits its earlier Nest found ready.
    // This Nest has no record of them and refused their builds.
    let stores = stores("refused").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let commit = |digit: char| digit.to_string().repeat(40);
    let (first, newest, ready, held_back, unfinished, unrecoverable, retry) = (
        commit('1'),
        commit('2'),
        commit('3'),
        commit('4'),
        commit('5'),
        commit('6'),
        commit('7'),
    );
    finished_job(pool, &first, true, "target_not_allowed").await;
    // Refused builds that are no Blueprint's, or failed for another reason.
    finished_job(pool, &commit('8'), false, "target_not_allowed").await;
    finished_job(pool, &commit('9'), true, "nix_build_failed").await;
    // The release pins build without a check.
    for pin in release_pin::release_pins() {
        finished_job(pool, pin.commit, true, "target_not_allowed").await;
    }
    // Verdicts of this Nest that stand, and one whose check did not finish
    // two days ago.
    for (refused, outcome) in [
        (&ready, ready_outcome()),
        (&held_back, blocked_outcome()),
        (
            &unfinished,
            DetectedOutcome::blocked(String::new(), REASON_PROVENANCE_UNVERIFIED, Vec::new()),
        ),
    ] {
        store_detected(
            pool,
            data,
            refused,
            &release_pin::channel(),
            &metadata(1_793_294_725),
            &outcome,
        )
        .await
        .unwrap();
        finished_job(pool, refused, true, "target_not_allowed").await;
    }
    let two_days_ago =
        (Utc::now() - chrono::Duration::days(2)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    tamper(data, &unfinished, |record| {
        record["detected_at"] = json!(two_days_ago)
    });
    // On no pin's channel an hour ago; a day ago.
    finished_job(pool, &unrecoverable, true, "target_not_allowed").await;
    finished_job(pool, &retry, true, "target_not_allowed").await;
    // Refused again: the most recent refusal counts.
    finished_job(pool, &newest, true, "target_not_allowed").await;
    finished_job(pool, &first, true, "target_not_allowed").await;

    let mut config = AppConfig::default();
    config.build.targets = vec![crate::config::governed_blueprint_build_target()];
    config.paths.data_dir = data.to_path_buf();
    let state = AppState::new(config, pool.clone());
    let now = Utc::now();
    // On no pin's channel an hour ago (deferred for a day); a day ago.
    let deferred = HashMap::from([
        (unrecoverable.clone(), now + chrono::Duration::hours(23)),
        (retry.clone(), now - chrono::Duration::hours(1)),
    ]);
    let checked = commits_to_recover(&state, &deferred, now).await.unwrap();
    assert_eq!(
        checked
            .iter()
            .map(|(commit, _)| commit.as_str())
            .collect::<Vec<_>>(),
        [
            first.as_str(),
            newest.as_str(),
            retry.as_str(),
            unfinished.as_str()
        ]
    );
    // A record whose check did not finish keeps its narHash for the fetch.
    assert_eq!(checked[3].1.as_ref().unwrap().nar_hash, NAR_HASH);
}

#[tokio::test]
async fn settled_refusals_never_hide_an_older_one_that_needs_a_check() {
    // A replacement Nest refused nine commits; it settled the eight latest
    // (and many more after them), never the oldest. Every round must still
    // reach the oldest, and a round checks at most eight.
    let stores = stores("refused-many").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let commit = |n: usize| format!("{n:040x}");
    let oldest = commit(1);
    finished_job(pool, &oldest, true, "target_not_allowed").await;
    for n in 2..=2 + REFUSED_COMMITS_PAGE as usize + 8 {
        let settled = commit(n);
        let outcome = if n % 2 == 0 {
            ready_outcome()
        } else {
            blocked_outcome()
        };
        store_detected(
            pool,
            data,
            &settled,
            &release_pin::channel(),
            &metadata(1_793_294_725),
            &outcome,
        )
        .await
        .unwrap();
        finished_job(pool, &settled, true, "target_not_allowed").await;
    }
    let mut config = AppConfig::default();
    config.build.targets = vec![crate::config::governed_blueprint_build_target()];
    config.paths.data_dir = data.to_path_buf();
    let state = AppState::new(config, pool.clone());
    let checked = commits_to_recover(&state, &HashMap::new(), Utc::now())
        .await
        .unwrap();
    assert_eq!(
        checked
            .iter()
            .map(|(commit, _)| commit.as_str())
            .collect::<Vec<_>>(),
        [oldest.as_str()]
    );
    assert!(checked[0].1.is_none());

    // Ten that need a check: the eight most recently refused are this round's.
    let unsettled = (100..110).map(commit).collect::<Vec<_>>();
    for refused in &unsettled {
        finished_job(pool, refused, true, "target_not_allowed").await;
    }
    let checked = commits_to_recover(&state, &HashMap::new(), Utc::now())
        .await
        .unwrap();
    assert_eq!(
        checked
            .iter()
            .map(|(commit, _)| commit.clone())
            .collect::<Vec<_>>(),
        unsettled
            .iter()
            .rev()
            .take(MAX_REFUSED_COMMITS)
            .cloned()
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn a_refusal_between_pages_never_moves_a_commit_out_of_the_round() {
    // The only commit that needs a check is the oldest refusal, on the second
    // page. While the round reads the first page, it is refused again.
    let stores = stores("refused-moving").await;
    let pool = &stores.pool;
    let commit = |n: usize| format!("{n:040x}");
    let oldest = commit(1);
    finished_job(pool, &oldest, true, "target_not_allowed").await;
    for n in 2..=2 + REFUSED_COMMITS_PAGE as usize {
        finished_job(pool, &commit(n), true, "target_not_allowed").await;
    }
    let snapshot = refusals_snapshot(pool).await.unwrap().unwrap();
    let first = refused_commits(pool, snapshot, snapshot + 1).await.unwrap();
    assert_eq!(first.len(), REFUSED_COMMITS_PAGE as usize);
    assert!(first.iter().all(|(_, refused)| *refused != oldest));
    finished_job(pool, &oldest, true, "target_not_allowed").await;
    finished_job(pool, &commit(500), true, "target_not_allowed").await;
    let second = refused_commits(pool, snapshot, first.last().unwrap().0)
        .await
        .unwrap();
    assert_eq!(
        second
            .iter()
            .map(|(_, refused)| refused.as_str())
            .collect::<Vec<_>>(),
        [commit(2).as_str(), oldest.as_str()]
    );
    // The next round sees the new refusals first.
    let snapshot = refusals_snapshot(pool).await.unwrap().unwrap();
    let next = refused_commits(pool, snapshot, snapshot + 1).await.unwrap();
    assert_eq!(next[0].1, commit(500));
    assert_eq!(next[1].1, oldest);
}

#[tokio::test]
async fn commits_whose_check_keeps_failing_never_take_every_place() {
    // Nine refused commits need a check; the checks of the eight latest
    // fail every time (GitHub does not answer for them).
    let stores = stores("refused-failing").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let commit = |n: usize| format!("{n:040x}");
    let oldest = commit(1);
    finished_job(pool, &oldest, true, "target_not_allowed").await;
    let failing = (2..=9).map(commit).collect::<Vec<_>>();
    for refused in &failing {
        finished_job(pool, refused, true, "target_not_allowed").await;
    }
    let mut config = AppConfig::default();
    config.build.targets = vec![crate::config::governed_blueprint_build_target()];
    config.paths.data_dir = data.to_path_buf();
    let state = AppState::new(config, pool.clone());
    let listed = |checked: Vec<(String, Option<DetectedRow>)>| {
        checked
            .into_iter()
            .map(|(commit, _)| commit)
            .collect::<Vec<_>>()
    };
    let start = Utc::now();
    let mut deferred = Deferred::default();
    let first = listed(
        commits_to_recover(&state, &deferred.until, start)
            .await
            .unwrap(),
    );
    assert_eq!(first, failing.iter().rev().cloned().collect::<Vec<_>>());
    for refused in first {
        deferred.failed(refused, start);
    }
    // The next round, an hour later, reaches the oldest.
    let later = start + chrono::Duration::hours(1);
    deferred.forget_expired(later);
    assert_eq!(
        listed(
            commits_to_recover(&state, &deferred.until, later)
                .await
                .unwrap()
        ),
        [oldest.clone()]
    );
    // Their wait doubles with each failure in a row, up to a day.
    for wait in [2, 4, 8, 16, 24, 24] {
        let until = deferred.until[&failing[0]];
        assert_eq!(until - start, chrono::Duration::hours(wait), "{wait}");
        deferred.failed(failing[0].clone(), start);
    }
    // A check that finishes ends the wait at once.
    deferred.checked(&failing[0]);
    assert!(!deferred.until.contains_key(&failing[0]));
    assert!(!deferred.failures.contains_key(&failing[0]));
    // A streak ends a day after its last wait ran out (its second: 4 hours).
    deferred.failed(failing[1].clone(), start);
    deferred.forget_expired(start + chrono::Duration::hours(27));
    assert_eq!(deferred.failures.get(&failing[1]), Some(&2));
    deferred.forget_expired(start + chrono::Duration::hours(29));
    assert!(!deferred.failures.contains_key(&failing[1]));
    // On no pin's channel: a day.
    deferred.unrecoverable(failing[2].clone(), start);
    assert_eq!(
        deferred.until[&failing[2]] - start,
        chrono::Duration::hours(24)
    );
    assert!(!deferred.failures.contains_key(&failing[2]));
}

#[test]
fn flake_metadata_must_name_the_commit_and_its_recorded_nar_hash() {
    let metadata = json!({
        "path": "/nix/store/ydk30pf7qngrw0ws113m9p005p681rxy-source",
        "locked": {"rev": COMMIT, "narHash": NAR_HASH, "lastModified": 1_793_294_725},
    });
    let bytes = metadata.to_string().into_bytes();
    let parsed = parse_flake_metadata(&bytes, COMMIT, None).unwrap();
    assert_eq!(parsed.nar_hash, NAR_HASH);
    assert_eq!(parsed.last_modified, 1_793_294_725);
    assert!(parse_flake_metadata(&bytes, COMMIT, Some(NAR_HASH)).is_ok());
    let other = "sha256-0XnckG4ZhBmAsYa9mLuEIFowBG0fDGPLHduQGsbMS4A=";
    assert!(parse_flake_metadata(&bytes, COMMIT, Some(other)).is_err());
    assert!(parse_flake_metadata(&bytes, &"1".repeat(40), None).is_err());
    let mut unsafe_path = metadata.clone();
    unsafe_path["path"] = json!("/tmp/source");
    assert!(parse_flake_metadata(unsafe_path.to_string().as_bytes(), COMMIT, None).is_err());
}

#[test]
fn the_channel_is_read_every_six_hours_from_a_night_minute_in_the_schedule_time_zone() {
    let amsterdam: chrono_tz::Tz = "Europe/Amsterdam".parse().unwrap();
    let now = Utc.with_ymd_and_hms(2026, 10, 31, 12, 0, 0).unwrap();
    for offset in [0, 1, 131, 239, 240, 500] {
        let next = next_check(now, amsterdam, offset);
        let local = next.with_timezone(&amsterdam);
        assert!(next > now);
        assert!(next - now <= chrono::Duration::hours(6));
        let minute = local.hour() * 60 + local.minute();
        assert!((60..300).contains(&(minute % 360)), "{local}");
    }
    // Before the night window: today at 01:00, then six hours later.
    let early = Utc.with_ymd_and_hms(2026, 10, 31, 0, 30, 0).unwrap();
    let night = next_check(early, chrono_tz::UTC, 0);
    assert_eq!(night, Utc.with_ymd_and_hms(2026, 10, 31, 1, 0, 0).unwrap());
    assert_eq!(
        next_check(night, chrono_tz::UTC, 0),
        Utc.with_ymd_and_hms(2026, 10, 31, 7, 0, 0).unwrap()
    );
    // A local time skipped by the spring DST change runs an hour later.
    let new_york: chrono_tz::Tz = "America/New_York".parse().unwrap();
    let before = Utc.with_ymd_and_hms(2027, 3, 14, 5, 0, 0).unwrap();
    let next = next_check(before, new_york, 60);
    assert_eq!(next.with_timezone(&new_york).hour(), 3);
}

#[test]
fn a_commit_found_by_day_is_evaluated_once_the_nest_is_idle_or_at_night() {
    let quiet = |minutes| Some(chrono::Duration::minutes(minutes));
    // 01:00 to 05:00: always, busy or not.
    assert!(prepare_now(60, None));
    assert!(prepare_now(299, None));
    // By day only after ten quiet minutes.
    assert!(!prepare_now(300, None));
    assert!(!prepare_now(10 * 60, quiet(9)));
    assert!(prepare_now(10 * 60, quiet(10)));
}

#[tokio::test]
async fn manage_names_the_channel_and_requests_checks_without_crossing_releases() {
    let stores = stores("check-state").await;
    let data = stores.data.as_path();
    apply_managed(data, None, None).await.unwrap();
    assert_eq!(check_state(data).await.unwrap().channel, None);
    let own = release_pin::channel();
    apply_managed(data, Some(&json!(own)), None).await.unwrap();
    assert_eq!(check_state(data).await.unwrap().channel, Some(own.clone()));
    assert!(supported_channel(&own));
    // Tiaris names another NixOS release than this Nest's while one of the
    // two has moved and the other not: the setting is kept, not an error,
    // and the check waits until both follow one release.
    let other = if own == "nixos-26.05" {
        "nixos-26.11"
    } else {
        "nixos-26.05"
    };
    apply_managed(data, Some(&json!(other)), None)
        .await
        .unwrap();
    assert_eq!(
        check_state(data).await.unwrap().channel.as_deref(),
        Some(other)
    );
    assert!(!supported_channel(other));
    for channel in [
        json!("nixos-unstable"),
        json!("nixos-26.05-small"),
        json!(5),
    ] {
        assert!(apply_managed(data, Some(&channel), None).await.is_err());
    }
    assert!(
        apply_managed(data, None, Some(&json!("yesterday")))
            .await
            .is_err()
    );

    let first = json!("2026-10-31T03:00:00Z");
    apply_managed(data, None, Some(&first)).await.unwrap();
    let state = check_state(data).await.unwrap();
    assert!(pending_request(&state).is_some());
    // An older request never replaces a newer one.
    apply_managed(data, None, Some(&json!("2026-10-30T03:00:00Z")))
        .await
        .unwrap();
    let state = check_state(data).await.unwrap();
    assert_eq!(
        parse_timestamp(state.check_requested_at.as_deref()),
        parse_timestamp(first.as_str())
    );
    assert_eq!(checked_at(data).await.unwrap(), None);
    // A failed check handles the request but is not a completed check.
    mark_checked(
        data,
        state.check_requested_at.as_deref(),
        Some(Err("network".to_string())),
    )
    .await
    .unwrap();
    assert_eq!(checked_at(data).await.unwrap(), None);
    mark_checked(data, None, Some(Ok(()))).await.unwrap();
    let completed = checked_at(data).await.unwrap().unwrap();
    assert!(parse_timestamp(Some(&completed)).is_some() && completed.ends_with('Z'));
    // A deduplicated wake-up records nothing about the last check.
    mark_checked(data, None, None).await.unwrap();
    assert_eq!(checked_at(data).await.unwrap(), Some(completed));
    assert!(pending_request(&check_state(data).await.unwrap()).is_none());
    // A later sync that omits the request keeps it handled.
    apply_managed(data, None, None).await.unwrap();
    assert!(pending_request(&check_state(data).await.unwrap()).is_none());
}

fn metadata(last_modified: i64) -> FlakeMetadata {
    FlakeMetadata {
        path: "/nix/store/ydk30pf7qngrw0ws113m9p005p681rxy-source".to_string(),
        last_modified,
        nar_hash: NAR_HASH.to_string(),
    }
}

fn ready_outcome() -> DetectedOutcome {
    DetectedOutcome::ready("6.18.59".to_string())
}

fn blocked_outcome() -> DetectedOutcome {
    DetectedOutcome::blocked(
        "6.18.60".to_string(),
        REASON_SOURCE_BUILD_REQUIRED,
        vec!["libreoffice-26.2.1.2".to_string()],
    )
}

#[tokio::test]
async fn after_a_move_to_the_next_release_earlier_commits_stay_only_while_used() {
    // A ready commit of the earlier release's channel, newer than this
    // release's newest one (the earlier release still got fixes): this Nest
    // follows only its own channel, so it is not "the newest", but a
    // Blueprint released on it keeps building until its update moves it.
    let stores = stores("earlier-release").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let earlier = "4444444444444444444444444444444444444444";
    let earlier_channel = format!(
        "nixos-{}",
        if RELEASE_PIN.release == "26.05" {
            "25.11"
        } else {
            "26.05"
        }
    );
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &ready_outcome(),
    )
    .await
    .unwrap();
    store_detected(
        pool,
        data,
        earlier,
        &earlier_channel,
        &metadata(1_793_400_000),
        &ready_outcome(),
    )
    .await
    .unwrap();
    let mut config = AppConfig::default();
    config.build.targets = vec![crate::config::governed_blueprint_build_target()];
    config.paths.data_dir = data.to_path_buf();
    let state = AppState::new(config, pool.clone());
    let release_pins = || release_pin::release_pins().map(|pin| pin.commit.to_string());
    let mut expected = release_pins()
        .chain([COMMIT.to_string()])
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(workstation_nixpkgs_commits(&state).await, expected);
    sqlx::query(
        "INSERT INTO nest_build_jobs (requested_artifact_type, build_spec, status, created_at, updated_at)
         VALUES ('nixos_closure', ?, 'succeeded', '2026-10-31T00:00:00Z', '2026-10-31T00:00:00Z')",
    )
    .bind(json!({"nixpkgs_commit": earlier}).to_string())
    .execute(pool)
    .await
    .unwrap();
    let mut expected = release_pins()
        .chain([COMMIT.to_string(), earlier.to_string()])
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(workstation_nixpkgs_commits(&state).await, expected);
    assert!(ready_commit(data, earlier).await.unwrap().is_some());
    // Reported to Manage with its own channel, in-use commits first.
    let reported = report(pool, data).await.unwrap();
    assert_eq!(reported[0].commit, earlier);
    assert_eq!(reported[0].channel, earlier_channel);
}

#[tokio::test]
async fn ready_commits_are_admitted_reported_and_kept_while_used() {
    let stores = stores("ready").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let blocked = "1111111111111111111111111111111111111111";
    let older_ready = "2222222222222222222222222222222222222222";
    store_detected(
        pool,
        data,
        older_ready,
        &release_pin::channel(),
        &metadata(1_792_000_000),
        &ready_outcome(),
    )
    .await
    .unwrap();
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &ready_outcome(),
    )
    .await
    .unwrap();
    store_detected(
        pool,
        data,
        blocked,
        &release_pin::channel(),
        &metadata(1_793_400_000),
        &blocked_outcome(),
    )
    .await
    .unwrap();

    let ready = ready_commit(data, COMMIT).await.unwrap().unwrap();
    assert_eq!(ready.nar_hash, NAR_HASH);
    assert_eq!(ready.commit, COMMIT);
    assert!(ready_commit(data, blocked).await.unwrap().is_none());
    assert!(ready_commit(data, &"3".repeat(40)).await.unwrap().is_none());

    let reported = report(pool, data).await.unwrap();
    assert_eq!(
        reported
            .iter()
            .map(|commit| commit.commit.as_str())
            .collect::<Vec<_>>(),
        [blocked, COMMIT, older_ready]
    );
    let value = serde_json::to_value(&reported).unwrap();
    assert_eq!(
        value[1],
        json!({
            "commit": COMMIT,
            "channel": release_pin::channel(),
            "last_modified": "2026-10-29T17:25:25Z",
            "nar_hash": NAR_HASH,
            "kernel_version": "6.18.59",
            "state": "ready",
            "detected_at": value[1]["detected_at"],
        })
    );
    assert_eq!(value[0]["reason"], "source_build_required");
    // Manage's wire carries the reason only; the names stay local.
    assert!(value[0].get("reason_details").is_none());

    let mut config = AppConfig::default();
    config.build.targets = vec![crate::config::BuildTargetConfig {
        artifact_type: "nixos_closure".to_string(),
        target: "blueprint".to_string(),
        system: "x86_64-linux".to_string(),
        flake: format!("github:NixOS/nixpkgs/{}", RELEASE_PIN.commit),
        attr: "packages.x86_64-linux.desktop-experience".to_string(),
    }];
    config.paths.data_dir = data.to_path_buf();
    let state = AppState::new(config, pool.clone());
    // The governed target builds every pin of this release (with `previous`
    // during a NixOS release move); the list is sorted.
    let with_pins = |ready: &[&str]| {
        let mut commits = release_pin::release_pins()
            .map(|pin| pin.commit.to_string())
            .chain(ready.iter().map(|commit| commit.to_string()))
            .collect::<Vec<_>>();
        commits.sort();
        commits
    };
    assert_eq!(
        workstation_nixpkgs_commits(&state).await,
        with_pins(&[COMMIT])
    );
    // An older ready commit stays while a Blueprint job this Nest holds uses it.
    sqlx::query(
        "INSERT INTO nest_build_jobs (requested_artifact_type, build_spec, status, created_at, updated_at)
         VALUES ('nixos_closure', ?, 'succeeded', '2026-10-31T00:00:00Z', '2026-10-31T00:00:00Z')",
    )
    .bind(json!({"nixpkgs_commit": older_ready}).to_string())
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        workstation_nixpkgs_commits(&state).await,
        with_pins(&[older_ready, COMMIT])
    );
    // The full list goes first with the ready commits still in use.
    assert_eq!(
        report(pool, data)
            .await
            .unwrap()
            .iter()
            .map(|commit| commit.commit.as_str())
            .collect::<Vec<_>>(),
        [older_ready, blocked, COMMIT]
    );

    // A record an older Nest wrote: its build profile is ignored, and a
    // verdict of the strict "Nest only" check is not used.
    tamper(data, COMMIT, |record| {
        record["profile"] = json!("{}");
        record["tiaris_derivations"] = json!("[]");
    });
    assert!(ready_commit(data, COMMIT).await.unwrap().is_some());
    tamper(data, blocked, |record| {
        record["reason"] = json!("build_script_changed")
    });
    assert!(detected_row(data, blocked).await.unwrap().is_none());
}

#[tokio::test]
async fn inconsistent_or_corrupt_detected_records_are_not_used() {
    let stores = stores("inconsistent").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &ready_outcome(),
    )
    .await
    .unwrap();
    let good: Value = crate::state_files::read(
        &detected_dir(data),
        &format!("{COMMIT}.json"),
        DETECTED_SCHEMA,
        MAX_DETECTED_RECORD_BYTES,
    )
    .unwrap();
    // The rules the database used to enforce.
    for (state, reason) in [
        ("ready", json!("evaluation_failed")),
        ("blocked", Value::Null),
        ("blocked", json!("other")),
        ("pending", Value::Null),
    ] {
        tamper(data, COMMIT, |record| {
            *record = good.clone();
            record["state"] = json!(state);
            record["reason"] = reason.clone();
        });
        assert!(
            detected_row(data, COMMIT).await.unwrap().is_none(),
            "{state} {reason}"
        );
        assert!(ready_commit(data, COMMIT).await.unwrap().is_none());
        assert!(report(pool, data).await.unwrap().is_empty());
    }
    // A record filed under another commit, or garbage.
    tamper(data, COMMIT, |record| {
        *record = good.clone();
        record["commit_rev"] = json!("1".repeat(40));
    });
    assert!(detected_row(data, COMMIT).await.unwrap().is_none());
    std::fs::write(
        detected_dir(data).join(format!("{COMMIT}.json")),
        b"{\"schema\":",
    )
    .unwrap();
    assert!(detected_row(data, COMMIT).await.unwrap().is_none());
    assert!(report(pool, data).await.unwrap().is_empty());
    // Recording the commit again replaces the corrupt record.
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &ready_outcome(),
    )
    .await
    .unwrap();
    assert!(ready_commit(data, COMMIT).await.unwrap().is_some());
}

#[tokio::test]
async fn detected_records_are_bounded_keeping_ready_commits_in_use() {
    let stores = stores("bounded").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let commit = |index: usize| format!("{index:040x}");
    // The oldest commit is ready and a Blueprint job uses it.
    sqlx::query(
        "INSERT INTO nest_build_jobs (requested_artifact_type, build_spec, status, created_at, updated_at)
         VALUES ('nixos_closure', ?, 'succeeded', '2026-10-31T00:00:00Z', '2026-10-31T00:00:00Z')",
    )
    .bind(json!({"nixpkgs_commit": commit(1)}).to_string())
    .execute(pool)
    .await
    .unwrap();
    store_detected(
        pool,
        data,
        &commit(1),
        &release_pin::channel(),
        &metadata(1_792_000_000),
        &ready_outcome(),
    )
    .await
    .unwrap();
    for index in 2..=MAX_DETECTED_RECORDS + 5 {
        store_detected(
            pool,
            data,
            &commit(index),
            &release_pin::channel(),
            &metadata(1_792_000_000 + index as i64),
            &DetectedOutcome::blocked(String::new(), REASON_EVALUATION_FAILED, Vec::new()),
        )
        .await
        .unwrap();
    }
    let rows = detected_rows(data).await.unwrap();
    assert_eq!(rows.len(), MAX_DETECTED_RECORDS);
    assert!(rows.iter().any(|row| row.commit_rev == commit(1)));
    assert!(ready_commit(data, &commit(1)).await.unwrap().is_some());
    // The oldest blocked commits went first.
    assert!(detected_row(data, &commit(2)).await.unwrap().is_none());
    assert!(
        detected_row(data, &commit(MAX_DETECTED_RECORDS + 5))
            .await
            .unwrap()
            .is_some()
    );
    let reported = report(pool, data).await.unwrap();
    assert_eq!(reported.len(), MAX_REPORTED_DETECTED_COMMITS as usize);
    assert_eq!(reported[0].commit, commit(1));
}

#[test]
fn the_check_flake_evaluates_only_the_shipped_tiaris_source_and_nixpkgs() {
    let flake = reference_flake(
        &build::nixpkgs_flake_ref(COMMIT, Some(NAR_HASH)).unwrap(),
        "tarball+file:///usr/share/tiaris-nest/manage-source/0000000000000000000000000000000000000000.tar",
    );
    assert!(flake.contains(&format!(
        "inputs.nixpkgs.url = \"github:NixOS/nixpkgs/{COMMIT}?narHash="
    )));
    // Two inputs only: nixpkgs and the shipped Tiaris source.
    assert_eq!(flake.matches("inputs.").count(), 2);
    assert!(flake.contains("tiaris-workstation-cache-seeds.nix"));
    assert!(flake.contains("tiaris-packages = pkgs.writeText \"tiaris-packages\""));
    assert!(flake.contains(&format!("manage + \"/{REFERENCE_BLUEPRINTS_DIR}\"")));
    assert!(flake.contains("referenceBlueprints = referenceNames;"));
    for profile in BUILTIN_BLUEPRINT_PROFILES {
        assert!(flake.contains(&format!("{profile} = blueprint \"{profile}\";")));
    }
    let files = build::blueprint_job_template_files().unwrap();
    assert!(files[0].1.contains("./tiaris-blueprints.nix"));
    assert!(files[0].1.contains("./blueprint.nix"));
    // The reference configuration is the job configuration with the
    // reference's modules in the places of the job's.
    assert!(files[1].1.starts_with("{ desktop, blueprint }:"));
    assert_eq!(
        files[1]
            .1
            .strip_prefix("{ desktop, blueprint }:\n\n")
            .unwrap()
            .replace(
                "    desktop\n    blueprint\n",
                "    ./tiaris-blueprints.nix\n    ./blueprint.nix\n"
            ),
        files[0].1
    );
    for name in ["standard", "taskbar-de", "a1"] {
        assert!(valid_reference_name(name));
    }
    for name in ["", "Standard", "../etc", "1st", &"a".repeat(33)] {
        assert!(!valid_reference_name(name));
    }
}

/// Real evaluation of a channel commit with the local Nix. Not part of CI:
/// it fetches nixpkgs and dry-runs every reference at the pin and at the
/// commit (minutes, a few GiB of narinfo traffic). Set `TIARIS_SOFTWARE_UPDATE_COMMIT`,
/// `TIARIS_SOFTWARE_UPDATE_MANAGE_SOURCE` (a `tarball+file://` Tiaris source)
/// and optionally `TIARIS_SOFTWARE_UPDATE_NIX` (the Nest's Nix; 2.26 cannot
/// read `builtins.path` sources in an isolated dry run) and
/// `TIARIS_SOFTWARE_UPDATE_RELEASE` (a release pin's NixOS release, such as
/// the earlier release's during a move; else this Nest's own).
#[tokio::test]
#[ignore]
async fn real_channel_commit_evaluation() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let commit = std::env::var("TIARIS_SOFTWARE_UPDATE_COMMIT").unwrap();
    let manage = std::env::var("TIARIS_SOFTWARE_UPDATE_MANAGE_SOURCE").unwrap();
    let mut config = AppConfig::default();
    config.build.nix_binary =
        std::env::var("TIARIS_SOFTWARE_UPDATE_NIX").unwrap_or_else(|_| "nix".to_string());
    config.build.work_dir = std::env::temp_dir().join(format!(
        "tiaris-nest-software-update-real-{}",
        std::process::id()
    ));
    let metadata = flake_metadata(&config, &commit, None).await.unwrap();
    eprintln!("metadata: {metadata:?}");
    let work = config.build.work_dir.join("evaluation");
    create_private_dir(&work).unwrap();
    let release = std::env::var("TIARIS_SOFTWARE_UPDATE_RELEASE")
        .unwrap_or_else(|_| RELEASE_PIN.release.to_string());
    let pin = release_pin::release_pins()
        .find(|pin| pin.release == release)
        .unwrap();
    let outcome = evaluate_commit_in(&config, pin, &commit, &metadata, &manage, &work)
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&config.build.work_dir);
    eprintln!(
        "state={} reason={:?} kernel={} details={:#?}",
        outcome.state(),
        outcome.reason,
        outcome.kernel_version,
        outcome.details,
    );
}

/// Writes the check flake for manual inspection (`TIARIS_SOFTWARE_UPDATE_FLAKE_DIR`).
#[test]
#[ignore]
fn write_check_flake_for_inspection() {
    let dir = PathBuf::from(std::env::var("TIARIS_SOFTWARE_UPDATE_FLAKE_DIR").unwrap());
    let commit = std::env::var("TIARIS_SOFTWARE_UPDATE_COMMIT").unwrap();
    let nar_hash = std::env::var("TIARIS_SOFTWARE_UPDATE_NAR_HASH").unwrap();
    let manage = std::env::var("TIARIS_SOFTWARE_UPDATE_MANAGE_SOURCE").unwrap();
    create_private_dir(&dir).unwrap();
    write_reference_flake(
        &dir,
        &build::nixpkgs_flake_ref(&commit, Some(&nar_hash)).unwrap(),
        &manage,
    )
    .unwrap();
}

#[tokio::test]
async fn only_shipped_references_are_evaluated_never_organization_jobs() {
    // Organization Blueprint jobs are not an input of the check: whatever
    // the database holds, the dry runs name only the Tiaris packages, the
    // shipped reference Blueprints and the plain profiles.
    let fake = fake_nix(
        "references-only",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV],
    );
    let root = fake.root.clone();
    let outcome = evaluate_with(&fake, true).await.unwrap();
    let calls = std::fs::read_to_string(root.join("calls")).unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(outcome.state(), "ready");
    let builds = calls
        .lines()
        .filter(|call| call.contains(" build "))
        .collect::<Vec<_>>();
    let installables = builds
        .iter()
        .map(|call| {
            call.split_whitespace()
                .find(|word| word.contains("#packages."))
                .unwrap()
                .rsplit_once("#packages.x86_64-linux.")
                .unwrap()
                .1
        })
        .collect::<Vec<_>>();
    // Each reference at the release pin, then at the commit.
    assert_eq!(
        installables,
        [
            "tiaris-packages",
            "tiaris-packages",
            "reference-standard",
            "reference-standard",
            "taskbar",
            "taskbar",
            "dock",
            "dock"
        ]
    );
    assert!(!calls.contains("job-"), "{calls}");
    for (index, call) in builds.iter().enumerate() {
        let flake = if index % 2 == 0 {
            "/pin-flake#"
        } else {
            "/flake#"
        };
        assert!(call.contains(flake), "{call}");
        // Only the public cache counts: not what this Nest built before.
        assert!(
            call.contains("--option substituters https://cache.nixos.org/"),
            "{call}"
        );
    }
}

#[tokio::test]
async fn provenance_needs_the_branch_to_contain_the_commit_after_the_pin() {
    let stores = stores("git-provenance").await;
    let origin = stores.data.join("origin");
    std::fs::create_dir_all(&origin).unwrap();
    let git = |args: &[&str], date: Option<&str>| -> String {
        let mut cmd = std::process::Command::new("git");
        cmd.arg("-C")
            .arg(&origin)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid");
        if let Some(d) = date {
            cmd.env("GIT_AUTHOR_DATE", d).env("GIT_COMMITTER_DATE", d);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    git(&["init", "--quiet", "--initial-branch=nixos-26.11"], None);
    // Allow partial clone (--filter=tree:0) against this local file:// origin.
    git(&["config", "uploadpack.allowFilter", "true"], None);
    std::fs::write(origin.join("a"), "1").unwrap();
    git(&["add", "."], None);
    git(
        &["commit", "--quiet", "-m", "before pin"],
        Some("1790000000 +0000"),
    );
    let before_pin = git(&["rev-parse", "HEAD"], None);

    std::fs::write(origin.join("a"), "2").unwrap();
    git(
        &["commit", "--quiet", "-am", "pin"],
        Some("1796208495 +0000"),
    );
    let pin_commit = git(&["rev-parse", "HEAD"], None);

    // Side fork commit that diverges from the pin and is not on nixos-26.11.
    git(&["checkout", "--quiet", "-b", "fork"], None);
    std::fs::write(origin.join("a"), "fork").unwrap();
    git(
        &["commit", "--quiet", "-am", "fork commit"],
        Some("1796300000 +0000"),
    );
    let fork_commit = git(&["rev-parse", "HEAD"], None);

    // Advance nixos-26.11 twice after the pin.
    git(&["checkout", "--quiet", "nixos-26.11"], None);
    std::fs::write(origin.join("a"), "3").unwrap();
    git(
        &["commit", "--quiet", "-am", "after pin 1"],
        Some("1796300000 +0000"),
    );
    let after_pin_1 = git(&["rev-parse", "HEAD"], None);
    std::fs::write(origin.join("a"), "4").unwrap();
    git(
        &["commit", "--quiet", "-am", "after pin 2"],
        Some("1796400000 +0000"),
    );
    let after_pin_2 = git(&["rev-parse", "HEAD"], None);

    let pin_static: &'static str = Box::leak(pin_commit.clone().into_boxed_str());
    let pin = ReleasePin {
        commit: pin_static,
        release: "26.11",
        last_modified: 1_796_208_495,
    };
    let origin_url = format!("file://{}", origin.display());

    // Ancestor of tip and tip itself after pin are both accepted.
    assert_eq!(
        provenance_with_origin(&stores.data, &origin_url, &pin, &after_pin_1)
            .await
            .unwrap(),
        Ok(())
    );
    assert_eq!(
        provenance_with_origin(&stores.data, &origin_url, &pin, &after_pin_2)
            .await
            .unwrap(),
        Ok(())
    );
    // Identical to pin is rejected.
    assert!(
        provenance_with_origin(&stores.data, &origin_url, &pin, &pin_commit)
            .await
            .unwrap()
            .is_err()
    );
    // Commit before pin is rejected.
    assert!(
        provenance_with_origin(&stores.data, &origin_url, &pin, &before_pin)
            .await
            .unwrap()
            .is_err()
    );
    // Diverged fork commit is rejected.
    assert!(
        provenance_with_origin(&stores.data, &origin_url, &pin, &fork_commit)
            .await
            .unwrap()
            .is_err()
    );
    // Unreachable origin returns Err (retryable network/git error), not Ok(Err).
    assert!(
        provenance_with_origin(
            &stores.data,
            "file:///nonexistent/tiaris-provenance-origin",
            &pin,
            &after_pin_1,
        )
        .await
        .is_err()
    );
}

#[test]
fn failed_checks_are_tried_again_at_most_daily() {
    let now = Utc.with_ymd_and_hms(2026, 10, 31, 12, 0, 0).unwrap();
    let row = |reason: Option<&str>, hours_ago: i64| DetectedRow {
        commit_rev: COMMIT.to_string(),
        channel: release_pin::channel(),
        last_modified: "2026-10-29T17:25:25Z".to_string(),
        nar_hash: NAR_HASH.to_string(),
        kernel_version: String::new(),
        state: if reason.is_some() { "blocked" } else { "ready" }.to_string(),
        reason: reason.map(str::to_string),
        reason_details: "[]".to_string(),
        detected_at: (now - chrono::Duration::hours(hours_ago)).to_rfc3339(),
        derived_by: String::new(),
    };
    assert!(needs_evaluation(None, now));
    for reason in [
        REASON_EVALUATION_FAILED,
        REASON_PROVENANCE_UNVERIFIED,
        REASON_INSUFFICIENT_DISK,
    ] {
        assert!(!needs_evaluation(Some(&row(Some(reason), 23)), now));
        assert!(needs_evaluation(Some(&row(Some(reason), 24)), now));
    }
    // A commit that needs a new compile is not asked again, and a ready
    // commit stays ready.
    assert!(!needs_evaluation(
        Some(&row(Some(REASON_SOURCE_BUILD_REQUIRED), 48)),
        now
    ));
    assert!(!needs_evaluation(Some(&row(None, 48)), now));
}

#[tokio::test]
async fn startup_forgets_what_another_nest_build_held_back() {
    let stores = stores("other-build").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let [ready, strict, compile, own] = ["1", "2", "3", "4"].map(|digit| digit.repeat(40));
    for (commit, outcome) in [
        (&ready, ready_outcome()),
        (&strict, blocked_outcome()),
        (&compile, blocked_outcome()),
        (&own, blocked_outcome()),
    ] {
        store_detected(
            pool,
            data,
            commit,
            &release_pin::channel(),
            &metadata(1_793_294_725),
            &outcome,
        )
        .await
        .unwrap();
    }
    // Records of another Nest build: a ready commit, a verdict with a reason
    // this build does not have, and a verdict this build could give too.
    for commit in [&ready, &strict, &compile] {
        tamper(data, commit, |record| {
            record["derived_by"] = json!("0.2.173 release=0.2.173 source=a tiaris=b");
            if *commit == strict {
                record["reason"] = json!("build_script_changed");
            }
        });
    }
    assert!(forget_verdicts_of_other_builds(data).await);
    let left = detected_rows(data)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.commit_rev)
        .collect::<BTreeSet<_>>();
    assert_eq!(left, BTreeSet::from([ready, own]));
    assert!(!detected_dir(data).join(format!("{strict}.json")).exists());
    assert!(!forget_verdicts_of_other_builds(data).await);
}

/// A record as Nest 0.2.173 reads it (`src/software_updates.rs` of 4738fba):
/// no other fields, and all of them but `profile` are required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RecordOfNest0_2_173 {
    commit_rev: String,
    channel: String,
    last_modified: String,
    nar_hash: String,
    kernel_version: String,
    state: String,
    reason: Option<String>,
    reason_details: String,
    profile: Option<String>,
    tiaris_derivations: String,
    detected_at: String,
    derived_by: String,
}

#[tokio::test]
async fn ready_commits_of_an_older_nest_are_taken_over_and_its_records_left_alone() {
    // Nest 0.2.173 can run again after this one (a failed update goes back
    // to it; its generation stays in the boot menu). It must find its
    // records as it left them, and none it cannot read.
    let stores = stores("older-nest").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    let [ready, held, decided, new] = ["1", "2", "3", "4"].map(|digit| digit.repeat(40));
    // Commits this Nest could not check; the older Nest checked them later.
    let unchecked = [
        ("5".repeat(40), REASON_EVALUATION_FAILED),
        ("6".repeat(40), REASON_PROVENANCE_UNVERIFIED),
        ("7".repeat(40), REASON_INSUFFICIENT_DISK),
    ];
    let older = older_nests_detected_dir(data);
    let record = |commit: &str, reason: Value| {
        json!({
            "commit_rev": commit, "channel": release_pin::channel(),
            "last_modified": "2026-11-01T00:00:00Z", "nar_hash": NAR_HASH,
            "kernel_version": "6.18.59",
            "state": if reason.is_null() { "ready" } else { "blocked" },
            "profile": if reason.is_null() { json!("{}") } else { Value::Null },
            "reason": reason, "reason_details": "[]", "tiaris_derivations": "[]",
            "detected_at": "2026-11-02T03:00:00Z",
            "derived_by": "0.2.173 release=0.2.173 source=a tiaris=b",
        })
    };
    assert!(serde_json::from_value::<RecordOfNest0_2_173>(record(&ready, Value::Null)).is_ok());
    for (commit, reason) in [
        (&ready, Value::Null),
        (&held, json!("build_script_changed")),
        (&decided, Value::Null),
    ]
    .into_iter()
    .chain(unchecked.iter().map(|(commit, _)| (commit, Value::Null)))
    {
        crate::state_files::write(
            &older,
            &format!("{commit}.json"),
            DETECTED_SCHEMA,
            MAX_DETECTED_RECORD_BYTES,
            &record(commit, reason),
        )
        .unwrap();
    }
    let older_records = || {
        let mut records = std::fs::read_dir(&older)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect::<Vec<_>>();
        records.sort();
        records
    };
    let before = older_records();
    // This Nest already decided on one of the commits, could not check three
    // others, and records a new one.
    for (commit, outcome) in [(&decided, blocked_outcome()), (&new, ready_outcome())]
        .into_iter()
        .chain(unchecked.iter().map(|(commit, reason)| {
            (
                commit,
                DetectedOutcome::blocked(String::new(), reason, Vec::new()),
            )
        }))
    {
        store_detected(
            pool,
            data,
            commit,
            &release_pin::channel(),
            &metadata(1_793_294_725),
            &outcome,
        )
        .await
        .unwrap();
    }

    adopt_ready_commits_of_older_nests(data).await;

    assert!(ready_commit(data, &ready).await.unwrap().is_some());
    assert!(detected_row(data, &held).await.unwrap().is_none());
    // This Nest's verdict stands; a check it could not do gives way to the
    // older Nest's ready commit (nothing else would check that commit again
    // once the channel has moved on).
    assert_eq!(
        detected_row(data, &decided).await.unwrap().unwrap().reason,
        Some(REASON_SOURCE_BUILD_REQUIRED.to_string())
    );
    for (commit, reason) in &unchecked {
        assert!(
            ready_commit(data, commit).await.unwrap().is_some(),
            "{reason}"
        );
    }
    assert_eq!(older_records(), before);
    // Why this Nest keeps its records apart: the older one cannot read them.
    let own: Value = crate::state_files::read(
        &detected_dir(data),
        &format!("{new}.json"),
        DETECTED_SCHEMA,
        MAX_DETECTED_RECORD_BYTES,
    )
    .unwrap();
    assert!(serde_json::from_value::<RecordOfNest0_2_173>(own).is_err());
}

#[tokio::test]
async fn only_an_updated_nest_looks_at_the_channel_when_it_starts() {
    // A newly installed Nest waits for the scheduled check, which evaluates
    // only when it is idle or at night: the evaluation is heavy and would run
    // while the school installs its first computers.
    let stores = stores("startup-look").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    assert!(!updated_nest_has_not_looked(data).await);
    // Records of Nest 0.2.173, whatever they say: this Nest was updated.
    crate::state_files::write(
        &older_nests_detected_dir(data),
        &format!("{COMMIT}.json"),
        DETECTED_SCHEMA,
        MAX_DETECTED_RECORD_BYTES,
        &json!({}),
    )
    .unwrap();
    assert!(updated_nest_has_not_looked(data).await);
    // Once this build has recorded a commit it follows the scheduled checks.
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &ready_outcome(),
    )
    .await
    .unwrap();
    assert!(!updated_nest_has_not_looked(data).await);
    // A record of another build of this Nest: updated, not looked yet.
    tamper(data, COMMIT, |record| {
        record["derived_by"] = json!("0.2.174 release=0.2.174 source=a tiaris=b");
    });
    assert!(updated_nest_has_not_looked(data).await);
}

/// Provenance of a real commit via git against every release pin. Not part of
/// CI. Set `TIARIS_SOFTWARE_UPDATE_COMMIT`.
#[tokio::test]
#[ignore]
async fn real_commit_provenance() {
    let stores = stores("real-provenance").await;
    let commit = std::env::var("TIARIS_SOFTWARE_UPDATE_COMMIT").unwrap();
    for pin in release_pin::release_pins() {
        eprintln!(
            "provenance at {} ({}): {:?}",
            pin.commit,
            pin.channel(),
            verify_provenance(&stores.data, pin, &commit).await
        );
    }
}

#[tokio::test]
async fn the_check_keeps_one_private_store_at_a_time() {
    let fake = fake_nix(
        "one-store",
        Some(evaluated_release(RELEASE_PIN.release)),
        &[AGENT_DRV],
    );
    let root = fake.root.clone();
    let outcome = evaluate_with(&fake, true).await.unwrap();
    let stores = std::fs::read_to_string(root.join("stores")).unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(outcome.state(), "ready");
    // Eight dry runs (four references, each at the pin and at the commit)
    // and their derivation queries, each with its store alone.
    assert!(stores.lines().count() >= 8, "{stores}");
    assert!(stores.lines().all(|count| count.trim() == "1"), "{stores}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_cancelled_check_removes_its_work_directory() {
    use std::os::unix::fs::PermissionsExt;
    let root =
        std::env::temp_dir().join(format!("tiaris-nest-check-cancel-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join(format!("{CHECK_WORK_DIR_PREFIX}{}", "b".repeat(32)));
    let check = {
        let path = path.clone();
        async move {
            let work = CheckWorkDir::create(path).unwrap();
            let read_only = work.path.join("stores/dry-run-store-x/nix/store/y");
            std::fs::create_dir_all(&read_only).unwrap();
            std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o555)).unwrap();
            std::future::pending::<()>().await;
            drop(work);
        }
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(50), check)
            .await
            .is_err()
    );
    assert!(!path.exists(), "a timed-out check left its work directory");
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[tokio::test]
async fn startup_removes_interrupted_checks_only() {
    use std::os::unix::fs::PermissionsExt;
    let root =
        std::env::temp_dir().join(format!("tiaris-nest-check-startup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut config = AppConfig::default();
    config.build.work_dir = root.clone();
    let interrupted = root.join(format!("{CHECK_WORK_DIR_PREFIX}{}", "c".repeat(32)));
    let read_only = interrupted.join("stores/s/nix/store/y");
    std::fs::create_dir_all(&read_only).unwrap();
    std::fs::set_permissions(&read_only, std::fs::Permissions::from_mode(0o555)).unwrap();
    let job = root.join("job-7-input");
    let other = root.join(format!("{CHECK_WORK_DIR_PREFIX}notes"));
    std::fs::create_dir_all(&job).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    remove_interrupted_checks(&config).await;
    assert!(!interrupted.exists());
    assert!(job.exists() && other.exists());
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_check_short_of_disk_space_records_insufficient_disk() {
    let stores = stores("disk").await;
    let (pool, data) = (&stores.pool, stores.data.as_path());
    store_detected(
        pool,
        data,
        COMMIT,
        &release_pin::channel(),
        &metadata(1_793_294_725),
        &DetectedOutcome::blocked(
            String::new(),
            REASON_INSUFFICIENT_DISK,
            vec!["10 MiB free".to_string()],
        ),
    )
    .await
    .unwrap();
    let reported = report(pool, data).await.unwrap();
    assert_eq!(
        reported[0].reason.as_deref(),
        Some(REASON_INSUFFICIENT_DISK)
    );
    let mut config = AppConfig::default();
    config.build.work_dir = std::env::temp_dir();
    let available = crate::disk::stats(&config.build.work_dir)
        .unwrap()
        .available_bytes;
    assert_eq!(
        enough_disk(&config).is_ok(),
        available >= MIN_CHECK_FREE_BYTES
    );
}
