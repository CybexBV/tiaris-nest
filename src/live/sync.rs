//! The Live v1 exchange with Manage, every 15 s with a sitting and 20 s
//! without: armed plans in, then one signed snapshot, then the finals Manage
//! has not stored yet (oldest first). A final goes up only after a report
//! that named its generation; a refused one waits and is tried again.
use std::time::Duration as StdDuration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use reqwest::{Method, StatusCode};
use tracing::{info, warn};
use uuid::Uuid;

use super::{
    Core, Live, SPACE_NEEDED_BYTES, image,
    seat::{blob_aad, read_files},
    wire::{FinalReceipt, FinalUpload, Plan, PlanList, Report},
};
use crate::AppState;

const ACTIVE_SECONDS: u64 = 15;
const IDLE_SECONDS: u64 = 20;
const CALL_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const FINAL_TIMEOUT: StdDuration = StdDuration::from_secs(600);

pub(crate) async fn run(state: AppState) {
    loop {
        let active = match cycle(&state).await {
            Ok(active) => active,
            Err(error) => {
                let mut core = state.live.core.lock().await;
                core.manage_problem = Some(format!("Tiaris: {error:#}"));
                core.journal.active.is_some()
            }
        };
        let wait = if active { ACTIVE_SECONDS } else { IDLE_SECONDS };
        tokio::time::sleep(StdDuration::from_secs(wait)).await;
    }
}

/// One exchange; returns whether a sitting is held.
async fn cycle(state: &AppState) -> Result<bool> {
    let live = &state.live;
    if !state.config.manage.enabled || !live.engaged() {
        return Ok(false);
    }
    let opted = image::opted_in(&live.config.image_root);
    {
        let core = live.core.lock().await;
        if core.store.is_none() || (!opted && core.journal.active.is_none()) {
            return Ok(core.journal.active.is_some());
        }
    }

    let plans = call(state, Method::GET, "", Vec::new(), CALL_TIMEOUT).await;
    {
        let mut core = live.core.lock().await;
        let now = core.now();
        let (status, body, detail) = plans?;
        if !status.is_success() {
            bail!("plans: HTTP {status} {}", detail.unwrap_or_default());
        }
        let list: PlanList = serde_json::from_slice(&body).context("plans")?;
        if list.version != 1 {
            bail!("plans: unknown version {}", list.version);
        }
        take_plans(&mut core, list, &state.config.manage.organization_id, now);
    }

    let report = {
        let mut core = live.core.lock().await;
        let now = core.now();
        snapshot(live, &mut core, opted, now)
    };
    let body = serde_json::to_vec(&report)?;
    let (status, response, detail) =
        call(state, Method::POST, "/report", body, CALL_TIMEOUT).await?;
    {
        let mut core = live.core.lock().await;
        let now = core.now();
        if status == StatusCode::GONE
            && close_lost(
                &mut core,
                report.sitting_id,
                &response,
                now,
                live.config.retention_days,
            )?
        {
            core.manage_at = Some(now);
            core.manage_problem = None;
            if let Ok(mut contacts) = live.contacts.lock() {
                contacts.clear();
            }
            return Ok(false);
        }
        if !status.is_success() {
            bail!("report: HTTP {status} {}", detail.unwrap_or_default());
        }
        core.manage_at = Some(now);
        core.manage_problem = None;
        if let Some(sitting) = core.journal.active.as_mut() {
            let terminal = matches!(report.phase, "released" | "cancelled");
            if terminal
                && report.sitting_id == Some(sitting.sitting_id())
                && !sitting.terminal_reported
            {
                sitting.terminal_reported = true;
                core.persist()?;
            }
        }
    }
    send_finals(state).await?;
    Ok(live.core.lock().await.journal.active.is_some())
}

// Only the specific 410 for this report can revoke local custody. Write
// the archive and the new journal before releasing the slot in memory.
fn close_lost(
    core: &mut Core,
    reported: Option<Uuid>,
    body: &[u8],
    now: DateTime<Utc>,
    retention_days: u32,
) -> Result<bool> {
    let Some(s) = &core.journal.active else {
        return Ok(false);
    };
    let id = s.sitting_id();
    if reported != Some(id) {
        return Ok(false);
    }
    let reply: serde_json::Value = serde_json::from_slice(body)?;
    if reply["detail"]
        != serde_json::json!({"phase":"lost", "organization_id":s.plan.organization_id,"sitting_id":id})
    {
        return Ok(false);
    }
    let store = core.store.as_ref().context("Live custody closed")?;
    let mut next = core.journal.clone();
    let held = next
        .archive_lost(now, retention_days)
        .context("no sitting")?;
    store.archive(&id.to_string(), &held)?;
    store.save_journal(&next)?;
    core.journal = next;
    warn!(sitting = %id, "Manage closed this Live sitting as lost. Local work archived without further uploads");
    Ok(true)
}

async fn call(
    state: &AppState,
    method: Method,
    suffix: &str,
    body: Vec<u8>,
    timeout: StdDuration,
) -> Result<(StatusCode, Vec<u8>, Option<String>)> {
    crate::manage::live_call(&state.config, method, suffix, body, timeout).await
}

/// Holds the earliest new plan when the slot is free; notices when Manage
/// stopped handing out a finished one.
fn take_plans(core: &mut Core, list: PlanList, organization_id: &str, now: DateTime<Utc>) {
    let listed: Vec<Uuid> = list
        .plans
        .iter()
        .filter_map(|plan| plan.get("sitting_id")?.as_str()?.parse().ok())
        .collect();
    if let Some(sitting) = core.journal.active.as_mut() {
        if sitting.terminal_reported
            && !sitting.dropped_by_manage
            && !listed.contains(&sitting.sitting_id())
        {
            sitting.dropped_by_manage = true;
            if let Err(error) = core.persist() {
                warn!(error = %error, "Live journal could not be written");
            }
        }
        return;
    }
    let mut plans: Vec<Plan> = Vec::new();
    for value in list.plans {
        match Plan::parse(value, organization_id) {
            Ok(plan) => plans.push(plan),
            Err(error) => {
                warn!(error = %error, "Tiaris Live refused a plan");
                core.manage_problem = Some(format!("a plan from Tiaris was refused: {error:#}"));
            }
        }
    }
    plans.sort_by_key(|plan| plan.starts_at);
    for plan in plans {
        let id = plan.sitting_id;
        let expired = plan.ends_at <= now;
        if core.journal.accept(plan, now) {
            if let Some(image) = core.image.clone().filter(|img| img.still_intact()) {
                core.record_verified_image(&image.id);
            }
            // The WAN may have failed between arming and first delivery. Manage
            // keeps the mandate until we explicitly return it. Only a *new*
            // plan can expire here. A held sitting must collect every final.
            if expired {
                core.journal
                    .active
                    .as_mut()
                    .expect("newly accepted plan")
                    .cancelled_at = Some(now);
                info!(sitting = %id, "Tiaris Live first received the plan after its end");
            }
            if let Err(error) = core.persist() {
                warn!(error = %error, "Live plan could not be recorded");
                core.journal.active = None;
                return;
            }
            info!(sitting = %id, "Tiaris Live holds a sitting");
            return;
        }
    }
}

/// The signed snapshot: the held sitting, or whether a new one may come.
fn snapshot(live: &Live, core: &mut Core, opted: bool, now: DateTime<Utc>) -> Report {
    let contacts = live.contacts();
    let staff_url = core.tls.as_ref().and(live.staff_url());
    let admitted = core.image.as_ref().map(|image| image.id.clone());
    if let Some(sitting) = core.journal.active.as_ref() {
        let image_id = if sitting.image_verified {
            Some(sitting.plan.image_id.clone())
        } else {
            admitted
        };
        return sitting.report(false, staff_url, image_id, &contacts, now);
    }
    let space = core
        .store
        .as_ref()
        .and_then(|store| store.available_bytes().ok())
        .unwrap_or(0);
    let current = image::current_id(&live.config.image_root, live.config.image_owner_uid)
        .ok()
        .flatten();
    let ready = opted
        && !core.journal_unknown
        && admitted.is_some()
        && admitted == current
        && core
            .image
            .as_ref()
            .is_some_and(|image| image.still_intact())
        && core.tls_problem.is_none()
        && space >= SPACE_NEEDED_BYTES
        && live.listening.load(std::sync::atomic::Ordering::SeqCst)
        && staff_url.is_some();
    Report {
        version: 1,
        ready,
        staff_url,
        sitting_id: None,
        phase: "idle",
        seats: Vec::new(),
        image_id: admitted.filter(|_| opted),
    }
}

/// What one final upload needs, read under the lock.
struct Pending {
    sitting_id: Uuid,
    attempt_id: Uuid,
    generation: u32,
    submission_id: Uuid,
    created_at: DateTime<Utc>,
    blob: Option<String>,
    digest: String,
}

async fn send_finals(state: &AppState) -> Result<()> {
    let live = &state.live;
    let mut sent: Vec<Uuid> = Vec::new();
    loop {
        let (pending, store) = {
            let mut core = live.core.lock().await;
            let now = core.now();
            let Some(sitting) = core.journal.active.as_ref() else {
                return Ok(());
            };
            let next = sitting
                .undelivered(now)
                .into_iter()
                .find(|attempt| !sent.contains(&attempt.id))
                .and_then(|attempt| {
                    let final_ = attempt.final_.as_ref()?;
                    Some(Pending {
                        sitting_id: sitting.sitting_id(),
                        attempt_id: attempt.id,
                        // Manage wants the current assignment and the save
                        // time it was told in the report, to the microsecond.
                        generation: attempt.generation,
                        submission_id: final_.submission_id,
                        created_at: final_.saved.saved_at,
                        blob: final_.saved.blob.clone(),
                        digest: final_.saved.digest.clone(),
                    })
                });
            let Some(next) = next else {
                return Ok(());
            };
            (next, core.store.clone())
        };
        sent.push(pending.attempt_id);
        let files = match (pending.blob.clone(), store) {
            (None, _) => Ok(Vec::new()),
            (Some(blob), Some(store)) => {
                let aad = blob_aad(pending.sitting_id, pending.attempt_id, &pending.digest);
                read_files(store, pending.sitting_id, blob, aad, pending.digest.clone()).await
            }
            (Some(_), None) => Err(anyhow::anyhow!("custody is closed")),
        };
        let files = match files {
            Ok(files) => files,
            Err(error) => {
                warn!(error = %error, "a Live final cannot be read");
                refuse(
                    live,
                    &pending,
                    "the copy on the Nest cannot be read".into(),
                    true,
                )
                .await;
                continue;
            }
        };
        let upload = FinalUpload {
            version: 1,
            sitting_id: pending.sitting_id,
            attempt_id: pending.attempt_id,
            generation: pending.generation,
            submission_id: pending.submission_id,
            created_at: pending.created_at,
            files,
        };
        let body = serde_json::to_vec(&upload)?;
        let (status, answer, detail) =
            match call(state, Method::POST, "/final", body, FINAL_TIMEOUT).await {
                Ok(result) => result,
                // Unreachable: try again next exchange, after a new report.
                Err(error) => return Err(error),
            };
        if status.is_success() {
            let receipt: FinalReceipt = serde_json::from_slice(&answer).context("final receipt")?;
            if !receipt.stored || receipt.submission_id != pending.submission_id {
                bail!("Tiaris answered a final with another receipt");
            }
            let mut core = live.core.lock().await;
            let now = core.now();
            if let Some(sitting) = core.journal.active.as_mut() {
                sitting.record_delivery(pending.attempt_id, pending.submission_id, now);
            }
            core.persist()?;
            info!(attempt = %pending.attempt_id, "Tiaris stored a Live final");
            continue;
        }
        let reason = format!("HTTP {} {}", status.as_u16(), detail.unwrap_or_default())
            .trim()
            .to_string();
        // Malformed by Manage's rules: retrying the same bytes cannot help.
        let park = matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNPROCESSABLE_ENTITY
        );
        refuse(live, &pending, reason, park).await;
        if !park {
            // A conflict waits for the next report (or a recovery window).
            return Ok(());
        }
    }
}

async fn refuse(live: &Live, pending: &Pending, reason: String, park: bool) {
    warn!(attempt = %pending.attempt_id, %reason, park, "Tiaris did not store a Live final");
    let mut core = live.core.lock().await;
    let now = core.now();
    if let Some(sitting) = core.journal.active.as_mut() {
        sitting.record_refusal(pending.attempt_id, reason, park, now);
    }
    if let Err(error) = core.persist() {
        warn!(error = %error, "Live journal could not be written");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::{
        custody::Journal,
        wire::tests::{ORG, plan_value},
    };
    use serde_json::json;

    fn list(plans: Vec<serde_json::Value>) -> PlanList {
        serde_json::from_value(json!({ "version": 1, "plans": plans })).unwrap()
    }

    #[test]
    fn only_a_matching_permanent_closure_archives_unconfirmed_work() {
        let dir = std::env::temp_dir().join(format!("live-lost-{}", Uuid::new_v4()));
        let store = std::sync::Arc::new(crate::live::Store::open(&dir).unwrap());
        let mut core = Core {
            store: Some(store.clone()),
            journal: Journal::new(),
            ..Core::default()
        };
        let now = Utc::now();
        take_plans(&mut core, list(vec![plan_value(30)]), ORG, now);
        let id = core.journal.active.as_ref().unwrap().sitting_id();
        let reply = |org: &str, sitting: Uuid| {
            serde_json::to_vec(
                &json!({"detail":{"phase":"lost","organization_id":org,"sitting_id":sitting}}),
            )
            .unwrap()
        };
        for other in [
            b"{}".to_vec(),
            reply(ORG, Uuid::new_v4()),
            reply("other", id),
        ] {
            assert!(!close_lost(&mut core, Some(id), &other, now, 7).unwrap());
        }
        assert!(close_lost(&mut core, Some(id), &reply(ORG, id), now, 7).unwrap());
        let journal = store.load_journal::<Journal>().unwrap();
        assert!(journal.active.is_none());
        assert_eq!(journal.archived[0].lost.as_ref().unwrap().len(), 2);
        assert!(dir.join(format!("archive/{id}.json")).is_file());
        assert_eq!(
            journal.due_for_purge(now + chrono::Duration::days(7)),
            vec![id]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn idle_image_verification_survives_loss_of_the_cache_after_handoff() {
        use crate::live::image::tests::{owner, stage};
        let dir = std::env::temp_dir().join(format!("live-cached-{}", Uuid::new_v4()));
        let staged = stage(&dir, &["e".repeat(64)], true);
        let image = image::admit(&dir, &staged.id, owner(), &[staged.public_key]).unwrap();
        let store = std::sync::Arc::new(crate::live::Store::open(&dir.join("state")).unwrap());
        let mut core = Core {
            store: Some(store.clone()),
            image: Some(std::sync::Arc::new(image)),
            journal: Journal::new(),
            ..Core::default()
        };
        let mut plan = plan_value(30);
        plan["image_id"] = json!(staged.id);
        take_plans(&mut core, list(vec![plan]), ORG, Utc::now());
        core.image = None;
        let held = store.load_journal::<Journal>().unwrap().active.unwrap();
        assert!(held.image_verified);
        assert_eq!(held.plan.image_id, staged.id);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn first_delivery_after_the_end_returns_the_mandate_without_booting() {
        let dir = std::env::temp_dir().join(format!("live-expired-{}", Uuid::new_v4()));
        let mut core = Core {
            store: Some(std::sync::Arc::new(crate::live::Store::open(&dir).unwrap())),
            journal: Journal::new(),
            ..Core::default()
        };
        let plan = plan_value(30);
        let end = Plan::parse(plan.clone(), ORG).unwrap().ends_at;
        take_plans(&mut core, list(vec![plan.clone()]), ORG, end);
        let persisted = core
            .store
            .as_ref()
            .unwrap()
            .load_journal::<Journal>()
            .unwrap();
        let held = persisted.active.unwrap();
        assert!(!held.boots_live(end));
        let report = held.report(false, None, None, &Default::default(), end);
        assert_eq!(report.phase, "cancelled");
        assert!(report.seats.iter().all(|seat| seat.saved_at.is_none()));

        // Reconnecting after the deadline means collection when the same
        // sitting was actually held before the outage.
        core.journal = Journal::new();
        take_plans(
            &mut core,
            list(vec![plan.clone()]),
            ORG,
            end - chrono::Duration::minutes(10),
        );
        take_plans(&mut core, list(vec![plan]), ORG, end);
        let held = core.journal.active.as_ref().unwrap();
        assert_eq!(held.phase(end), crate::live::custody::Phase::Collecting);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_earliest_valid_plan_is_held_once() {
        let dir = std::env::temp_dir().join(format!("live-sync-{}", Uuid::new_v4()));
        let mut core = Core {
            store: Some(std::sync::Arc::new(crate::live::Store::open(&dir).unwrap())),
            journal: Journal::new(),
            ..Core::default()
        };
        let now = Utc::now();
        let mut later = plan_value(90);
        later["sitting_id"] = json!(Uuid::new_v4());
        let mut broken = plan_value(10);
        broken["sitting_id"] = json!(Uuid::new_v4());
        broken["policy"] = json!({});
        take_plans(
            &mut core,
            list(vec![later, plan_value(30), broken]),
            ORG,
            now,
        );
        let held = core.journal.active.as_ref().unwrap();
        assert_eq!(
            held.plan.sitting_id.to_string(),
            "33333333-3333-4333-8333-333333333333"
        );
        assert!(
            core.manage_problem.is_some(),
            "a refused plan is shown to staff"
        );

        // A finished sitting counts as dropped only after Manage heard it.
        let sitting = core.journal.active.as_mut().unwrap();
        sitting.cancelled_at = Some(now);
        take_plans(&mut core, list(vec![]), ORG, now);
        assert!(!core.journal.active.as_ref().unwrap().dropped_by_manage);
        core.journal.active.as_mut().unwrap().terminal_reported = true;
        take_plans(&mut core, list(vec![plan_value(30)]), ORG, now);
        assert!(!core.journal.active.as_ref().unwrap().dropped_by_manage);
        take_plans(&mut core, list(vec![]), ORG, now);
        assert!(core.journal.active.as_ref().unwrap().dropped_by_manage);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
