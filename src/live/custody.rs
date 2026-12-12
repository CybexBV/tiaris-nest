//! The local authority over one sitting: who may write which attempt, when,
//! and what the Nest has acknowledged. Pure state with an explicit clock; the
//! callers persist the journal after every change before they answer.
use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, SubsecRound, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::wire::{
    ContentDigest, Plan, Report, ReportSeat, SaveResponse, SeatStateResponse, sha256_hex,
};

pub const JOURNAL_SCHEMA: &str = "tiaris.nest.live-journal.v1";
/// Boot tokens live this long: a 2 GB image may take a while to arrive.
const BOOT_TOKEN_MINUTES: i64 = 60;
const MAX_OPEN_BOOTS_PER_MAC: usize = 3;
/// A seat that asked nothing for this long counts as offline.
pub const ONLINE_SECONDS: i64 = 60;
/// The seat client edits only while confirmed in the last 60 s; a moved
/// attempt waits 75 s after the old seat's last contact (runtime.md §4.6).
const HANDOVER_SECONDS: i64 = 75;
/// Manage refuses an end beyond 360 minutes after the start.
const MAX_MINUTES_AFTER_START: i64 = 360;
const MAX_EXTENSION_MINUTES: u32 = 120;
/// A checkpoint sent just before the end may arrive just after it; refusing
/// it would freeze the seat before it hands in (runtime.md §4.6).
const LATE_SAVE_SECONDS: i64 = 120;
const MAX_ACTIONS: usize = 1000;
const STAFF_SESSION_HOURS: i64 = 12;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Journal {
    pub schema: String,
    /// The latest time this journal saw: deadlines never move back with the clock.
    pub time_floor: Option<DateTime<Utc>>,
    pub active: Option<Sitting>,
    /// PCs of archived sittings keep returning to Windows until `until`.
    pub returns: Vec<ReturnRoute>,
    pub archived: Vec<Archived>,
    pub staff_sessions: Vec<StaffSession>,
    /// Released answers for seats of archived sittings, so a PC that polls
    /// late still learns it may return to Windows. No files, no policy.
    #[serde(default)]
    pub farewells: Vec<Farewell>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Farewell {
    pub token_sha256: String,
    pub until: DateTime<Utc>,
    pub sitting_id: Uuid,
    pub attempt_id: Option<Uuid>,
    pub generation: u32,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub name: String,
    pub label: String,
    /// The acknowledged final this session wrote, to answer its retries.
    pub final_sequence: Option<u64>,
    pub final_digest: Option<String>,
    pub final_saved_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReturnRoute {
    pub mac: String,
    pub until: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Archived {
    pub sitting_id: Uuid,
    pub name: String,
    pub archived_at: DateTime<Utc>,
    /// For an explicitly lost sitting, the PCs lacking a confirmed receipt.
    #[serde(default)]
    pub lost: Option<Vec<String>>,
    /// Its copies go then; None once they went.
    pub purge_after: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaffSession {
    pub id: String,
    pub token_sha256: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sitting {
    pub plan: Plan,
    pub plan_sha256: String,
    pub accepted_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
    pub seats: Vec<Seat>,
    pub attempts: Vec<Attempt>,
    pub boots: Vec<Boot>,
    pub sessions: Vec<SeatSession>,
    pub actions: Vec<ActionRecord>,
    /// Manage accepted a report naming the terminal phase.
    pub terminal_reported: bool,
    /// The plan was missing from a successful Manage answer after release.
    pub dropped_by_manage: bool,
    /// The pinned image passed admission on this Nest at least once.
    #[serde(default)]
    pub image_verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Seat {
    pub mac: String,
    pub label: String,
    pub attempt_id: Option<Uuid>,
    /// An attempt was moved away from this PC.
    pub retired: bool,
    pub joins: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attempt {
    pub id: Uuid,
    pub accessibility: Option<Value>,
    pub generation: u32,
    pub seat_mac: String,
    pub extension_minutes: u32,
    /// The admitted seat session that may write; None until staff admit one.
    pub writer_session: Option<String>,
    /// After a move or readmission the new writer waits until the old one
    /// has certainly stopped (its last confirmation + 60 s, see `handover_after`).
    pub editable_after: Option<DateTime<Utc>>,
    pub checkpoint: Option<Saved>,
    pub previous: Option<Saved>,
    #[serde(rename = "final")]
    pub final_: Option<Final>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Saved {
    pub sequence: u64,
    pub saved_at: DateTime<Utc>,
    pub digest: String,
    pub blob: Option<String>,
    pub file_count: u32,
    pub bytes: u64,
    pub generation: u32,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FinalSource {
    Seat,
    /// Staff chose the last acknowledged save for a seat that could not hand in.
    StaffRecovered,
    /// Staff recorded that there is no work.
    StaffEmpty,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Final {
    pub submission_id: Uuid,
    pub saved: Saved,
    pub source: FinalSource,
    pub received_at: Option<DateTime<Utc>>,
    /// Manage's last refusal, shown to staff and IT.
    pub problem: Option<String>,
    /// Refused as invalid: no automatic retries until IT asks for one. The
    /// sitting still waits for Manage's receipt before it is archived.
    pub parked: bool,
    pub tries: u32,
    pub next_try_at: Option<DateTime<Utc>>,
}

impl Final {
    fn new(saved: Saved, source: FinalSource) -> Self {
        Self {
            submission_id: Uuid::new_v4(),
            saved,
            source,
            received_at: None,
            problem: None,
            parked: false,
            tries: 0,
            next_try_at: None,
        }
    }
}

/// Waits between refused uploads: 1, 2, 4 ... minutes, at most half an hour
/// (a recovery window Manage opens is used within that time).
fn retry_delay(tries: u32) -> Duration {
    Duration::minutes(1_i64 << tries.saturating_sub(1).min(5)).min(Duration::minutes(30))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Boot {
    pub session_id: String,
    /// Kept only until the boot context is redeemed.
    pub token: Option<String>,
    pub token_sha256: String,
    pub mac: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeatSession {
    pub id: String,
    pub token_sha256: String,
    pub mac: String,
    /// The address it joined from, so staff can tell a stray device apart.
    pub peer: Option<String>,
    pub created_at: DateTime<Utc>,
    pub admitted_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id: String,
    pub kind: String,
    pub at: DateTime<Utc>,
    pub by: String,
    pub summary: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Prepared,
    Waiting,
    Running,
    Collecting,
    Complete,
    Released,
    Cancelled,
}

impl Phase {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Collecting => "collecting",
            Self::Complete => "complete",
            Self::Released => "released",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn terminal(self) -> bool {
        matches!(self, Self::Released | Self::Cancelled)
    }
}

/// Why a seat or staff request was refused; `code` is the wire error code.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Unauthorized,
    Forbidden(&'static str),
    NotFound,
    Conflict(&'static str),
    Invalid(&'static str),
}

pub type Outcome<T> = Result<T, Refusal>;

pub fn random_token(bytes: usize) -> String {
    let mut raw = vec![0_u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

impl Journal {
    pub fn new() -> Self {
        Self {
            schema: JOURNAL_SCHEMA.to_string(),
            ..Self::default()
        }
    }

    /// A journal read from disk: none yet is a new one; another schema is
    /// refused rather than guessed at.
    pub fn loaded(self) -> anyhow::Result<Self> {
        match self.schema.as_str() {
            "" if self.active.is_none() && self.archived.is_empty() => Ok(Self::new()),
            JOURNAL_SCHEMA => Ok(self),
            other => anyhow::bail!("the Live journal has an unknown schema {other:?}"),
        }
    }

    /// The Nest's time for decisions: never earlier than any time it already
    /// acted on, so a clock set back cannot reopen or lengthen a sitting.
    /// Microseconds only: Manage compares stored times exactly.
    pub fn clock(&mut self, wall: DateTime<Utc>) -> DateTime<Utc> {
        let wall = wall.trunc_subsecs(6);
        let now = self.time_floor.map_or(wall, |floor| floor.max(wall));
        self.time_floor = Some(now);
        now
    }

    /// Whether the wall clock is far behind what the journal saw.
    pub fn clock_behind(&self, wall: DateTime<Utc>) -> bool {
        self.time_floor
            .is_some_and(|floor| floor - wall > Duration::minutes(2))
    }

    /// Holds `plan` when the slot is free and it was never archived here.
    pub fn accept(&mut self, plan: Plan, now: DateTime<Utc>) -> bool {
        if self.active.is_some()
            || self
                .archived
                .iter()
                .any(|archived| archived.sitting_id == plan.sitting_id)
        {
            return false;
        }
        let seats = plan
            .seats
            .iter()
            .map(|seat| Seat {
                mac: seat.mac.clone(),
                label: seat.label.clone(),
                attempt_id: seat.attempt_id,
                retired: false,
                joins: 0,
            })
            .collect();
        let attempts = plan
            .seats
            .iter()
            .filter_map(|seat| {
                Some(Attempt {
                    id: seat.attempt_id?,
                    accessibility: seat.accessibility.clone(),
                    generation: 1,
                    seat_mac: seat.mac.clone(),
                    extension_minutes: 0,
                    writer_session: None,
                    editable_after: None,
                    checkpoint: None,
                    previous: None,
                    final_: None,
                })
            })
            .collect();
        self.active = Some(Sitting {
            plan_sha256: plan.digest(),
            plan,
            accepted_at: now,
            ended_at: None,
            cancelled_at: None,
            released_at: None,
            seats,
            attempts,
            boots: Vec::new(),
            sessions: Vec::new(),
            actions: Vec::new(),
            terminal_reported: false,
            dropped_by_manage: false,
            image_verified: false,
        });
        true
    }

    /// Whether the active sitting is finished on both sides and can leave
    /// the slot: released with Manage's receipt for every final, or
    /// cancelled; reported so, and no longer handed out by Manage.
    pub fn ready_to_archive(&self, now: DateTime<Utc>) -> bool {
        self.active.as_ref().is_some_and(|sitting| {
            sitting.phase(now).terminal()
                && sitting.terminal_reported
                && sitting.dropped_by_manage
                && sitting.attempts.iter().all(|attempt| {
                    attempt
                        .final_
                        .as_ref()
                        .map_or(sitting.cancelled_at.is_some(), |f| f.received_at.is_some())
                })
        })
    }

    /// Moves the active sitting out of the slot. Returns it for the archive.
    pub fn archive(&mut self, now: DateTime<Utc>, retention_days: u32) -> Option<Sitting> {
        if !self.ready_to_archive(now) {
            return None;
        }
        self.finish_archive(now, retention_days, false)
    }

    /// The caller verified a permanent closure from Manage. Keep every
    /// checkpoint and final for the normal retention period, without
    /// manufacturing a receipt or waiting for one that can never arrive.
    pub fn archive_lost(&mut self, now: DateTime<Utc>, retention_days: u32) -> Option<Sitting> {
        self.finish_archive(now, retention_days, true)
    }

    fn finish_archive(
        &mut self,
        now: DateTime<Utc>,
        retention_days: u32,
        lost: bool,
    ) -> Option<Sitting> {
        let sitting = self.active.take()?;
        let missing = lost.then(|| {
            sitting
                .attempts
                .iter()
                .filter(|a| a.final_.as_ref().is_none_or(|f| f.received_at.is_none()))
                .filter_map(|a| sitting.seat(&a.seat_mac).map(|s| s.label.clone()))
                .collect()
        });
        let until = now + Duration::days(i64::from(retention_days));
        self.farewells.retain(|farewell| farewell.until > now);
        self.farewells.extend(sitting.farewells(until));
        self.returns.retain(|route| route.until > now);
        for seat in &sitting.seats {
            self.returns.retain(|route| route.mac != seat.mac);
            self.returns.push(ReturnRoute {
                mac: seat.mac.clone(),
                // A restart can still be in flight. Normal installs should
                // resume after the booking's 15-minute changeover period.
                until: now + Duration::minutes(15),
            });
        }
        self.archived.push(Archived {
            sitting_id: sitting.plan.sitting_id,
            name: sitting.plan.name.clone(),
            archived_at: now,
            lost: missing,
            purge_after: Some(until),
        });
        Some(sitting)
    }

    /// Archived sittings whose copies may go now.
    pub fn due_for_purge(&self, now: DateTime<Utc>) -> Vec<Uuid> {
        self.archived
            .iter()
            .filter(|a| a.purge_after.is_some_and(|after| after <= now))
            .map(|a| a.sitting_id)
            .collect()
    }

    pub fn forget_archived(&mut self, sitting_id: Uuid) {
        if let Some(archived) = self
            .archived
            .iter_mut()
            .find(|a| a.sitting_id == sitting_id)
        {
            // Keep the ID so Manage cannot hand the same sitting out again.
            archived.purge_after = None;
            archived.lost = None;
        }
    }

    /// The released answer for a seat session of an archived sitting.
    pub fn farewell_state(&self, token: &str, now: DateTime<Utc>) -> Option<SeatStateResponse> {
        let farewell = self.farewell(token, now)?;
        Some(SeatStateResponse {
            sitting_id: farewell.sitting_id,
            attempt_id: farewell.attempt_id,
            generation: farewell.generation,
            phase: "released",
            starts_at: farewell.starts_at,
            ends_at: farewell.ends_at,
            now,
            policy: None,
            accessibility: None,
            saved_at: farewell.final_saved_at,
            sequence: farewell.final_sequence.unwrap_or(0),
            name: farewell.name.clone(),
            label: farewell.label.clone(),
        })
    }

    /// A late retry of an acknowledged final after archiving gets its receipt.
    pub fn farewell_save(
        &self,
        token: &str,
        request: &SaveMeta,
        now: DateTime<Utc>,
    ) -> Option<Outcome<SaveResponse>> {
        let farewell = self.farewell(token, now)?;
        let same = request.is_final
            && Some(request.attempt_id) == farewell.attempt_id
            && request.generation == farewell.generation
            && Some(request.sequence) == farewell.final_sequence
            && farewell.final_digest.as_deref() == Some(request.digest.sha256.as_str());
        Some(match (same, farewell.final_saved_at) {
            (true, Some(saved_at)) => Ok(SaveResponse {
                sequence: request.sequence,
                saved_at,
                is_final: true,
            }),
            _ => Err(Refusal::Conflict("not_running")),
        })
    }

    fn farewell(&self, token: &str, now: DateTime<Utc>) -> Option<&Farewell> {
        let digest = sha256_hex(token);
        self.farewells
            .iter()
            .find(|f| f.token_sha256 == digest && f.until > now)
    }

    /// Whether `mac` must start Windows: a PC of a finished sitting.
    pub fn returns_to_windows(&self, mac: &str, now: DateTime<Utc>) -> bool {
        self.returns
            .iter()
            .any(|route| route.mac == mac && route.until > now)
    }

    pub fn staff_session(&self, token: &str, now: DateTime<Utc>) -> Option<&StaffSession> {
        let digest = sha256_hex(token);
        self.staff_sessions
            .iter()
            .find(|s| s.token_sha256 == digest && s.expires_at > now)
    }

    /// A new staff session for `name`; returns its token.
    pub fn open_staff_session(&mut self, name: &str, now: DateTime<Utc>) -> String {
        let token = random_token(32);
        let expires_at =
            self.active
                .as_ref()
                .map_or(now + Duration::hours(STAFF_SESSION_HOURS), |sitting| {
                    (sitting.plan.ends_at + Duration::hours(STAFF_SESSION_HOURS))
                        .max(now + Duration::hours(STAFF_SESSION_HOURS))
                });
        self.staff_sessions.retain(|s| s.expires_at > now);
        self.staff_sessions.push(StaffSession {
            id: random_token(9),
            token_sha256: sha256_hex(&token),
            name: name.to_string(),
            created_at: now,
            expires_at,
        });
        token
    }

    pub fn close_staff_session(&mut self, token: &str) {
        let digest = sha256_hex(token);
        self.staff_sessions.retain(|s| s.token_sha256 != digest);
    }
}

impl Sitting {
    pub fn sitting_id(&self) -> Uuid {
        self.plan.sitting_id
    }

    /// The assigned end of `attempt`: the plan's end plus audited
    /// extensions. "End now" does not change it; it ends the phase.
    pub fn deadline(&self, attempt: &Attempt) -> DateTime<Utc> {
        (self.plan.ends_at + Duration::minutes(i64::from(attempt.extension_minutes)))
            .min(self.plan.starts_at + Duration::minutes(MAX_MINUTES_AFTER_START))
    }

    /// When `attempt` stops: its deadline, or End now if earlier.
    fn attempt_end(&self, attempt: &Attempt) -> DateTime<Utc> {
        let deadline = self.deadline(attempt);
        self.ended_at.map_or(deadline, |ended| ended.min(deadline))
    }

    fn attempt_over(&self, attempt: &Attempt, now: DateTime<Utc>) -> bool {
        now >= self.attempt_end(attempt)
    }

    pub fn phase(&self, now: DateTime<Utc>) -> Phase {
        if self.cancelled_at.is_some() {
            return Phase::Cancelled;
        }
        if self.released_at.is_some() {
            return Phase::Released;
        }
        if now < self.plan.prepare_at {
            return Phase::Prepared;
        }
        if now < self.plan.starts_at {
            return Phase::Waiting;
        }
        if self.attempts.iter().all(|a| a.final_.is_some()) {
            return Phase::Complete;
        }
        if self
            .attempts
            .iter()
            .any(|a| a.final_.is_none() && !self.attempt_over(a, now))
        {
            return Phase::Running;
        }
        Phase::Collecting
    }

    /// Whether PCs of this sitting start Live now (else they start Windows).
    pub fn boots_live(&self, now: DateTime<Utc>) -> bool {
        !matches!(
            self.phase(now),
            Phase::Prepared | Phase::Released | Phase::Cancelled
        )
    }

    pub fn seat(&self, mac: &str) -> Option<&Seat> {
        self.seats.iter().find(|seat| seat.mac == mac)
    }

    fn seat_index(&self, mac: &str) -> Option<usize> {
        self.seats.iter().position(|seat| seat.mac == mac)
    }

    pub fn attempt(&self, id: Uuid) -> Option<&Attempt> {
        self.attempts.iter().find(|a| a.id == id)
    }

    fn attempt_index(&self, id: Uuid) -> Option<usize> {
        self.attempts.iter().position(|a| a.id == id)
    }

    /// Never pick the most recent of several boots. Staff must select
    /// exactly which waiting session belongs to the PC in front of them.
    fn single_pending(&self, mac: &str) -> Outcome<&SeatSession> {
        let mut pending = self
            .sessions
            .iter()
            .filter(|s| s.mac == mac && s.revoked_at.is_none() && s.admitted_at.is_none());
        let first = pending.next().ok_or(Refusal::Conflict("not_joined"))?;
        if pending.next().is_some() {
            return Err(Refusal::Conflict("multiple_boots"));
        }
        Ok(first)
    }

    fn admitted_session(&self, mac: &str) -> Option<&SeatSession> {
        self.sessions
            .iter()
            .find(|s| s.mac == mac && s.revoked_at.is_none() && s.admitted_at.is_some())
    }

    /// Answers for the unrevoked sessions when this sitting is archived.
    fn farewells(&self, until: DateTime<Utc>) -> Vec<Farewell> {
        self.sessions
            .iter()
            .filter(|session| session.revoked_at.is_none())
            .map(|session| {
                let attempt = self.writing(session);
                let final_ = attempt.and_then(|a| a.final_.as_ref());
                Farewell {
                    token_sha256: session.token_sha256.clone(),
                    until,
                    sitting_id: self.sitting_id(),
                    attempt_id: attempt.map(|a| a.id),
                    generation: attempt.map_or(0, |a| a.generation),
                    starts_at: self.plan.starts_at,
                    ends_at: attempt.map_or(self.plan.ends_at, |a| self.deadline(a)),
                    name: self.plan.name.clone(),
                    label: self
                        .seat(&session.mac)
                        .map(|seat| seat.label.clone())
                        .unwrap_or_default(),
                    final_sequence: final_.map(|f| f.saved.sequence),
                    final_digest: final_.map(|f| f.saved.digest.clone()),
                    final_saved_at: final_.map(|f| f.saved.saved_at),
                }
            })
            .collect()
    }

    // ---- boot ------------------------------------------------------------

    /// A one-use boot token for `mac`; returns (session ID, token).
    pub fn issue_boot(&mut self, mac: &str, now: DateTime<Utc>) -> Option<(String, String)> {
        self.seat(mac)?;
        self.boots
            .retain(|boot| boot.expires_at > now - Duration::hours(24));
        for boot in &mut self.boots {
            if boot.expires_at <= now {
                boot.token = None;
            }
        }
        let open: Vec<usize> = self
            .boots
            .iter()
            .enumerate()
            .filter(|(_, b)| b.mac == mac && b.used_at.is_none() && b.expires_at > now)
            .map(|(i, _)| i)
            .collect();
        if open.len() >= MAX_OPEN_BOOTS_PER_MAC {
            let oldest = open[0];
            self.boots[oldest].token = None;
            self.boots[oldest].expires_at = now;
        }
        let session_id = random_token(16);
        let token = random_token(32);
        self.boots.push(Boot {
            session_id: session_id.clone(),
            token_sha256: sha256_hex(&token),
            token: Some(token.clone()),
            mac: mac.to_string(),
            issued_at: now,
            expires_at: now + Duration::minutes(BOOT_TOKEN_MINUTES),
            used_at: None,
        });
        Some((session_id, token))
    }

    /// The (MAC, token) of an unredeemed boot context.
    pub fn boot_context(&self, session_id: &str, now: DateTime<Utc>) -> Option<(String, String)> {
        self.boots
            .iter()
            .find(|b| b.session_id == session_id && b.used_at.is_none() && b.expires_at > now)
            .and_then(|b| Some((b.mac.clone(), b.token.clone()?)))
    }

    /// Redeems a boot token: a new seat session that staff must admit. Any
    /// older session of the PC stops working.
    pub fn join(
        &mut self,
        boot_token: &str,
        mac: &str,
        peer: Option<String>,
        now: DateTime<Utc>,
    ) -> Outcome<String> {
        let digest = sha256_hex(boot_token);
        let index = self
            .boots
            .iter()
            .position(|b| {
                b.token_sha256 == digest
                    && b.used_at.is_none()
                    && b.expires_at > now
                    && b.mac == mac
            })
            .ok_or(Refusal::Unauthorized)?;
        if !self.boots_live(now) {
            return Err(Refusal::Forbidden("not_live"));
        }
        let seat = self.seat_index(mac).ok_or(Refusal::Unauthorized)?;
        self.boots[index].used_at = Some(now);
        self.boots[index].token = None;
        // A join never disturbs an admitted session: anyone on the LAN can
        // ask for a MAC's boot context. Staff admit one, which retires the
        // rest; unadmitted extras beyond a few go first.
        let pending: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| s.mac == mac && s.revoked_at.is_none() && s.admitted_at.is_none())
            .map(|(i, _)| i)
            .collect();
        if pending.len() >= MAX_OPEN_BOOTS_PER_MAC {
            self.sessions[pending[0]].revoked_at = Some(now);
        }
        self.seats[seat].joins += 1;
        let token = random_token(32);
        self.sessions.push(SeatSession {
            id: random_token(12),
            token_sha256: sha256_hex(&token),
            mac: mac.to_string(),
            peer,
            created_at: now,
            admitted_at: None,
            revoked_at: None,
        });
        Ok(token)
    }

    pub fn seat_session(&self, token: &str) -> Outcome<&SeatSession> {
        let digest = sha256_hex(token);
        self.sessions
            .iter()
            .find(|s| s.token_sha256 == digest && s.revoked_at.is_none())
            .ok_or(Refusal::Unauthorized)
    }

    /// The attempt `session` writes, if staff admitted it as the writer.
    fn writing(&self, session: &SeatSession) -> Option<&Attempt> {
        let seat = self.seat(&session.mac)?;
        let attempt = self.attempt(seat.attempt_id?)?;
        (session.admitted_at.is_some() && attempt.writer_session.as_deref() == Some(&session.id))
            .then_some(attempt)
    }

    /// What one seat sees (`/seat/state`). Candidate data only for the
    /// session staff admitted as the attempt's writer.
    pub fn seat_state(&self, session_id: &str, now: DateTime<Utc>) -> Outcome<SeatStateResponse> {
        let session = self
            .sessions
            .iter()
            .find(|s| s.id == session_id && s.revoked_at.is_none())
            .ok_or(Refusal::Unauthorized)?;
        let label = self
            .seat(&session.mac)
            .map(|seat| seat.label.clone())
            .unwrap_or_default();
        let attempt = self.writing(session);
        let phase = match (attempt, self.phase(now)) {
            (_, Phase::Released | Phase::Cancelled) => "released",
            (None, _) => "waiting",
            (Some(a), _) if a.final_.is_some() => "complete",
            (Some(_), Phase::Prepared | Phase::Waiting) => "waiting",
            (Some(a), _) if a.editable_after.is_some_and(|after| after > now) => "waiting",
            (Some(a), _) if self.attempt_over(a, now) => "collecting",
            (Some(_), _) => "running",
        };
        let latest = attempt.and_then(latest_saved);
        Ok(SeatStateResponse {
            sitting_id: self.sitting_id(),
            attempt_id: attempt.map(|a| a.id),
            generation: attempt.map_or(0, |a| a.generation),
            phase,
            starts_at: self.plan.starts_at,
            ends_at: attempt.map_or(self.plan.ends_at, |a| self.deadline(a)),
            now,
            policy: (attempt.is_some() && matches!(phase, "running" | "collecting" | "complete"))
                .then(|| self.plan.policy.clone()),
            accessibility: attempt.and_then(|a| a.accessibility.clone()),
            saved_at: latest.map(|s| s.saved_at),
            sequence: latest.map_or(0, |s| s.sequence),
            name: self.plan.name.clone(),
            label,
        })
    }

    /// Checks a restore and returns the copy to send: (sequence, saved).
    pub fn restore(
        &self,
        session_id: &str,
        attempt_id: Uuid,
        generation: u32,
    ) -> Outcome<Option<Saved>> {
        let attempt = self.writer_attempt(session_id, attempt_id, generation)?;
        Ok(latest_saved(attempt).cloned())
    }

    fn writer_attempt(
        &self,
        session_id: &str,
        attempt_id: Uuid,
        generation: u32,
    ) -> Outcome<&Attempt> {
        let session = self
            .sessions
            .iter()
            .find(|s| s.id == session_id && s.revoked_at.is_none())
            .ok_or(Refusal::Unauthorized)?;
        match self.writing(session) {
            Some(attempt) if attempt.id == attempt_id && attempt.generation == generation => {
                Ok(attempt)
            }
            _ => Err(Refusal::Conflict("stale_generation")),
        }
    }

    /// Decides a save before its copy is written: `Ok(Some(receipt))` for a
    /// retry already acknowledged, `Ok(None)` to write and then `commit_save`.
    pub fn check_save(
        &self,
        session_id: &str,
        request: &SaveMeta,
        now: DateTime<Utc>,
    ) -> Outcome<Option<SaveResponse>> {
        if request.sequence == 0 {
            return Err(Refusal::Invalid("live_invalid"));
        }
        let attempt = self.writer_attempt(session_id, request.attempt_id, request.generation)?;
        if let Some(final_) = &attempt.final_ {
            return if request.is_final
                && final_.saved.sequence == request.sequence
                && final_.saved.digest == request.digest.sha256
            {
                Ok(Some(receipt(&final_.saved, true)))
            } else {
                Err(Refusal::Conflict("final_exists"))
            };
        }
        // A retry of an acknowledged checkpoint always gets its receipt.
        if let Some(checkpoint) = &attempt.checkpoint {
            if request.sequence < checkpoint.sequence {
                return Err(Refusal::Conflict("stale_sequence"));
            }
            if request.sequence == checkpoint.sequence {
                if checkpoint.digest != request.digest.sha256 {
                    return Err(Refusal::Conflict("sequence_conflict"));
                }
                if !request.is_final {
                    return Ok(Some(receipt(checkpoint, false)));
                }
            }
        }
        match self.phase(now) {
            Phase::Running | Phase::Collecting => {}
            Phase::Released | Phase::Cancelled | Phase::Complete => {
                return Err(Refusal::Conflict("not_running"));
            }
            Phase::Prepared | Phase::Waiting => return Err(Refusal::Conflict("not_running")),
        }
        if attempt.editable_after.is_some_and(|after| after > now) {
            return Err(Refusal::Conflict("not_running"));
        }
        let late = now >= self.attempt_end(attempt) + Duration::seconds(LATE_SAVE_SECONDS);
        if !request.is_final && late {
            return Err(Refusal::Conflict("collecting"));
        }
        Ok(None)
    }

    /// Records an acknowledged save whose copy `blob` is durable (None: the
    /// same content as the current checkpoint, made final).
    pub fn commit_save(
        &mut self,
        session_id: &str,
        request: &SaveMeta,
        blob: Option<String>,
        now: DateTime<Utc>,
    ) -> Outcome<SaveResponse> {
        if let Some(done) = self.check_save(session_id, request, now)? {
            return Ok(done);
        }
        let index = self
            .attempt_index(request.attempt_id)
            .ok_or(Refusal::NotFound)?;
        let attempt = &mut self.attempts[index];
        let reuse = attempt
            .checkpoint
            .as_ref()
            .filter(|c| c.sequence == request.sequence)
            .and_then(|c| c.blob.clone());
        let saved = Saved {
            sequence: request.sequence,
            saved_at: now,
            digest: request.digest.sha256.clone(),
            blob: blob.or(reuse),
            file_count: request.digest.file_count,
            bytes: request.digest.bytes,
            generation: attempt.generation,
        };
        if request.is_final {
            attempt.final_ = Some(Final::new(saved.clone(), FinalSource::Seat));
        } else {
            attempt.previous = attempt.checkpoint.replace(saved.clone());
        }
        Ok(receipt(&saved, request.is_final))
    }

    /// Copies the journal still names for `attempt` (the rest may go).
    pub fn referenced_blobs(&self) -> Vec<String> {
        self.attempts
            .iter()
            .flat_map(|a| {
                [
                    a.checkpoint.as_ref(),
                    a.previous.as_ref(),
                    a.final_.as_ref().map(|f| &f.saved),
                ]
            })
            .flatten()
            .filter_map(|saved| saved.blob.clone())
            .collect()
    }

    // ---- staff -----------------------------------------------------------

    /// Applies one staff action once: a retry with the same ID is a no-op.
    pub fn staff_action(
        &mut self,
        action: &StaffAction,
        by: &str,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Outcome<bool> {
        if let Some(done) = self.actions.iter().find(|a| a.id == action.id) {
            return if done.kind == action.kind.name() {
                Ok(false)
            } else {
                Err(Refusal::Conflict("action_reused"))
            };
        }
        let summary = self.apply(&action.kind, contacts, now)?;
        self.actions.push(ActionRecord {
            id: action.id.clone(),
            kind: action.kind.name().to_string(),
            at: now,
            by: by.to_string(),
            summary,
        });
        if self.actions.len() > MAX_ACTIONS {
            self.actions.remove(0);
        }
        Ok(true)
    }

    fn apply(
        &mut self,
        kind: &StaffActionKind,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Outcome<String> {
        let phase = self.phase(now);
        let open = !matches!(phase, Phase::Released | Phase::Cancelled | Phase::Complete);
        match kind {
            StaffActionKind::Admit {
                mac,
                session,
                pc_off,
            } => {
                if !open && phase != Phase::Complete {
                    return Err(Refusal::Conflict("closed"));
                }
                let label = self.admit(mac, session.as_deref(), *pc_off, contacts, now)?;
                Ok(format!("admitted {label}"))
            }
            StaffActionKind::AdmitAll => {
                if !open {
                    return Err(Refusal::Conflict("closed"));
                }
                // First admissions only: taking over a seat that already has
                // an admitted PC is a decision per seat.
                let waiting: Vec<String> = self
                    .seats
                    .iter()
                    .filter(|seat| {
                        self.admitted_session(&seat.mac).is_none()
                            && self.single_pending(&seat.mac).is_ok()
                    })
                    .map(|seat| seat.mac.clone())
                    .collect();
                if waiting.is_empty() {
                    return Err(Refusal::Conflict("nothing_waiting"));
                }
                let mut labels = Vec::new();
                for mac in waiting {
                    labels.push(self.admit(&mac, None, false, contacts, now)?);
                }
                Ok(format!("admitted {}", labels.join(", ")))
            }
            StaffActionKind::Move {
                attempt_id,
                to_mac,
                pc_off,
            } => {
                if !open {
                    return Err(Refusal::Conflict("closed"));
                }
                self.move_attempt(*attempt_id, to_mac, *pc_off, contacts, now)
            }
            StaffActionKind::Extend {
                attempt_id,
                minutes,
            } => {
                if !open || self.ended_at.is_some() {
                    return Err(Refusal::Conflict("closed"));
                }
                if !(1..=MAX_EXTENSION_MINUTES).contains(minutes) {
                    return Err(Refusal::Invalid("live_invalid"));
                }
                let index = self.attempt_index(*attempt_id).ok_or(Refusal::NotFound)?;
                let attempt = &self.attempts[index];
                if attempt.final_.is_some() {
                    return Err(Refusal::Conflict("final_exists"));
                }
                let total = attempt.extension_minutes + minutes;
                let end = self.plan.ends_at + Duration::minutes(i64::from(total));
                if end > self.plan.starts_at + Duration::minutes(MAX_MINUTES_AFTER_START) {
                    return Err(Refusal::Conflict("extension_too_long"));
                }
                self.attempts[index].extension_minutes = total;
                Ok(format!(
                    "extended {} by {minutes} min",
                    self.attempt_label(*attempt_id)
                ))
            }
            StaffActionKind::EndNow => {
                if phase != Phase::Running || self.ended_at.is_some() {
                    return Err(Refusal::Conflict("not_running"));
                }
                self.ended_at = Some(now);
                Ok("ended the sitting".into())
            }
            StaffActionKind::FinalizeWithoutSeat { attempt_id } => {
                let index = self.attempt_index(*attempt_id).ok_or(Refusal::NotFound)?;
                let attempt = &self.attempts[index];
                if !matches!(phase, Phase::Collecting | Phase::Running)
                    || !self.attempt_over(attempt, now)
                {
                    return Err(Refusal::Conflict("not_collecting"));
                }
                if attempt.final_.is_some() {
                    return Err(Refusal::Conflict("final_exists"));
                }
                let (saved, source) = match &attempt.checkpoint {
                    Some(checkpoint) => (checkpoint.clone(), FinalSource::StaffRecovered),
                    None => {
                        let empty = ContentDigest::empty();
                        (
                            Saved {
                                sequence: 1,
                                saved_at: now,
                                digest: empty.sha256,
                                blob: None,
                                file_count: 0,
                                bytes: 0,
                                generation: attempt.generation,
                            },
                            FinalSource::StaffEmpty,
                        )
                    }
                };
                let label = self.attempt_label(*attempt_id);
                let what = if source == FinalSource::StaffEmpty {
                    "recorded no work"
                } else {
                    "used the last save as final"
                };
                self.attempts[index].final_ = Some(Final::new(saved, source));
                Ok(format!("{what} for {label}"))
            }
            StaffActionKind::Cancel => {
                if !matches!(phase, Phase::Prepared | Phase::Waiting)
                    || self
                        .attempts
                        .iter()
                        .any(|a| a.checkpoint.is_some() || a.final_.is_some())
                {
                    return Err(Refusal::Conflict("cannot_cancel"));
                }
                self.cancelled_at = Some(now);
                Ok("cancelled before the start".into())
            }
            StaffActionKind::RetryUploads => match self.retry_finals() {
                0 => Err(Refusal::Conflict("nothing_to_send")),
                count => Ok(format!("asked to send {count} final(s) again")),
            },
            StaffActionKind::Release => {
                if phase != Phase::Complete {
                    return Err(Refusal::Conflict("finals_missing"));
                }
                self.released_at = Some(now);
                Ok("released the PCs to Windows".into())
            }
        }
    }

    fn attempt_label(&self, attempt_id: Uuid) -> String {
        self.attempt(attempt_id)
            .and_then(|a| self.seat(&a.seat_mac))
            .map(|seat| seat.label.clone())
            .unwrap_or_else(|| attempt_id.to_string())
    }

    /// When a new writer may start after `old` stops. The old PC edits
    /// only within 60 s of a confirming answer, and no answer after the
    /// change confirms it: 75 s after its last request is safe. Without a
    /// known last request (the Nest restarted) count from now; only staff
    /// saying the PC is off skips the wait.
    fn handover_after(
        old: Option<&str>,
        pc_off: bool,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if pc_off {
            return None;
        }
        let last = contacts.get(old?).copied().unwrap_or(now).min(now);
        let after = last + Duration::seconds(HANDOVER_SECONDS);
        (after > now).then_some(after)
    }

    /// Staff admit one session of `mac` (the sole waiting boot if unnamed); every
    /// other session of that PC stops working.
    fn admit(
        &mut self,
        mac: &str,
        session: Option<&str>,
        pc_off: bool,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Outcome<String> {
        let seat_index = self.seat_index(mac).ok_or(Refusal::NotFound)?;
        let session_id = match session {
            Some(id) => self
                .sessions
                .iter()
                .find(|s| s.id == id && s.mac == mac && s.revoked_at.is_none())
                .map(|s| s.id.clone())
                .ok_or(Refusal::Conflict("session_gone"))?,
            None => self.single_pending(mac)?.id.clone(),
        };
        // An old writer can still poll for release but cannot see a second
        // student's work. Only a fresh boot can turn this PC into a spare.
        if self.seats[seat_index].retired {
            if self
                .admitted_session(mac)
                .is_some_and(|s| s.id == session_id)
            {
                return Err(Refusal::Conflict("seat_retired"));
            }
            self.seats[seat_index].retired = false;
        }
        self.take_seat(mac, &session_id, now);
        if let Some(attempt_id) = self.seats[seat_index].attempt_id {
            let index = self.attempt_index(attempt_id).ok_or(Refusal::NotFound)?;
            let attempt = &mut self.attempts[index];
            if attempt.writer_session.as_deref() != Some(&session_id) {
                let old = attempt.writer_session.replace(session_id);
                if old.is_some() && attempt.final_.is_none() {
                    attempt.generation += 1;
                    let after = Self::handover_after(old.as_deref(), pc_off, contacts, now);
                    attempt.editable_after = later_wait(attempt.editable_after, after, now);
                }
            }
        }
        Ok(self.seats[seat_index].label.clone())
    }

    /// Admits `session_id` on `mac` and revokes the PC's other sessions.
    fn take_seat(&mut self, mac: &str, session_id: &str, now: DateTime<Utc>) {
        for session in self.sessions.iter_mut().filter(|s| s.mac == mac) {
            if session.id == session_id {
                session.admitted_at.get_or_insert(now);
            } else if session.revoked_at.is_none() {
                session.revoked_at = Some(now);
            }
        }
    }

    fn move_attempt(
        &mut self,
        attempt_id: Uuid,
        to_mac: &str,
        pc_off: bool,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Outcome<String> {
        let index = self.attempt_index(attempt_id).ok_or(Refusal::NotFound)?;
        if self.attempts[index].final_.is_some() {
            return Err(Refusal::Conflict("final_exists"));
        }
        let from = self.attempts[index].seat_mac.clone();
        let to = self.seat_index(to_mac).ok_or(Refusal::NotFound)?;
        if from == to_mac || self.seats[to].attempt_id.is_some() {
            return Err(Refusal::Conflict("seat_taken"));
        }
        if self.seats[to].retired {
            return Err(Refusal::Conflict("seat_retired"));
        }
        let from_index = self.seat_index(&from).ok_or(Refusal::NotFound)?;
        self.seats[from_index].attempt_id = None;
        self.seats[from_index].retired = true;
        self.seats[to].attempt_id = Some(attempt_id);
        self.seats[to].retired = false;
        // A move chooses the PC, never a pending boot. A new boot of the
        // spare must be admitted separately, even if it joined more recently.
        let new_writer = self.admitted_session(to_mac).map(|s| s.id.clone());
        let attempt = &mut self.attempts[index];
        let old = std::mem::replace(&mut attempt.writer_session, new_writer);
        attempt.generation += 1;
        attempt.seat_mac = to_mac.to_string();
        let after = Self::handover_after(old.as_deref(), pc_off, contacts, now);
        attempt.editable_after = later_wait(attempt.editable_after, after, now);
        let from_label = self.seats[from_index].label.clone();
        let to_label = self.seats[to].label.clone();
        Ok(format!("moved the student from {from_label} to {to_label}"))
    }

    // ---- Manage ----------------------------------------------------------

    /// The full snapshot Manage expects: every plan PC once, every attempt
    /// once, on the PC that holds it now.
    pub fn report(
        &self,
        ready: bool,
        staff_url: Option<String>,
        image_id: Option<String>,
        contacts: &HashMap<String, DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Report {
        let phase = self.phase(now);
        let seats = self
            .seats
            .iter()
            .map(|seat| {
                let attempt = seat.attempt_id.and_then(|id| self.attempt(id));
                let writer = attempt.and_then(|a| a.writer_session.as_deref());
                let watched =
                    writer.or_else(|| self.admitted_session(&seat.mac).map(|s| s.id.as_str()));
                let online = watched
                    .and_then(|id| contacts.get(id))
                    .is_some_and(|last| now - *last <= Duration::seconds(ONLINE_SECONDS));
                let joined = seat.joins > 0;
                match attempt {
                    Some(attempt) => {
                        let latest = latest_saved(attempt);
                        let status = if attempt.final_.is_some() {
                            "final"
                        } else if watched.is_some() && !online {
                            "offline"
                        } else if attempt.checkpoint.is_some() {
                            "saved"
                        } else if phase == Phase::Running && writer.is_some() && online {
                            "running"
                        } else if online {
                            "ready"
                        } else {
                            "waiting"
                        };
                        ReportSeat {
                            mac: seat.mac.clone(),
                            attempt_id: Some(attempt.id),
                            generation: attempt.generation,
                            status,
                            saved_at: latest.map(|s| s.saved_at),
                            ends_at: Some(self.deadline(attempt)),
                        }
                    }
                    None => ReportSeat {
                        mac: seat.mac.clone(),
                        attempt_id: None,
                        generation: 0,
                        status: if seat.retired || (watched.is_some() && !online) {
                            "offline"
                        } else if online {
                            "ready"
                        } else if joined {
                            "waiting"
                        } else {
                            "spare"
                        },
                        saved_at: None,
                        ends_at: None,
                    },
                }
            })
            .collect();
        Report {
            version: 1,
            ready,
            staff_url,
            sitting_id: Some(self.sitting_id()),
            phase: phase.wire(),
            seats,
            image_id,
        }
    }

    /// Finals to send now, oldest first: not stored by Manage, not parked,
    /// and past their retry wait.
    pub fn undelivered(&self, now: DateTime<Utc>) -> Vec<&Attempt> {
        let mut pending: Vec<&Attempt> = self
            .attempts
            .iter()
            .filter(|a| {
                a.final_.as_ref().is_some_and(|f| {
                    f.received_at.is_none() && !f.parked && f.next_try_at.is_none_or(|at| at <= now)
                })
            })
            .collect();
        pending.sort_by_key(|a| a.final_.as_ref().map(|f| f.saved.saved_at));
        pending
    }

    pub fn record_delivery(&mut self, attempt_id: Uuid, submission_id: Uuid, now: DateTime<Utc>) {
        if let Some(final_) = self
            .final_mut(attempt_id)
            .filter(|f| f.submission_id == submission_id)
        {
            final_.received_at.get_or_insert(now);
            final_.problem = None;
            final_.parked = false;
            final_.next_try_at = None;
        }
    }

    /// Manage refused a final: retry later with a growing wait, or park it
    /// for IT when it can never be accepted as it is.
    pub fn record_refusal(
        &mut self,
        attempt_id: Uuid,
        reason: String,
        park: bool,
        now: DateTime<Utc>,
    ) {
        if let Some(final_) = self.final_mut(attempt_id) {
            final_.tries = final_.tries.saturating_add(1);
            final_.problem = Some(reason);
            final_.parked = park;
            final_.next_try_at = Some(now + retry_delay(final_.tries));
        }
    }

    /// IT asked to try every parked or waiting final again now.
    pub fn retry_finals(&mut self) -> usize {
        let mut count = 0;
        for final_ in self.attempts.iter_mut().filter_map(|a| a.final_.as_mut()) {
            if final_.received_at.is_none() {
                final_.parked = false;
                final_.next_try_at = None;
                count += 1;
            }
        }
        count
    }

    fn final_mut(&mut self, attempt_id: Uuid) -> Option<&mut Final> {
        self.attempts
            .iter_mut()
            .find(|a| a.id == attempt_id)
            .and_then(|a| a.final_.as_mut())
    }
}

/// A new hand-over never shortens a wait still running for an earlier writer
/// (`pc_off` speaks only for the PC being left now).
fn later_wait(
    earlier: Option<DateTime<Utc>>,
    after: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    earlier
        .filter(|at| *at > now)
        .into_iter()
        .chain(after)
        .max()
}

fn latest_saved(attempt: &Attempt) -> Option<&Saved> {
    attempt
        .final_
        .as_ref()
        .map(|f| &f.saved)
        .or(attempt.checkpoint.as_ref())
}

fn receipt(saved: &Saved, is_final: bool) -> SaveResponse {
    SaveResponse {
        sequence: saved.sequence,
        saved_at: saved.saved_at,
        is_final,
    }
}

/// What a save asks, once its files were checked.
#[derive(Clone, Debug)]
pub struct SaveMeta {
    pub attempt_id: Uuid,
    pub generation: u32,
    pub sequence: u64,
    pub is_final: bool,
    pub digest: ContentDigest,
}

#[derive(Clone, Debug, Deserialize)]
pub struct StaffAction {
    /// Chosen by the page; a retry sends the same one.
    pub id: String,
    #[serde(flatten)]
    pub kind: StaffActionKind,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StaffActionKind {
    Admit {
        mac: String,
        /// The session staff saw; the newest when absent.
        #[serde(default)]
        session: Option<String>,
        /// Staff confirm the PC that wrote before is off: no 75 s wait.
        #[serde(default)]
        pc_off: bool,
    },
    AdmitAll,
    Move {
        attempt_id: Uuid,
        to_mac: String,
        #[serde(default)]
        pc_off: bool,
    },
    Extend {
        attempt_id: Uuid,
        minutes: u32,
    },
    EndNow,
    FinalizeWithoutSeat {
        attempt_id: Uuid,
    },
    Cancel,
    Release,
    /// IT: send parked or waiting finals again now.
    RetryUploads,
}

impl StaffActionKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Admit { .. } => "admit",
            Self::AdmitAll => "admit_all",
            Self::Move { .. } => "move",
            Self::Extend { .. } => "extend",
            Self::EndNow => "end_now",
            Self::FinalizeWithoutSeat { .. } => "finalize_without_seat",
            Self::Cancel => "cancel",
            Self::Release => "release",
            Self::RetryUploads => "retry_uploads",
        }
    }
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
