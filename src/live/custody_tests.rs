use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use super::*;
use crate::live::wire::{
    Plan,
    tests::{ORG, file, plan_value},
    validate_files,
};

const A1: &str = "02:00:00:00:00:01";
const A2: &str = "02:00:00:00:00:02";
const A3: &str = "02:00:00:00:00:03";

fn att1() -> Uuid {
    Uuid::parse_str("44444444-4444-4444-8444-444444444441").unwrap()
}

fn att2() -> Uuid {
    Uuid::parse_str("44444444-4444-4444-8444-444444444442").unwrap()
}

/// A journal holding the fixture plan (A1, A2 candidates, A3 spare; one
/// hour from `start`, prepared 20 minutes before).
fn held() -> (Journal, DateTime<Utc>) {
    let plan = Plan::parse(plan_value(30), ORG).unwrap();
    let start = plan.starts_at;
    let mut journal = Journal::new();
    assert!(journal.accept(plan, start - Duration::minutes(30)));
    (journal, start)
}

fn sitting(journal: &mut Journal) -> &mut Sitting {
    journal.active.as_mut().unwrap()
}

/// Boots and joins `mac`; returns (session ID, session token).
fn join(sitting: &mut Sitting, mac: &str, now: DateTime<Utc>) -> (String, String) {
    let (_, boot) = sitting.issue_boot(mac, now).unwrap();
    let token = sitting.join(&boot, mac, None, now).unwrap();
    let id = sitting.seat_session(&token).unwrap().id.clone();
    (id, token)
}

fn act(
    sitting: &mut Sitting,
    kind: StaffActionKind,
    contacts: &HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Outcome<bool> {
    let action = StaffAction {
        id: Uuid::new_v4().to_string(),
        kind,
    };
    sitting.staff_action(&action, "staff", contacts, now)
}

fn admit(sitting: &mut Sitting, mac: &str, now: DateTime<Utc>) {
    let kind = StaffActionKind::Admit {
        mac: mac.into(),
        session: None,
        pc_off: false,
    };
    act(sitting, kind, &HashMap::new(), now).unwrap();
}

fn meta(attempt_id: Uuid, generation: u32, sequence: u64, is_final: bool, text: &[u8]) -> SaveMeta {
    SaveMeta {
        attempt_id,
        generation,
        sequence,
        is_final,
        digest: validate_files(&[file("Exam.odt", text)]).unwrap(),
    }
}

fn save(
    sitting: &mut Sitting,
    session: &str,
    request: &SaveMeta,
    now: DateTime<Utc>,
) -> Outcome<SaveResponse> {
    let blob = format!("{}-{}", request.sequence, request.is_final);
    sitting.commit_save(session, request, Some(blob), now)
}

#[test]
fn seats_see_candidate_data_only_after_admission() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let early = start - Duration::minutes(5);
    let (id, _) = join(s, A1, early);
    let state = s.seat_state(&id, early).unwrap();
    assert_eq!(
        (state.attempt_id, state.generation, state.phase),
        (None, 0, "waiting")
    );

    admit(s, A1, early);
    let state = s.seat_state(&id, early).unwrap();
    assert_eq!(
        (state.attempt_id, state.generation, state.phase),
        (Some(att1()), 1, "waiting")
    );
    assert!(state.policy.is_none());
    let running = s.seat_state(&id, start + Duration::minutes(1)).unwrap();
    assert_eq!(running.phase, "running");
    assert!(running.policy.is_some());

    // Anyone can ask for A1's boot context: a stray join waits for staff
    // and disturbs nothing; "admit all" never takes over a seat.
    let (stray, stray_token) = join(s, A1, start);
    assert_eq!(s.seat_state(&id, start).unwrap().generation, 1);
    assert_eq!(s.seat_state(&stray, start).unwrap().attempt_id, None);
    assert_eq!(
        act(s, StaffActionKind::AdmitAll, &HashMap::new(), start),
        Err(Refusal::Conflict("nothing_waiting"))
    );

    // Admitting it on purpose retires the old session and starts a new
    // generation after the hand-over wait.
    let contacts = HashMap::from([(id.clone(), start)]);
    let readmit = StaffActionKind::Admit {
        mac: A1.into(),
        session: None,
        pc_off: false,
    };
    act(s, readmit, &contacts, start + Duration::seconds(10)).unwrap();
    assert_eq!(s.seat_state(&id, start), Err(Refusal::Unauthorized));
    let session = s.seat_session(&stray_token).unwrap().id.clone();
    let waiting = s
        .seat_state(&session, start + Duration::seconds(74))
        .unwrap();
    assert_eq!((waiting.generation, waiting.phase), (2, "waiting"));
    let resumed = s
        .seat_state(&session, start + Duration::seconds(76))
        .unwrap();
    assert_eq!(resumed.phase, "running");
}

#[test]
fn readiness_requires_contact_from_the_admitted_boot_including_the_spare() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let early = start - Duration::minutes(5);
    for mac in [A1, A3] {
        let (id, _) = join(s, mac, early);
        let mut contacts = HashMap::from([(id, early)]);
        let status = |s: &Sitting, seen: &HashMap<String, DateTime<Utc>>, at| {
            s.report(false, None, None, seen, at)
                .seats
                .into_iter()
                .find(|seat| seat.mac == mac)
                .unwrap()
                .status
        };
        assert_eq!(status(s, &contacts, early), "waiting");
        admit(s, mac, early);
        assert_eq!(status(s, &contacts, early), "ready");
        let (other, _) = join(s, mac, start);
        contacts.insert(other, start);
        assert_eq!(status(s, &contacts, start), "offline");
    }
}

#[test]
fn moving_to_a_waiting_spare_does_not_admit_it() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (old, _) = join(s, A1, start);
    admit(s, A1, start);
    save(s, &old, &meta(att1(), 1, 1, false, b"work"), start).unwrap();
    let (spare, _) = join(s, A3, start);
    act(
        s,
        StaffActionKind::Move {
            attempt_id: att1(),
            to_mac: A3.into(),
            pc_off: true,
        },
        &HashMap::new(),
        start,
    )
    .unwrap();
    assert_eq!(s.seat_state(&spare, start).unwrap().attempt_id, None);
    assert!(s.restore(&spare, att1(), 2).is_err());
    admit(s, A3, start);
    assert_eq!(s.restore(&spare, att1(), 2).unwrap().unwrap().sequence, 1);
}

#[test]
fn a_moved_attempt_waits_for_the_old_writer() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (old, _) = join(s, A1, start);
    admit(s, A1, start);
    let (spare, _) = join(s, A3, start);
    admit(s, A3, start);
    let (pending, _) = join(s, A3, start);
    let t = start + Duration::minutes(5);
    let first = meta(att1(), 1, 1, false, b"draft");
    save(s, &old, &first, t).unwrap();

    let contacts = HashMap::from([(old.clone(), t)]);
    let to_spare = StaffActionKind::Move {
        attempt_id: att1(),
        to_mac: A3.into(),
        pc_off: false,
    };
    act(s, to_spare, &contacts, t + Duration::seconds(10)).unwrap();

    assert_eq!(s.seat_state(&pending, t).unwrap().attempt_id, None);
    // The old PC learns at once that it no longer writes; its saves are stale.
    let left = s.seat_state(&old, t + Duration::seconds(11)).unwrap();
    assert_eq!((left.attempt_id, left.generation), (None, 0));
    let late = meta(att1(), 1, 2, false, b"late");
    assert_eq!(
        save(s, &old, &late, t + Duration::seconds(12)),
        Err(Refusal::Conflict("stale_generation"))
    );
    // Its poll does not end the wait: the answer may never have arrived.
    let new = s.seat_state(&spare, t + Duration::seconds(74)).unwrap();
    assert_eq!(
        (new.attempt_id, new.generation, new.phase),
        (Some(att1()), 2, "waiting")
    );
    let early = meta(att1(), 2, 2, false, b"new seat");
    assert_eq!(
        save(s, &spare, &early, t + Duration::seconds(74)),
        Err(Refusal::Conflict("not_running"))
    );
    assert_eq!(s.restore(&spare, att1(), 2).unwrap().unwrap().sequence, 1);
    let ready = s.seat_state(&spare, t + Duration::seconds(76)).unwrap();
    assert_eq!((ready.phase, ready.sequence), ("running", 1));
    save(s, &spare, &early, t + Duration::seconds(76)).unwrap();

    let report = s.report(
        false,
        None,
        None,
        &HashMap::new(),
        t + Duration::seconds(80),
    );
    let left_seat = report.seats.iter().find(|seat| seat.mac == A1).unwrap();
    assert_eq!(
        (left_seat.attempt_id, left_seat.generation, left_seat.status),
        (None, 0, "offline")
    );
}

#[test]
fn hand_overs_wait_unless_staff_say_the_pc_is_off() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (former, _) = join(s, A1, start);
    admit(s, A1, start);
    let t = start + Duration::minutes(5);
    // The Nest restarted: no last request known, so count from now.
    let away = StaffActionKind::Move {
        attempt_id: att1(),
        to_mac: A3.into(),
        pc_off: false,
    };
    act(s, away, &HashMap::new(), t).unwrap();
    assert_eq!(
        s.attempt(att1()).unwrap().editable_after,
        Some(t + Duration::seconds(75))
    );

    // Moving on with "PC is off" for A3 never shortens the wait for A1.
    let back = StaffActionKind::Move {
        attempt_id: att1(),
        to_mac: A1.into(),
        pc_off: true,
    };
    let competing = StaffActionKind::Move {
        attempt_id: att2(),
        to_mac: A1.into(),
        pc_off: true,
    };
    assert_eq!(
        act(s, competing, &HashMap::new(), t),
        Err(Refusal::Conflict("seat_retired"))
    );
    assert_eq!(s.seat_state(&former, t).unwrap().attempt_id, None);
    assert_eq!(
        act(
            s,
            StaffActionKind::Admit {
                mac: A1.into(),
                session: Some(former),
                pc_off: true
            },
            &HashMap::new(),
            t
        ),
        Err(Refusal::Conflict("seat_retired"))
    );
    join(s, A1, t);
    admit(s, A1, t);
    act(s, back, &HashMap::new(), t + Duration::seconds(5)).unwrap();
    let attempt = s.attempt(att1()).unwrap();
    assert_eq!(
        (attempt.generation, attempt.editable_after),
        (3, Some(t + Duration::seconds(75)))
    );

    let (fresh, _) = join(s, A2, start);
    admit(s, A2, start);
    join(s, A3, t);
    admit(s, A3, t);
    let off = StaffActionKind::Move {
        attempt_id: att2(),
        to_mac: A3.into(),
        pc_off: true,
    };
    let contacts = HashMap::from([(fresh, t)]);
    act(s, off, &contacts, t).unwrap();
    assert_eq!(s.attempt(att2()).unwrap().editable_after, None);
}

#[test]
fn saves_follow_their_sequence_and_end_in_one_final() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (id, _) = join(s, A1, start);
    admit(s, A1, start);
    let t = start + Duration::minutes(1);
    let first = meta(att1(), 1, 1, false, b"one");
    let receipt = save(s, &id, &first, t).unwrap();
    // A retry of the same content keeps its receipt.
    assert_eq!(
        s.check_save(&id, &first, t + Duration::seconds(5)),
        Ok(Some(receipt))
    );
    let cases = [
        (
            meta(att1(), 1, 1, false, b"other"),
            Refusal::Conflict("sequence_conflict"),
        ),
        (
            meta(att1(), 2, 2, false, b"two"),
            Refusal::Conflict("stale_generation"),
        ),
        (
            meta(att2(), 1, 2, false, b"two"),
            Refusal::Conflict("stale_generation"),
        ),
        (
            meta(att1(), 1, 0, false, b"two"),
            Refusal::Invalid("live_invalid"),
        ),
    ];
    for (request, refusal) in cases {
        assert_eq!(s.check_save(&id, &request, t), Err(refusal));
    }
    save(s, &id, &meta(att1(), 1, 2, false, b"two"), t).unwrap();
    assert_eq!(
        s.check_save(&id, &first, t),
        Err(Refusal::Conflict("stale_sequence"))
    );

    // A checkpoint racing the deadline is still taken (the seat would
    // freeze on a 409 before handing in); later only the final is taken.
    let end = start + Duration::minutes(60);
    let racing = meta(att1(), 1, 3, false, b"racing");
    assert_eq!(
        s.check_save(&id, &racing, end + Duration::seconds(30)),
        Ok(None)
    );
    let after = start + Duration::minutes(63);
    assert_eq!(
        s.check_save(&id, &racing, after),
        Err(Refusal::Conflict("collecting"))
    );
    // ... unless it is the retry of one already acknowledged.
    assert_eq!(
        s.check_save(&id, &meta(att1(), 1, 2, false, b"two"), after)
            .unwrap()
            .unwrap()
            .sequence,
        2
    );
    assert_eq!(s.seat_state(&id, after).unwrap().phase, "collecting");
    let last = meta(att1(), 1, 3, true, b"three");
    let done = save(s, &id, &last, after).unwrap();
    assert!(done.is_final);
    assert_eq!(s.check_save(&id, &last, after), Ok(Some(done)));
    assert_eq!(
        s.check_save(&id, &meta(att1(), 1, 4, true, b"four"), after),
        Err(Refusal::Conflict("final_exists"))
    );
    assert_eq!(s.seat_state(&id, after).unwrap().phase, "complete");

    // A2 never started: staff record that there is no work, then release.
    assert_eq!(s.phase(after), Phase::Collecting);
    assert_eq!(
        act(s, StaffActionKind::Release, &HashMap::new(), after),
        Err(Refusal::Conflict("finals_missing"))
    );
    let none = StaffActionKind::FinalizeWithoutSeat { attempt_id: att2() };
    act(s, none, &HashMap::new(), after).unwrap();
    let empty = s.attempt(att2()).unwrap().final_.clone().unwrap();
    assert_eq!(
        (empty.source, empty.saved.file_count),
        (FinalSource::StaffEmpty, 0)
    );
    assert_eq!(s.phase(after), Phase::Complete);
    act(s, StaffActionKind::Release, &HashMap::new(), after).unwrap();
    assert_eq!(s.seat_state(&id, after).unwrap().phase, "released");
    let report = s.report(false, None, None, &HashMap::new(), after);
    assert_eq!(report.phase, "released");
    assert!(
        report
            .seats
            .iter()
            .filter(|seat| seat.attempt_id.is_some())
            .all(|seat| seat.status == "final")
    );
}

#[test]
fn end_now_keeps_the_assigned_end_and_extensions_stop_at_six_hours() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let end = start + Duration::minutes(60);
    let t = start + Duration::minutes(10);
    let none = HashMap::new();
    let extend = |minutes| StaffActionKind::Extend {
        attempt_id: att1(),
        minutes,
    };
    for minutes in [0, 121] {
        assert_eq!(
            act(s, extend(minutes), &none, t),
            Err(Refusal::Invalid("live_invalid"))
        );
    }
    act(s, extend(120), &none, t).unwrap();
    act(s, extend(120), &none, t).unwrap();
    // 60 minutes planned + 240 + 61 would end 361 minutes after the start.
    assert_eq!(
        act(s, extend(61), &none, t),
        Err(Refusal::Conflict("extension_too_long"))
    );
    act(s, extend(60), &none, t).unwrap();
    assert_eq!(
        s.deadline(s.attempt(att1()).unwrap()),
        start + Duration::minutes(360)
    );

    act(s, StaffActionKind::EndNow, &none, t).unwrap();
    assert_eq!(s.phase(t), Phase::Collecting);
    let report = s.report(false, None, None, &none, t);
    let a2 = report.seats.iter().find(|seat| seat.mac == A2).unwrap();
    assert_eq!(a2.ends_at, Some(end));
    assert_eq!(
        act(s, extend(5), &none, t),
        Err(Refusal::Conflict("closed"))
    );
}

#[test]
fn cancelling_is_only_possible_before_any_work() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (id, _) = join(s, A1, start - Duration::minutes(5));
    let none = HashMap::new();
    act(
        s,
        StaffActionKind::Cancel,
        &none,
        start - Duration::minutes(1),
    )
    .unwrap();
    assert_eq!(s.phase(start), Phase::Cancelled);
    assert_eq!(s.seat_state(&id, start).unwrap().phase, "released");
    assert_eq!(s.report(false, None, None, &none, start).phase, "cancelled");
    assert!(!s.boots_live(start));

    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    assert_eq!(
        act(
            s,
            StaffActionKind::Cancel,
            &none,
            start + Duration::minutes(1)
        ),
        Err(Refusal::Conflict("cannot_cancel"))
    );
}

/// Runs the fixture sitting to release: A1 hands in, A2 is recorded empty.
fn released(journal: &mut Journal, start: DateTime<Utc>) -> (String, DateTime<Utc>) {
    let s = sitting(journal);
    let (id, _) = join(s, A1, start);
    admit(s, A1, start);
    let after = start + Duration::minutes(61);
    save(s, &id, &meta(att1(), 1, 1, true, b"work"), after).unwrap();
    let none = HashMap::new();
    act(
        s,
        StaffActionKind::FinalizeWithoutSeat { attempt_id: att2() },
        &none,
        after,
    )
    .unwrap();
    act(s, StaffActionKind::Release, &none, after).unwrap();
    (id, after)
}

#[test]
fn a_released_sitting_leaves_only_after_manage_stored_every_final() {
    let (mut journal, start) = held();
    let (_, after) = released(&mut journal, start);
    let s = sitting(&mut journal);
    s.terminal_reported = true;
    s.dropped_by_manage = true;
    assert_eq!(s.undelivered(after).len(), 2);

    // A late final Manage refuses stays queued and is retried later.
    s.record_refusal(att1(), "live_conflict".into(), false, after);
    assert_eq!(s.undelivered(after).len(), 1);
    assert_eq!(s.undelivered(after + Duration::minutes(1)).len(), 2);
    s.record_refusal(att1(), "live_conflict".into(), false, after);
    assert_eq!(s.undelivered(after + Duration::minutes(1)).len(), 1);
    // An invalid one is parked for IT until someone asks to try again.
    s.record_refusal(att2(), "live_invalid".into(), true, after);
    assert!(
        s.undelivered(after + Duration::days(1))
            .iter()
            .all(|a| a.id != att2())
    );
    assert!(!journal.ready_to_archive(after));
    let s = sitting(&mut journal);
    assert_eq!(s.retry_finals(), 2);
    for attempt in [att1(), att2()] {
        let submission = s
            .attempt(attempt)
            .unwrap()
            .final_
            .as_ref()
            .unwrap()
            .submission_id;
        s.record_delivery(attempt, submission, after);
    }
    assert!(s.undelivered(after).is_empty());
    assert!(journal.archive(after, 7).is_some());
    assert!(journal.active.is_none());
    assert!(journal.returns_to_windows(A1, after + Duration::minutes(14)));
    assert!(!journal.returns_to_windows(A1, after + Duration::minutes(15)));
}

#[test]
fn seats_of_an_archived_sitting_still_learn_they_may_return() {
    let (mut journal, start) = held();
    let (_, after) = released(&mut journal, start);
    let token = {
        let s = sitting(&mut journal);
        let id = s.attempt(att1()).unwrap().writer_session.clone().unwrap();
        // The test kept no token: find the session by its ID and re-key it.
        let session = s
            .sessions
            .iter_mut()
            .find(|session| session.id == id)
            .unwrap();
        session.token_sha256 = sha256_hex("seat-token");
        s.terminal_reported = true;
        s.dropped_by_manage = true;
        for attempt in [att1(), att2()] {
            let submission = s
                .attempt(attempt)
                .unwrap()
                .final_
                .as_ref()
                .unwrap()
                .submission_id;
            s.record_delivery(attempt, submission, after);
        }
        "seat-token"
    };
    journal.archive(after, 7).unwrap();

    // A new sitting may start at once; the old seat still gets its answer.
    let mut next = plan_value(30);
    next["sitting_id"] = serde_json::json!(Uuid::new_v4());
    assert!(journal.accept(Plan::parse(next, ORG).unwrap(), after));
    let again = Plan::parse(plan_value(30), ORG).unwrap();
    journal.active = None;
    assert!(
        !journal.accept(again, after),
        "an archived sitting is never held again"
    );

    let state = journal
        .farewell_state(token, after + Duration::minutes(5))
        .unwrap();
    assert_eq!(
        (
            state.phase,
            state.attempt_id,
            state.generation,
            state.sequence
        ),
        ("released", Some(att1()), 1, 1)
    );
    assert!(state.policy.is_none() && state.accessibility.is_none());
    let retry = meta(att1(), 1, 1, true, b"work");
    assert!(journal.farewell_save(token, &retry, after).unwrap().is_ok());
    let other = meta(att1(), 1, 2, true, b"other");
    assert_eq!(
        journal.farewell_save(token, &other, after).unwrap(),
        Err(Refusal::Conflict("not_running"))
    );
    assert!(journal.farewell_state("unknown", after).is_none());
}

#[test]
fn staff_actions_apply_once() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let none = HashMap::new();
    let action: StaffAction = serde_json::from_value(serde_json::json!({
        "id": "click-1",
        "type": "extend",
        "attempt_id": att1(),
        "minutes": 5,
    }))
    .unwrap();
    assert_eq!(s.staff_action(&action, "staff", &none, start), Ok(true));
    assert_eq!(s.staff_action(&action, "staff", &none, start), Ok(false));
    assert_eq!(s.attempt(att1()).unwrap().extension_minutes, 5);
    let reused = StaffAction {
        id: "click-1".into(),
        kind: StaffActionKind::EndNow,
    };
    assert_eq!(
        s.staff_action(&reused, "staff", &none, start),
        Err(Refusal::Conflict("action_reused"))
    );
    let unknown = serde_json::json!({
        "id": "x",
        "type": "extend",
        "attempt_id": att1(),
        "minutes": 5,
        "force": true,
    });
    assert!(serde_json::from_value::<StaffAction>(unknown).is_err());
}

#[test]
fn the_clock_never_goes_back() {
    let mut journal = Journal::new();
    let t = Utc::now().trunc_subsecs(6);
    assert_eq!(
        journal.clock(t + Duration::nanoseconds(1)),
        t,
        "Manage keeps microseconds"
    );
    assert_eq!(journal.clock(t - Duration::hours(1)), t);
    assert!(journal.clock_behind(t - Duration::hours(1)));
    assert!(!journal.clock_behind(t));
}

#[test]
fn boot_tokens_are_one_use_and_bound_to_their_pc() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let now = start - Duration::minutes(10);
    let (session, boot) = s.issue_boot(A1, now).unwrap();
    assert_eq!(
        s.boot_context(&session, now),
        Some((A1.to_string(), boot.clone()))
    );
    assert_eq!(s.join(&boot, A2, None, now), Err(Refusal::Unauthorized));
    s.join(&boot, A1, None, now).unwrap();
    assert_eq!(s.join(&boot, A1, None, now), Err(Refusal::Unauthorized));
    assert_eq!(s.boot_context(&session, now), None);
    let (_, expired) = s.issue_boot(A1, now).unwrap();
    assert_eq!(
        s.join(&expired, A1, None, now + Duration::minutes(61)),
        Err(Refusal::Unauthorized)
    );
    assert!(s.issue_boot("02:00:00:00:00:99", now).is_none());
    // Before the preparation time PCs still start Windows.
    assert!(!s.boots_live(start - Duration::minutes(21)));
    assert!(s.boots_live(now));
}

#[test]
fn recovery_preserves_the_original_save_time() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (id, _) = join(s, A1, start);
    admit(s, A1, start);
    let receipt = save(s, &id, &meta(att1(), 1, 1, false, b"saved"), start).unwrap();
    let later = start + Duration::hours(2);
    act(
        s,
        StaffActionKind::FinalizeWithoutSeat { attempt_id: att1() },
        &HashMap::new(),
        later,
    )
    .unwrap();
    let recovered = s.attempt(att1()).unwrap().final_.as_ref().unwrap();
    assert_eq!(recovered.saved.saved_at, receipt.saved_at);
    assert_eq!(recovered.source, FinalSource::StaffRecovered);
}

#[test]
fn bulk_admission_skips_ambiguous_boots_and_staff_choose_one() {
    let (mut journal, start) = held();
    let s = sitting(&mut journal);
    let (first, _) = join(s, A1, start);
    let (second, _) = join(s, A1, start);
    let (other, _) = join(s, A2, start);
    act(s, StaffActionKind::AdmitAll, &HashMap::new(), start).unwrap();
    assert_eq!(
        s.seat_state(&other, start).unwrap().attempt_id,
        Some(att2())
    );
    for id in [&first, &second] {
        assert_eq!(s.seat_state(id, start).unwrap().attempt_id, None);
    }
    let choose = |session| StaffActionKind::Admit {
        mac: A1.into(),
        session,
        pc_off: false,
    };
    assert_eq!(
        act(s, choose(None), &HashMap::new(), start),
        Err(Refusal::Conflict("multiple_boots"))
    );
    act(s, choose(Some(first.clone())), &HashMap::new(), start).unwrap();
    assert_eq!(
        s.seat_state(&first, start).unwrap().attempt_id,
        Some(att1())
    );
    assert_eq!(s.seat_state(&second, start), Err(Refusal::Unauthorized));
}
