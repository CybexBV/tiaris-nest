//! Local staff control on the LAN listener. IT issues a one-use code with
//! `tiaris-nest live-staff-code`; the page trades it for a session cookie.
//! Every action is applied once (its ID), written to the journal and shown
//! in the room's history.
use std::{
    fs::{self, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Duration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;

use super::{
    Live,
    custody::{FinalSource, Phase, Refusal, StaffAction},
    seat::{Peer, error, ok, refusal},
    wire::sha256_hex,
};

const CODES_FILE: &str = "staff-codes.json";
const CODES_LOCK: &str = "staff-codes.lock";
const COOKIE: &str = "tiaris_live_staff";
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";
const MAX_CODES: usize = 50;
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Default, Serialize, Deserialize)]
struct Codes {
    codes: Vec<Code>,
}

#[derive(Serialize, Deserialize)]
struct Code {
    sha256: String,
    name: String,
    expires_at: DateTime<Utc>,
}

fn normalized(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Runs `edit` on the code list under an exclusive lock.
fn with_codes<T>(state_dir: &Path, edit: impl FnOnce(&mut Codes) -> T) -> Result<T> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(state_dir.join(CODES_LOCK))
        .context("open the staff code lock")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        bail!("lock the staff codes: {}", std::io::Error::last_os_error());
    }
    let path = state_dir.join(CODES_FILE);
    let mut codes: Codes = match fs::read(&path) {
        Ok(bytes) if bytes.len() <= 64 * 1024 => serde_json::from_slice(&bytes).unwrap_or_default(),
        Ok(_) => Codes::default(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Codes::default(),
        Err(error) => return Err(error).context("read the staff codes"),
    };
    let now = Utc::now();
    codes.codes.retain(|code| code.expires_at > now);
    let result = edit(&mut codes);
    super::store::write_atomic(&path, &serde_json::to_vec(&codes)?)?;
    Ok(result)
}

/// IT's one-use code for a staff member's device, valid for `hours`.
pub fn issue_staff_code(
    config: &crate::config::AppConfig,
    name: &str,
    hours: u32,
) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        bail!("give the staff member's name (1 to 60 characters)");
    }
    let state_dir = &config.live.state_dir;
    super::store::Store::open(state_dir).context("open Live custody")?;
    let mut rng = rand::rngs::OsRng;
    let raw: String = (0..12)
        .map(|_| CODE_ALPHABET[rng.gen_range(0..CODE_ALPHABET.len())] as char)
        .collect();
    let expires_at = Utc::now() + Duration::hours(i64::from(hours.clamp(1, 24)));
    with_codes(state_dir, |codes| {
        if codes.codes.len() >= MAX_CODES {
            codes.codes.remove(0);
        }
        codes.codes.push(Code {
            sha256: sha256_hex(&raw),
            name: name.to_string(),
            expires_at,
        });
    })?;
    Ok(format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..]))
}

/// The staff member a valid code names; the code is gone afterwards.
fn redeem(state_dir: PathBuf, code: String) -> Result<Option<String>> {
    let digest = sha256_hex(normalized(&code));
    with_codes(&state_dir, |codes| {
        let index = codes.codes.iter().position(|c| c.sha256 == digest)?;
        Some(codes.codes.remove(index).name)
    })
}

pub(crate) fn router() -> Router<Arc<Live>> {
    Router::new()
        .route("/live/", get(page))
        .route("/live", get(|| async { redirect_to_page() }))
        .route("/live/staff.js", get(script))
        .route("/live/staff.css", get(style))
        .route("/live/ca.pem", get(ca_pem))
        .route("/live/staff/v1/enroll", post(enroll))
        .route("/live/staff/v1/logout", post(logout))
        .route("/live/staff/v1/overview", get(overview))
        .route("/live/staff/v1/action", post(action))
}

fn redirect_to_page() -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, "/live/")]).into_response()
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, PAGE_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        body,
    )
        .into_response()
}

async fn page() -> Response {
    asset("text/html; charset=utf-8", PAGE)
}

async fn script() -> Response {
    asset("text/javascript; charset=utf-8", SCRIPT)
}

async fn style() -> Response {
    asset("text/css; charset=utf-8", STYLE)
}

async fn ca_pem(State(live): State<Arc<Live>>) -> Response {
    let core = live.core.lock().await;
    match core.tls.as_ref() {
        Some(tls) => (
            [(header::CONTENT_TYPE, "application/x-pem-file")],
            tls.ca_pem.clone(),
        )
            .into_response(),
        None => error(StatusCode::NOT_FOUND, "not_found"),
    }
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_string())
        .filter(|value| (16..=128).contains(&value.len()))
}

/// A state-changing request from the page itself: the custom header cannot
/// be sent across sites without a preflight this server never allows.
fn same_page(live: &Live, headers: &HeaderMap) -> bool {
    let marked = headers.get("x-tiaris-live").is_some_and(|v| v == "1");
    let origin_ok = match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(origin) => live.origin().as_deref() == Some(origin),
    };
    marked && origin_ok
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    code: String,
    name: String,
}

async fn enroll(
    State(live): State<Arc<Live>>,
    peer: Option<axum::Extension<Peer>>,
    headers: HeaderMap,
    Json(request): Json<EnrollRequest>,
) -> Response {
    if !same_page(&live, &headers) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    let peer = peer.map_or_else(
        || "unknown".into(),
        |axum::Extension(Peer(ip))| ip.to_string(),
    );
    if !live.allow(format!("enroll:{peer}"), 5) || !live.allow("enroll".into(), 30) {
        return error(StatusCode::TOO_MANY_REQUESTS, "slow_down");
    }
    let name = request.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return error(StatusCode::BAD_REQUEST, "live_invalid");
    }
    let state_dir = live.config.state_dir.clone();
    let issued_to = tokio::task::spawn_blocking(move || redeem(state_dir, request.code)).await;
    let issued_to = match issued_to {
        Ok(Ok(Some(issued_to))) => issued_to,
        Ok(Ok(None)) => return error(StatusCode::UNAUTHORIZED, "code_refused"),
        _ => return error(StatusCode::SERVICE_UNAVAILABLE, "not_ready"),
    };
    let mut core = live.core.lock().await;
    let now = core.now();
    let label = format!("{name} ({issued_to})");
    let token = core.journal.open_staff_session(&label, now);
    if let Err(err) = core.persist() {
        warn!(error = %err, "Live staff session could not be recorded");
        return error(StatusCode::SERVICE_UNAVAILABLE, "not_ready");
    }
    let max_age = core
        .journal
        .staff_session(&token, now)
        .map_or(0, |session| (session.expires_at - now).num_seconds().max(0));
    let cookie = format!(
        "{COOKIE}={token}; Path=/live/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
    );
    let mut response = ok(json!({ "name": label }));
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn logout(State(live): State<Arc<Live>>, headers: HeaderMap) -> Response {
    if !same_page(&live, &headers) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Some(token) = cookie_token(&headers) {
        let mut core = live.core.lock().await;
        core.journal.close_staff_session(&token);
        let _ = core.persist();
    }
    let mut response = ok(json!({}));
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "tiaris_live_staff=; Path=/live/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
        ),
    );
    response
}

// Room-wide commands like End now carry no attempt ID. Bind them to the
// sitting on screen even when a staff page has been disconnected for hours.
#[derive(Deserialize)]
struct StaffCommand {
    sitting_id: uuid::Uuid,
    #[serde(flatten)]
    action: StaffAction,
}

async fn action(
    State(live): State<Arc<Live>>,
    headers: HeaderMap,
    Json(StaffCommand { sitting_id, action }): Json<StaffCommand>,
) -> Response {
    if !same_page(&live, &headers) {
        return error(StatusCode::FORBIDDEN, "forbidden");
    }
    if action.id.is_empty() || action.id.len() > 64 {
        return error(StatusCode::BAD_REQUEST, "live_invalid");
    }
    let contacts = live.contacts();
    let mut core = live.core.lock().await;
    let now = core.now();
    let Some(by) = cookie_token(&headers).and_then(|token| {
        core.journal
            .staff_session(&token, now)
            .map(|s| s.name.clone())
    }) else {
        return refusal(Refusal::Unauthorized);
    };
    let Some(sitting) = core.journal.active.as_mut() else {
        return refusal(Refusal::NotFound);
    };
    if sitting.sitting_id() != sitting_id {
        return error(StatusCode::CONFLICT, "sitting_changed");
    }
    let before = sitting.clone();
    match sitting.staff_action(&action, &by, &contacts, now) {
        Ok(applied) => match core.persist() {
            Ok(()) => ok(json!({ "applied": applied })),
            Err(err) => {
                warn!(error = %err, "Live staff action could not be recorded");
                core.journal.active = Some(before);
                error(StatusCode::SERVICE_UNAVAILABLE, "not_ready")
            }
        },
        Err(refused) => refusal(refused),
    }
}

async fn overview(State(live): State<Arc<Live>>, headers: HeaderMap) -> Response {
    let contacts = live.contacts();
    let mut core = live.core.lock().await;
    let now = core.now();
    let Some(me) = cookie_token(&headers).and_then(|token| {
        core.journal
            .staff_session(&token, now)
            .map(|s| s.name.clone())
    }) else {
        return refusal(Refusal::Unauthorized);
    };
    let wall = Utc::now();
    let mut problems: Vec<String> = [
        core.store_problem.clone(),
        core.image_problem.clone(),
        core.tls_problem.clone(),
        core.manage_problem.clone(),
    ]
    .into_iter()
    .flatten()
    .collect();
    if core.journal.clock_behind(wall) {
        problems.push("the Nest clock went back; deadlines keep the later time".into());
    }
    let sitting = core.journal.active.as_ref().map(|sitting| {
        let phase = sitting.phase(now);
        if !phase.terminal()
            && now >= sitting.plan.prepare_at - Duration::minutes(super::HOLD_LEAD_MINUTES)
            && !live.update_held()
        {
            problems.push("updates are not held yet".into());
        }
        let seats: Vec<Value> = sitting
            .seats
            .iter()
            .map(|seat| {
                let attempt = seat.attempt_id.and_then(|id| sitting.attempt(id));
                let sessions: Vec<Value> = sitting
                    .sessions
                    .iter()
                    .filter(|s| s.mac == seat.mac && s.revoked_at.is_none())
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "peer": s.peer,
                            "joined_at": s.created_at,
                            "admitted": s.admitted_at.is_some(),
                            "writer": attempt.is_some_and(|a| a.writer_session.as_deref() == Some(&s.id)),
                            "last_seen": contacts.get(&s.id),
                        })
                    })
                    .collect();
                let final_ = attempt.and_then(|a| a.final_.as_ref()).map(|f| {
                    json!({
                        "source": match f.source {
                            FinalSource::Seat => "seat",
                            FinalSource::StaffRecovered => "staff_recovered",
                            FinalSource::StaffEmpty => "staff_empty",
                        },
                        "saved_at": f.saved.saved_at,
                        "files": f.saved.file_count,
                        "bytes": f.saved.bytes,
                        "received_at": f.received_at,
                        "problem": f.problem,
                        "parked": f.parked,
                        "next_try_at": f.next_try_at,
                    })
                });
                json!({
                    "mac": seat.mac,
                    "label": seat.label,
                    "retired": seat.retired,
                    "attempt_id": attempt.map(|a| a.id),
                    "generation": attempt.map_or(0, |a| a.generation),
                    "saved_at": attempt.and_then(|a| a.checkpoint.as_ref()).map(|c| c.saved_at),
                    "ends_at": attempt.map(|a| sitting.deadline(a)),
                    "extension_minutes": attempt.map_or(0, |a| a.extension_minutes),
                    "editable_after": attempt.and_then(|a| a.editable_after),
                    "sessions": sessions,
                    "final": final_,
                })
            })
            .collect();
        let report = sitting.report(false, None, None, &contacts, now);
        let statuses: Vec<&str> = report.seats.iter().map(|seat| seat.status).collect();
        json!({
            "id": sitting.sitting_id(),
            "name": sitting.plan.name,
            "phase": phase.wire(),
            "prepare_at": sitting.plan.prepare_at,
            "starts_at": sitting.plan.starts_at,
            "ends_at": sitting.plan.ends_at,
            "ended_at": sitting.ended_at,
            "image_id": sitting.plan.image_id,
            "seats": seats,
            "statuses": statuses,
            "can": {
                "cancel": matches!(phase, Phase::Prepared | Phase::Waiting),
                "end_now": phase == Phase::Running && sitting.ended_at.is_none(),
                "release": phase == Phase::Complete,
            },
            "waiting_for_manage": phase.terminal(),
            "actions": sitting.actions.iter().rev().take(50).collect::<Vec<_>>(),
        })
    });
    ok(json!({
        "me": me,
        "now": now,
        "nest": {
            "image_id": core.image.as_ref().map(|image| image.id.clone()),
            "manage_at": core.manage_at,
            "problems": problems,
        },
        "sitting": sitting,
        "archived": core.journal.archived.iter().rev().take(10).map(|a| json!({
            "sitting_id": a.sitting_id, "name": a.name, "archived_at": a.archived_at, "lost":a.lost,
        })).collect::<Vec<_>>(),
    }))
}

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tiaris Live</title>
<link rel="stylesheet" href="/live/staff.css">
<script src="/live/staff.js" defer></script>
</head>
<body>
<header><h1>Tiaris Live</h1><span id="me"></span><button id="logout" hidden></button></header>
<main>
<section id="signin" hidden>
<h2 data-t="signin"></h2>
<p data-t="signin_help"></p>
<form id="signin-form">
<label><span data-t="code"></span><input id="code" autocomplete="off" required maxlength="20"></label>
<label><span data-t="name"></span><input id="name" autocomplete="name" required maxlength="60"></label>
<button type="submit" data-t="signin_button"></button>
</form>
</section>
<section id="room" hidden>
<div id="problems"></div>
<div id="sitting"></div>
<table id="seats"><thead><tr><th data-t="pc"></th><th data-t="status"></th><th data-t="saved"></th><th data-t="ends"></th><th></th></tr></thead><tbody></tbody></table>
<details><summary data-t="history"></summary><ol id="history"></ol></details>
</section>
<p id="message" role="status"></p>
</main>
</body>
</html>
"#;

const STYLE: &str = r#":root{color-scheme:light dark;--fg:#1b1d21;--bg:#f6f7f9;--card:#fff;--line:#d9dde3;--muted:#5d6470;--accent:#1f5fbf;--warn:#a85d00;--bad:#b3261e;--ok:#1e7a3a}
@media (prefers-color-scheme:dark){:root{--fg:#e8eaee;--bg:#15171a;--card:#1e2125;--line:#363b42;--muted:#a3a9b3;--accent:#7aa7ff;--warn:#f0b35a;--bad:#ff8a80;--ok:#7fd49a}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,sans-serif;color:var(--fg);background:var(--bg)}
header{display:flex;gap:12px;align-items:center;padding:12px 16px;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:18px;margin:0;flex:1}h2{font-size:17px;margin:0 0 8px}main{max-width:1100px;margin:0 auto;padding:16px}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:16px}
label{display:block;margin:8px 0}label span{display:block;color:var(--muted);font-size:13px}
input{font:inherit;padding:8px;border:1px solid var(--line);border-radius:6px;width:100%;max-width:320px;background:var(--bg);color:var(--fg)}
button{font:inherit;padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg);cursor:pointer;margin:2px}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{color:var(--bad)}
dialog{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:8px;max-width:min(440px,92vw);overflow-wrap:anywhere}
dialog::backdrop{background:#0007}dialog button{display:block;width:100%;margin:8px 0}
button:disabled{opacity:.45;cursor:default}
table{width:100%;border-collapse:collapse;margin-top:12px}th,td{text-align:left;padding:6px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:13px;color:var(--muted);font-weight:600}.muted{color:var(--muted);font-size:13px}
.st{font-weight:600}.st-final,.st-running{color:var(--ok)}.st-offline{color:var(--bad)}.st-waiting,.st-ready{color:var(--warn)}
.problem{color:var(--bad);margin:0 0 6px}.phase{display:inline-block;padding:2px 8px;border-radius:10px;border:1px solid var(--line);margin-left:8px;font-size:13px}
#message{min-height:1.5em;color:var(--muted)}
@media (max-width:700px){
header{flex-wrap:wrap}main,section{padding:10px}#me,h2,td,.problem{overflow-wrap:anywhere}
table,tbody{display:block}thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));border-top:1px solid var(--line);padding:10px 0}
td{border:0;padding:4px}td:last-child{grid-column:1/-1}
td[data-label]::before{content:attr(data-label);display:block;font-size:13px;color:var(--muted)}
}
"#;

const SCRIPT: &str = r#""use strict";
const NL = (navigator.language || "").toLowerCase().startsWith("nl");
const T = NL ? {
 signin:"Aanmelden", signin_help:"Vraag ICT om een eenmalige code voor dit apparaat.", code:"Code", name:"Uw naam", signin_button:"Aanmelden",
 logout:"Afmelden", pc:"Pc", status:"Status", saved:"Laatst opgeslagen", ends:"Eindtijd", history:"Geschiedenis",
 lost:"Afgesloten na verlies van de Nest", missing:"Geen ontvangstbevestiging voor", ambiguous:"Controleer het IP-adres en de opstarttijd.",
 admit:"Toelaten", admit_all:"Pc's met één wachtende start toelaten", end_now:"Nu beëindigen", cancel:"Annuleren", release:"Pc's vrijgeven (naar Windows)",
 retry:"Opnieuw versturen", move:"Verplaatsen naar", extend:"Verlengen", no_seat:"Afronden zonder pc", changed:"De toets is gewijzigd. De actie is niet uitgevoerd.", refresh_error:"Kan de Nest niet bereiken.",
 confirm_end:"De toets voor iedereen nu beëindigen?", confirm_cancel:"Deze toets annuleren? Pc's starten weer Windows.",
 confirm_release:"Alle pc's vrijgeven? Ze starten daarna Windows.", confirm_no_seat:"Inleveren zonder deze pc? Het laatste opgeslagen werk (of niets) wordt ingeleverd.",
 wait:"Doorgaan na de wachttijd (max. 75 s)", off:"De oude pc staat uit. Nu doorgaan", retired:"Start opnieuw en laat de pc opnieuw toe.",
 failed:"Controleer de actuele status van de pc en probeer het opnieuw.", invalid_code:"Controleer de naam en vraag ICT om een nieuwe code.",
 ask_minutes:"Hoeveel minuten extra (1–120)?", new_start:"Nieuwe start wacht", spare:"reserve", no_sitting:"Er is geen toets op deze Nest.",
 waiting_manage:"Wacht op bevestiging van Tiaris.", phases:{prepared:"voorbereid",waiting:"wacht op start",running:"bezig",collecting:"inleveren",complete:"alles ingeleverd",released:"vrijgegeven",cancelled:"geannuleerd"},
 statuses:{waiting:"wacht",ready:"klaar",running:"bezig",saved:"opgeslagen",final:"ingeleverd",offline:"offline",spare:"reserve"},
 upload_problem:"Inleveren bij Tiaris lukt niet", received:"ontvangen door Tiaris", editable_after:"mag verder om"
} : {
 signin:"Sign in", signin_help:"Ask IT for a one-time code for this device.", code:"Code", name:"Your name", signin_button:"Sign in",
 logout:"Sign out", pc:"PC", status:"Status", saved:"Last saved", ends:"Ends", history:"History",
 lost:"Closed after loss of Nest", missing:"No receipt confirmed for", ambiguous:"Check the IP address and boot time.",
 admit:"Admit", admit_all:"Admit PCs with one waiting boot", end_now:"End now", cancel:"Cancel", release:"Release PCs (to Windows)",
 retry:"Send again", move:"Move to", extend:"Extend", no_seat:"Hand in without PC", changed:"The session changed. Your action was not applied.", refresh_error:"Cannot reach the Nest.",
 confirm_end:"End the exam for everyone now?", confirm_cancel:"Cancel this exam? PCs start Windows again.",
 confirm_release:"Release all PCs? They start Windows next.", confirm_no_seat:"Hand in without this PC? The last saved work (or nothing) is handed in.",
 wait:"Continue after the safety wait (up to 75 s)", off:"The old PC is off. Continue now", retired:"Restart this PC and admit it again.",
 failed:"Check the current PC status and try again.", invalid_code:"Check the name and ask IT for a new code.",
 ask_minutes:"How many extra minutes (1–120)?", new_start:"New start waiting", spare:"spare", no_sitting:"There is no exam on this Nest.",
 waiting_manage:"Waiting for Tiaris to confirm.", phases:{prepared:"prepared",waiting:"waiting for start",running:"running",collecting:"handing in",complete:"all handed in",released:"released",cancelled:"cancelled"},
 statuses:{waiting:"waiting",ready:"ready",running:"running",saved:"saved",final:"handed in",offline:"offline",spare:"spare"},
 upload_problem:"Handing in to Tiaris fails", received:"received by Tiaris", editable_after:"may continue at"
};
const $ = (id) => document.getElementById(id);
const el = (tag, attrs, ...kids) => { const n = document.createElement(tag); for (const [k, v] of Object.entries(attrs || {})) { if (k === "class") n.className = v; else n.dataset[k] = v; } for (const k of kids) n.append(k); return n; };
const time = (v) => v ? new Date(v).toLocaleTimeString([], {hour:"2-digit", minute:"2-digit", second:"2-digit"}) : "–";
let view = null;
document.querySelectorAll("[data-t]").forEach((n) => { n.textContent = T[n.dataset.t] || ""; });
document.documentElement.lang = NL ? "nl" : "en";
$("logout").textContent = T.logout;
async function call(method, path, body) {
  const r = await fetch(path, {method, credentials:"same-origin", headers: method === "POST" ? {"content-type":"application/json","x-tiaris-live":"1"} : {}, body: body ? JSON.stringify(body) : undefined});
  let data = {}; try { data = await r.json(); } catch (_) {}
  return {status: r.status, data};
}
function say(text) { $("message").textContent = text || ""; }
async function act(sitting_id, kind) {
  try {
    const r = await call("POST", "/live/staff/v1/action", Object.assign({sitting_id, id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random()}, kind));
    say(r.status === 200 ? "" : r.data.error_code === "sitting_changed" ? T.changed : T.failed);
  } catch (_) { say(T.refresh_error); }
  refresh();
}
function handover(title, seat, send) {
  const box = el("dialog", {}, el("h2", {}, title), el("p", {}, T.saved + " · " + time(seat.saved_at)));
  box.setAttribute("aria-label", title);
  const proceed = off => { box.close(); send(off); };
  box.append(button(T.cancel, () => box.close()), button(T.wait, () => proceed(false)), button(T.off, () => proceed(true)));
  box.addEventListener("close", () => box.remove(), {once:true});
  document.body.append(box);
  box.showModal();
}
function seatRow(s, sitting) {
  const status = sitting.statuses[sitting.seats.indexOf(s)];
  const tr = el("tr");
  tr.append(el("td", {}, el("strong", {}, s.label), el("div", {class:"muted"}, s.mac)));
  const st = el("td", {}, el("span", {class:"st st-" + status}, (T.statuses[status] || status) + (s.attempt_id || s.retired ? "" : " · " + T.spare)));
  if (s.retired) st.append(el("div", {class:"muted"}, T.retired));
  if (s.editable_after && new Date(s.editable_after) > new Date(view.now)) st.append(el("div", {class:"muted"}, T.editable_after + " " + time(s.editable_after)));
  if (s.final) {
    st.append(el("div", {class:"muted"}, s.final.received_at ? T.received + " " + time(s.final.received_at) : (s.final.problem ? T.upload_problem + ": " + s.final.problem : "")));
  }
  const pending = s.sessions.filter((x) => !x.admitted);
  if (pending.length) st.append(el("div", {class:"muted"}, T.new_start + " · " + pending.length));
  if (pending.length > 1) st.append(el("div", {class:"problem"}, T.ambiguous));
  tr.append(st, el("td", {label:T.saved}, time(s.final ? s.final.saved_at : s.saved_at)), el("td", {label:T.ends}, time(s.ends_at)));
  const buttons = el("td");
  const open = ["prepared", "waiting", "running", "collecting"].includes(sitting.phase);
  if (open || sitting.phase === "complete") for (const boot of pending) {
    const title = [T.admit, boot.peer, time(boot.joined_at)].filter(Boolean).join(" · ");
    buttons.append(button(title, () => {
      const send = pc_off => act(sitting.id, {type:"admit", mac:s.mac, session:boot.id, pc_off});
      if (s.sessions.some(x => x.admitted)) handover(s.label + " · " + title, s, send); else send(false);
    }));
  }
  if (s.attempt_id && !s.final && open) {
    for (const to of sitting.seats.filter(x => !x.attempt_id && !x.retired && x.sessions.some(y => y.admitted))) {
      buttons.append(button(T.move + " " + to.label, () => handover(s.label + " → " + to.label, s,
        pc_off => act(sitting.id, {type:"move", attempt_id:s.attempt_id, to_mac:to.mac, pc_off}))));
    }
    if (!sitting.ended_at) buttons.append(button(T.extend, () => {
      const m = parseInt(prompt(T.ask_minutes, "10"), 10); if (m) act(sitting.id, {type:"extend", attempt_id:s.attempt_id, minutes:m});
    }));
    if (sitting.phase === "collecting" || (s.ends_at && new Date(s.ends_at) <= new Date(view.now))) buttons.append(button(T.no_seat, () => { if (confirm(T.confirm_no_seat)) act(sitting.id, {type:"finalize_without_seat", attempt_id:s.attempt_id}); }, "danger"));
  }
  tr.append(buttons);
  return tr;
}
function button(text, onClick, cls) { const b = el("button", {class: cls || ""}, text); b.addEventListener("click", onClick); return b; }
function render() {
  $("signin").hidden = true; $("room").hidden = false; $("logout").hidden = false;
  $("me").textContent = view.me;
  const problems = $("problems"); problems.replaceChildren();
  for (const p of view.nest.problems) problems.append(el("p", {class:"problem"}, p));
  for (const a of view.archived || []) {
    if (a.lost) problems.append(el("p", {class:"problem"}, a.name + " · " + T.lost + (a.lost.length ? " · " + T.missing + " " + a.lost.join(", ") : "")));
  }
  const box = $("sitting"); box.replaceChildren();
  const tbody = $("seats").querySelector("tbody"); tbody.replaceChildren();
  const history = $("history"); history.replaceChildren();
  const s = view.sitting;
  if (!s) { box.append(el("p", {}, T.no_sitting)); $("seats").hidden = true; return; }
  $("seats").hidden = false;
  box.append(el("h2", {}, s.name, el("span", {class:"phase"}, T.phases[s.phase] || s.phase)));
  box.append(el("p", {class:"muted"}, time(s.starts_at) + " – " + time(s.ends_at) + " · " + time(view.now)));
  if (s.waiting_for_manage) box.append(el("p", {class:"muted"}, T.waiting_manage));
  const bar = el("div");
  if (["prepared", "waiting", "running", "collecting"].includes(s.phase)
      && s.seats.some(x => x.sessions.length === 1 && !x.sessions[0].admitted)) {
    bar.append(button(T.admit_all, () => act(s.id, {type:"admit_all"})));
  }
  if (s.can.end_now) bar.append(button(T.end_now, () => { if (confirm(T.confirm_end)) act(s.id, {type:"end_now"}); }, "danger"));
  if (s.can.cancel) bar.append(button(T.cancel, () => { if (confirm(T.confirm_cancel)) act(s.id, {type:"cancel"}); }, "danger"));
  if (s.can.release) bar.append(button(T.release, () => { if (confirm(T.confirm_release)) act(s.id, {type:"release"}); }, "primary"));
  if (s.seats.some((x) => x.final && !x.final.received_at && x.final.problem)) bar.append(button(T.retry, () => act(s.id, {type:"retry_uploads"})));
  box.append(bar);
  for (const seat of s.seats) tbody.append(seatRow(seat, s));
  for (const a of s.actions) history.append(el("li", {}, time(a.at) + " · " + a.by + " · " + a.summary));
}
async function refresh() {
  try {
    const r = await call("GET", "/live/staff/v1/overview");
    if (r.status === 401) { $("signin").hidden = false; $("room").hidden = true; $("logout").hidden = true; return; }
    if (r.status !== 200) { say(T.refresh_error); return; }
    view = r.data; render();
  } catch (_) { say(T.refresh_error); }
}
$("signin-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await call("POST", "/live/staff/v1/enroll", {code: $("code").value, name: $("name").value});
  say(r.status === 200 ? "" : T.invalid_code);
  $("code").value = ""; refresh();
});
$("logout").addEventListener("click", async () => { await call("POST", "/live/staff/v1/logout"); refresh(); });
refresh();
setInterval(refresh, 3000);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staff_codes_are_one_use_and_hashed() {
        let dir = std::env::temp_dir().join(format!("live-staff-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let mut config = crate::config::AppConfig::default();
        config.live.state_dir = dir.clone();
        let code = issue_staff_code(&config, "IT desk", 12).unwrap();
        assert_eq!(code.len(), 14);
        let stored = fs::read_to_string(dir.join(CODES_FILE)).unwrap();
        assert!(
            !stored.contains(&normalized(&code)),
            "only the digest is kept"
        );
        let lowercase = code.to_lowercase().replace('-', " ");
        assert_eq!(
            redeem(dir.clone(), lowercase).unwrap().as_deref(),
            Some("IT desk")
        );
        assert_eq!(redeem(dir.clone(), code).unwrap(), None);
        assert!(issue_staff_code(&config, " ", 12).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
