use super::*;
use crate::appliance::closure::full_archive_tests::{Fixture, files};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use uuid::Uuid;

/// The archive `tools/pack-system-closure.py` writes (`RawFrame`).
fn raw_frame(tar: &[u8]) -> Vec<u8> {
    let mut out = FRAME.to_vec();
    let blocks = tar.len().div_ceil(BLOCK as usize);
    for (index, chunk) in tar.chunks(BLOCK as usize).enumerate() {
        let last = u32::from(index + 1 == blocks);
        out.extend(&(((chunk.len() as u32) << 3) | last).to_le_bytes()[..3]);
        out.extend(chunk);
    }
    out
}

fn tar_range(layout: Layout, archive: &[u8], start: u64, end: u64) -> Result<Vec<u8>> {
    let mut deblock = Deblock::new(layout, start, end);
    let (first, last) = deblock.range();
    let mut out = Vec::new();
    for chunk in archive[first as usize..=last as usize].chunks(1000) {
        deblock.push(chunk, &mut |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })?;
    }
    ensure!(deblock.position == end, "short");
    Ok(out)
}

#[test]
fn raw_blocks_put_every_tar_byte_where_the_layout_says() {
    let tar: Vec<u8> = (0..400_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let archive = raw_frame(&tar);
    // Every Nest reads it as the one zstd frame it always read.
    let mut decoder = zstd::stream::read::Decoder::new(&archive[..])
        .unwrap()
        .single_frame();
    decoder.window_log_max(27).unwrap();
    let mut decoded = Vec::new();
    decoder.read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, tar);
    let layout = Layout::of(archive.len() as u64).unwrap();
    assert_eq!(layout.tar_bytes, tar.len() as u64);
    for (start, end) in [
        (0, 10),
        (0, 400_000),
        (131_067, 131_077),
        (131_072, 262_144),
        (262_143, 262_145),
        (399_999, 400_000),
    ] {
        assert_eq!(
            tar_range(layout, &archive, start, end).unwrap(),
            tar[start as usize..end as usize]
        );
    }
    let mut changed = archive.clone();
    changed[6 + 3 + BLOCK as usize] ^= 1;
    assert!(tar_range(layout, &changed, 100_000, 200_000).is_err());
    // A compressed archive is no raw-block archive.
    let compressed = zstd::stream::encode_all(&tar[..], 3).unwrap();
    let mut deblock = Deblock::new(layout, 0, 10);
    let error = deblock.push(&compressed[..9], &mut |_| Ok(())).unwrap_err();
    assert!(error.is::<NotRawBlocks>());
}

/// Serves `archive` at a loopback URL: byte ranges, or the whole file when
/// `ranges` is false and for the first `whole_first` requests (a Cloudflare
/// edge and a file new to it). With `drop_once`, the first range not at the
/// start ends halfway. Records the requested ranges.
async fn serve(
    archive: Vec<u8>,
    ranges: bool,
    drop_once: bool,
    mut whole_first: usize,
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/tiaris-nest-appliance-closure.tar.zst",
        listener.local_addr().unwrap()
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let dropped = Arc::new(AtomicBool::new(!drop_once));
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let range = requested_range(&mut stream).await;
            log.lock().unwrap().push(range.clone());
            let response = match range.split_once('-') {
                Some((first, last)) if ranges && whole_first == 0 => {
                    let (first, last): (usize, usize) =
                        (first.parse().unwrap(), last.parse().unwrap());
                    let length = last + 1 - first;
                    if first > 0 && !dropped.swap(true, Ordering::SeqCst) {
                        partial_content(&archive, first, last, length / 2)
                    } else {
                        partial_content(&archive, first, last, length)
                    }
                }
                _ => {
                    whole_first = whole_first.saturating_sub(1);
                    let mut head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        archive.len()
                    )
                    .into_bytes();
                    head.extend(&archive);
                    head
                }
            };
            let _ = stream.write_all(&response).await;
        }
    });
    (url, seen, server)
}

/// The byte range a request asks for (`first-last`), or "" for none.
async fn requested_range(stream: &mut tokio::net::TcpStream) -> String {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut buffer = [0; 1024];
        let read = stream.read(&mut buffer).await.unwrap();
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8_lossy(&request)
        .to_lowercase()
        .lines()
        .find_map(|line| line.strip_prefix("range: bytes="))
        .unwrap_or("")
        .to_string()
}

/// A 206 answer for `archive[first..=last]` that sends only its first
/// `sent` bytes.
fn partial_content(archive: &[u8], first: usize, last: usize, sent: usize) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{last}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        archive.len(),
        last + 1 - first
    )
    .into_bytes();
    answer.extend(&archive[first..first + sent]);
    answer
}

fn temporary(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("{name}-{}", Uuid::new_v4()));
    fs::create_dir(&path).unwrap();
    path
}

#[tokio::test]
async fn an_update_fetches_and_stages_only_what_the_running_system_lacks() {
    let mut fixture = Fixture::new();
    let archive = raw_frame(&fixture.tar());
    fixture.bind(&archive);
    let key = fixture.key.verifying_key();
    let manifest = fixture.verify(&archive).unwrap();
    // The running system holds the source; the new system is missing.
    let (source, system) = (&manifest.store_paths[1], &manifest.store_paths[0]);
    let present = Present::from([(source.path.clone(), source.nar_hash.clone())]);
    let (url, seen, server) = serve(archive.clone(), true, true, 0).await;
    let inbox = temporary("tiaris-members-inbox");
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    plan.source.pause = Duration::ZERO;
    assert_eq!(plan.members(), 1);
    let target = inbox.join("attempt.members.tar");
    stage(&plan, &target).await.unwrap();
    server.abort();
    // The metadata, then the member twice: dropped halfway, continued.
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("0-"));
    let resumed = |range: &str| range.split('-').next().unwrap().parse::<u64>().unwrap();
    assert!(resumed(&seen[2]) > resumed(&seen[1]));
    assert!(!plan.partial.exists());

    let limit = Layout::of(archive.len() as u64).unwrap().tar_bytes;
    let cache = inbox.join("cache");
    let mut admitted = None;
    let staged =
        verify_staged_file(&target, limit, &fixture, &cache, &present, &mut admitted).unwrap();
    assert_eq!(staged.missing_nar_bytes, system.nar_size);
    assert_eq!(admitted, Some(system.nar_size));
    let system_payload = format!("nar/{}.nar.zst", &system.path[11..43]);
    let extracted = files(&cache);
    assert!(extracted.contains_key(&system_payload));
    assert_eq!(
        extracted
            .keys()
            .filter(|name| name.starts_with("nar/"))
            .count(),
        1
    );
    assert!(extracted.contains_key(&source.narinfo) && extracted.contains_key("manifest.json"));
    // Root holds the Nest to what it stages: a member that is neither in
    // the stream nor in the store refuses the update.
    let refused = verify_staged_file(
        &target,
        limit,
        &fixture,
        &inbox.join("refused"),
        &Present::new(),
        &mut None,
    );
    assert!(refused.is_err());
    fs::remove_dir_all(inbox).unwrap();
}

fn verify_staged_file(
    target: &Path,
    limit: u64,
    fixture: &Fixture,
    cache: &Path,
    present: &Present,
    admitted: &mut Option<u64>,
) -> Result<closure::StagedCache> {
    closure::verify_staged(
        File::open(target)?,
        limit,
        &fixture.release,
        &fixture.key.verifying_key(),
        cache,
        present,
        |_, _, missing| {
            *admitted = Some(missing);
            Ok(())
        },
    )
}

#[tokio::test]
async fn an_older_archive_or_a_server_without_ranges_takes_the_whole_archive() {
    let mut fixture = Fixture::new();
    let key = fixture.key.verifying_key();
    let inbox = temporary("tiaris-members-whole");
    let present = Present::new();
    let compressed = zstd::stream::encode_all(&fixture.tar()[..], 3).unwrap();
    fixture.bind(&compressed);
    let (url, _, server) = serve(compressed, true, false, 0).await;
    let planned = plan(&fixture.release, &key, &url, true, &inbox, &present).await;
    server.abort();
    assert!(planned.unwrap().is_none());

    // The metadata comes from the start of a whole answer; a member cannot.
    let archive = raw_frame(&fixture.tar());
    fixture.bind(&archive);
    let source = &fixture.verify(&archive).unwrap().store_paths[1];
    let present = Present::from([(source.path.clone(), source.nar_hash.clone())]);
    let (url, seen, server) = serve(archive, false, false, 0).await;
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    plan.source.pause = Duration::ZERO;
    let error = stage(&plan, &inbox.join("attempt.members.tar"))
        .await
        .unwrap_err();
    server.abort();
    assert!(!error.is::<KeepTrying>());
    assert_eq!(seen.lock().unwrap().len(), 2 + WHOLE_ANSWERS as usize);
    fs::remove_dir_all(inbox).unwrap();
}

#[test]
fn the_running_system_is_read_from_every_path_info_shape() {
    let raw = [7u8; 32];
    let path = "/nix/store/00000000000000000000000000000000-system";
    let expected = Present::from([(path.to_string(), closure::nix_hash(&raw))]);
    let sri = format!("sha256-{}", STANDARD.encode(raw));
    for json in [
        serde_json::json!({ (path): { "narHash": sri } }),
        serde_json::json!({ (&path[11..]): { "narHash": sri } }),
        serde_json::json!([{ "path": path, "narHash": closure::nix_hash(&raw) }]),
    ] {
        assert_eq!(present(json.to_string().as_bytes()).unwrap(), expected);
    }
    assert!(present(b"{}").is_err());
}

/// The manifest says how far the metadata goes: the request after it asks
/// for the rest of the metadata and the first payload's header, at most a
/// block per member more, instead of fixed steps.
#[test]
fn the_manifest_sizes_the_rest_of_the_metadata_request() {
    let fixture = Fixture::new();
    let tar = fixture.tar();
    let end = metadata_end(&tar).unwrap().unwrap() as u64;
    let (_, manifest_length, _, _) = closure::header(tar[..512].try_into().unwrap()).unwrap();
    let manifest_end = 512 + manifest_length;
    assert_eq!(metadata_want(&tar[..300]), None);
    assert_eq!(
        metadata_want(&tar[..manifest_end as usize - 1]),
        Some(manifest_end)
    );
    let want = metadata_want(&tar[..manifest_end as usize]).unwrap();
    let members = fixture
        .members
        .iter()
        .filter(|(name, _)| name.ends_with(".narinfo"))
        .count() as u64;
    assert!(
        want >= end + 512 && want - (end + 512) < 512 * members,
        "{want} for metadata ending at {end}"
    );
}

/// Members run a few at a time, and every result comes back in its order.
#[tokio::test]
async fn members_are_fetched_a_few_at_a_time() {
    let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tasks: Vec<Pin<Box<dyn Future<Output = usize> + Send>>> = (0..10usize)
        .map(|index| {
            let (running, most) = (running.clone(), most.clone());
            Box::pin(async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                tokio::task::yield_now().await;
                running.fetch_sub(1, Ordering::SeqCst);
                index
            }) as Pin<Box<dyn Future<Output = usize> + Send>>
        })
        .collect();
    assert_eq!(
        at_most(AT_ONCE, tasks, |_| false).await,
        (0..10).collect::<Vec<_>>()
    );
    assert_eq!(most.load(Ordering::SeqCst), AT_ONCE);

    // A result that ends the fetch (a member that does not verify) starts
    // no further task.
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tasks: Vec<Pin<Box<dyn Future<Output = usize> + Send>>> = (0..10usize)
        .map(|index| {
            let started = started.clone();
            Box::pin(async move {
                started.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                index
            }) as Pin<Box<dyn Future<Output = usize> + Send>>
        })
        .collect();
    assert_eq!(
        at_most(AT_ONCE, tasks, |index| *index == 1).await,
        (0..AT_ONCE).collect::<Vec<_>>()
    );
    assert_eq!(started.load(Ordering::SeqCst), AT_ONCE);
}

/// Serves ranges of `archive` like [`serve`], but holds the first `wave`
/// requests and answers them last first, each once the client has read the
/// one before and closed it: members fetched at once arrive in the reverse
/// of their order.
async fn serve_last_first(archive: Vec<u8>, wave: usize) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/tiaris-nest-appliance-closure.tar.zst",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move {
        let (mut held, mut wave) = (Vec::new(), wave);
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let range = requested_range(&mut stream).await;
            let (first, last) = range.split_once('-').unwrap();
            let (first, last): (usize, usize) = (first.parse().unwrap(), last.parse().unwrap());
            held.push((first, last, stream));
            if held.len() < wave {
                continue;
            }
            wave = 1;
            held.sort_by_key(|(first, _, _)| std::cmp::Reverse(*first));
            for (first, last, mut stream) in held.drain(..) {
                let answer = partial_content(&archive, first, last, last + 1 - first);
                let _ = stream.write_all(&answer).await;
                let _ = stream.read(&mut [0; 1]).await;
            }
        }
    });
    (url, server)
}

/// Incompressible bytes.
fn noise(state: &mut u64, bytes: usize) -> Vec<u8> {
    (0..bytes)
        .map(|_| {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state as u8
        })
        .collect()
}

/// A Cloudflare edge answers its first range request for a new file with
/// the whole file and later ones with the range; a school's requests reach
/// more than one edge (release 2 of 23 November 2026 took the whole archive
/// after three such answers). The metadata is read from the start of a
/// whole answer; a member asks again, after a pause, until the range comes.
#[tokio::test]
async fn whole_answers_to_ranges_are_waited_out() {
    // More than the first metadata request, so a whole answer is cut short.
    let path = format!("/nix/store/{}-member", "2".repeat(32));
    let mut fixture = Fixture::with(&[(path.as_str(), noise(&mut 7, 1_200_000))]);
    let archive = raw_frame(&fixture.tar());
    fixture.bind(&archive);
    assert!(archive.len() as u64 > METADATA_STEP);
    let key = fixture.key.verifying_key();
    let manifest = fixture.verify(&archive).unwrap();
    // Only the system is missing.
    let present: Present = manifest.store_paths[1..]
        .iter()
        .map(|path| (path.path.clone(), path.nar_hash.clone()))
        .collect();
    let (url, seen, server) = serve(archive, true, false, 4).await;
    let inbox = temporary("tiaris-members-whole-answers");
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    plan.source.pause = Duration::ZERO;
    assert_eq!(plan.members(), 1);
    stage(&plan, &inbox.join("attempt.members.tar"))
        .await
        .unwrap();
    server.abort();
    // The metadata from the first whole answer, the member after three.
    assert_eq!(seen.lock().unwrap().len(), 5);
    fs::remove_dir_all(inbox).unwrap();
}

/// The headers that size the next metadata request are not verified yet: a
/// manifest header that claims gigabytes asks for at most `MAX_METADATA`,
/// and a reference too short for a store path ends the estimate.
#[test]
fn unverified_metadata_never_sizes_a_request_past_its_bound() {
    let header = |size: u64| {
        let mut header = tar::Header::new_ustar();
        header.set_path("manifest.json").unwrap();
        header.set_size(size);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        header.as_bytes().to_vec()
    };
    let claimed = 4 << 30;
    assert_eq!(metadata_want(&header(claimed)), Some(512 + claimed));
    assert_eq!(
        next_metadata_want(&header(claimed), METADATA_STEP, 8 << 30),
        MAX_METADATA
    );
    let manifest = serde_json::json!({"store_paths": [{
        "path": "/nix/store/00000000000000000000000000000000-system",
        "nar_hash": "sha256:x",
        "nar_size": 1,
        "references": ["short"],
    }]})
    .to_string();
    let mut prefix = header(manifest.len() as u64);
    prefix.extend(manifest.as_bytes());
    assert_eq!(metadata_want(&prefix), None);
}

/// Members fetched at once each land in their own place, whatever order
/// their bytes arrive in (0.2.183-dev.2: the staged stream was opened to
/// append, so they landed in the order they arrived and the update took the
/// whole archive). The archive has the real shape: payloads crossing 128 KiB
/// blocks, with the members the running system holds between the missing.
#[tokio::test]
async fn members_fetched_at_once_land_in_their_places() {
    // Incompressible, so each payload crosses a block.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut noise = |bytes: usize| noise(&mut state, bytes);
    let paths: Vec<String> = (2..10)
        .map(|digit| format!("/nix/store/{}-member", digit.to_string().repeat(32)))
        .collect();
    let extra: Vec<(&str, Vec<u8>)> = paths
        .iter()
        .zip(0..)
        .map(|(path, index)| (path.as_str(), noise(150_000 + index * 20_000)))
        .collect();
    let mut fixture = Fixture::with(&extra);
    let tar = fixture.tar();
    let archive = raw_frame(&tar);
    fixture.bind(&archive);
    let key = fixture.key.verifying_key();
    let manifest = fixture.verify(&archive).unwrap();
    // Hold system, source, and every other extra member so 4 missing members
    // are separated by >= 150 KiB gaps (larger than MAX_COALESCE_GAP) and
    // must be fetched concurrently.
    let present: Present = manifest
        .store_paths
        .iter()
        .enumerate()
        .filter(|(index, _)| *index < 2 || index % 2 == 1)
        .map(|(_, path)| (path.path.clone(), path.nar_hash.clone()))
        .collect();
    let (url, _, server) = serve(archive.clone(), true, false, 0).await;
    let inbox = temporary("tiaris-members-at-once");
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    assert_eq!(plan.members(), 4);
    let (url, server) = serve_last_first(archive, plan.members().min(AT_ONCE)).await;
    plan.source.url = url;
    let target = inbox.join("attempt.members.tar");
    tokio::time::timeout(Duration::from_secs(30), stage(&plan, &target))
        .await
        .expect("the members were fetched at once")
        .unwrap();
    server.abort();
    // The archive's tar stream without the payloads the system holds.
    let held: Vec<String> = present
        .keys()
        .map(|path| format!("nar/{}.nar.zst", &path[11..43]))
        .collect();
    let mut expected = Vec::new();
    for entry in tar::Archive::new(&tar[..]).entries().unwrap() {
        let entry = entry.unwrap();
        let name = entry.path().unwrap().to_string_lossy().into_owned();
        if !held.contains(&name) {
            let start = entry.raw_header_position() as usize;
            expected.extend(&tar[start..start + 512 + entry.size().div_ceil(512) as usize * 512]);
        }
    }
    expected.extend([0; 1024]);
    assert_eq!(fs::read(&target).unwrap(), expected);
    fs::remove_dir_all(inbox).unwrap();
}

/// An install leaves out only members whose whole closure it leaves out:
/// a member the ISO carries whose reference must be fetched is fetched too,
/// so every left out member can be copied over with its closure.
#[test]
fn an_install_leaves_out_only_members_whose_closure_it_holds() {
    let mut fixture = Fixture::new();
    let archive = raw_frame(&fixture.tar());
    fixture.bind(&archive);
    let manifest = fixture.verify(&archive).unwrap();
    let (system, source) = (&manifest.store_paths[0], &manifest.store_paths[1]);
    assert_eq!(system.references, vec![source.path.clone()]);
    let carries = |paths: &[&closure::StorePath]| -> Present {
        paths
            .iter()
            .map(|path| (path.path.clone(), path.nar_hash.clone()))
            .collect()
    };
    let system_only = carries(&[system]);
    // An update keeps what the running system holds.
    assert_eq!(held(&manifest, &system_only, false), system_only);
    assert!(held(&manifest, &system_only, true).is_empty());
    let both = carries(&[system, source]);
    assert_eq!(held(&manifest, &both, true), both);
    // A member with another NAR hash is not held.
    let mut changed = both.clone();
    changed.insert(source.path.clone(), system.nar_hash.clone());
    assert!(held(&manifest, &changed, true).is_empty());
}

#[tokio::test]
async fn nearby_small_members_coalesce_into_one_range_request_and_report_progress() {
    let mut paths: Vec<String> = (2..8)
        .map(|digit| format!("/nix/store/{}-small", digit.to_string().repeat(32)))
        .collect();
    // Place one large held path at the end so member fetches save >50% of bytes,
    // while 4 small wanted paths sit adjacent/near each other with one tiny held gap.
    paths.sort();
    let extra: Vec<(&str, Vec<u8>)> = paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let payload = if index == 5 {
                vec![b'L'; 300_000]
            } else {
                format!("small-payload-{index}").into_bytes()
            };
            (path.as_str(), payload)
        })
        .collect();
    let mut fixture = Fixture::with(&extra);
    let tar = fixture.tar();
    let archive = raw_frame(&tar);
    fixture.bind(&archive);
    let key = fixture.key.verifying_key();
    let manifest = fixture.verify(&archive).unwrap();
    // Hold the two base paths, one tiny middle path (gap <= MAX_COALESCE_GAP),
    // and the large trailing path so 4 small wanted members coalesce into 1 Range GET.
    let large_path = paths[5].as_str();
    let tiny_gap_path = paths[2].as_str();
    let present: Present = manifest
        .store_paths
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            matches!(index, 0 | 1) || entry.path == large_path || entry.path == tiny_gap_path
        })
        .map(|(_, path)| (path.path.clone(), path.nar_hash.clone()))
        .collect();
    let (url, seen, server) = serve(archive.clone(), true, false, 0).await;
    let inbox = temporary("tiaris-members-coalesce");
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    plan.source.pause = Duration::ZERO;
    assert_eq!(plan.members(), 4);
    let metadata_requests = seen.lock().unwrap().len();
    let target = inbox.join("coalesced.members.tar");
    let progress_samples = Arc::new(Mutex::new(Vec::new()));
    let samples = progress_samples.clone();
    stage_with_progress(&plan, &target, &move |received, total| {
        samples.lock().unwrap().push((received, total));
    })
    .await
    .unwrap();
    server.abort();
    // All 4 nearby small members were fetched in a single coalesced Range request.
    let member_requests = seen.lock().unwrap().len() - metadata_requests;
    assert_eq!(member_requests, 1);
    let samples = progress_samples.lock().unwrap();
    assert!(!samples.is_empty());
    assert_eq!(samples.last().copied(), Some((plan.bytes, plan.bytes)));
    assert!(samples.windows(2).all(|w| w[0].0 <= w[1].0));
    let limit = Layout::of(archive.len() as u64).unwrap().tar_bytes;
    let cache = inbox.join("cache");
    verify_staged_file(&target, limit, &fixture, &cache, &present, &mut None).unwrap();
    fs::remove_dir_all(inbox).unwrap();
}

#[tokio::test]
async fn verified_staged_members_serves_verified_entries_over_loopback() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let extra_path = format!("/nix/store/{}-streamed", "7".repeat(32));
    // Larger than INLINE_LIMIT (256 KiB) to exercise streaming NAR reads too.
    let big_payload = noise(&mut state, 320_000);
    let mut fixture = Fixture::with(&[(extra_path.as_str(), big_payload)]);
    let tar = fixture.tar();
    let archive = raw_frame(&tar);
    fixture.bind(&archive);
    let key = fixture.key.verifying_key();
    let manifest = fixture.verify(&archive).unwrap();
    let present: Present = manifest
        .store_paths
        .iter()
        .take(2)
        .map(|path| (path.path.clone(), path.nar_hash.clone()))
        .collect();
    let (url, _, server) = serve(archive.clone(), true, false, 0).await;
    let inbox = temporary("tiaris-members-loopback");
    let mut plan = plan(&fixture.release, &key, &url, true, &inbox, &present)
        .await
        .unwrap()
        .unwrap();
    plan.source.pause = Duration::ZERO;
    let target = inbox.join("loopback.members.tar");
    stage(&plan, &target).await.unwrap();
    server.abort();

    let (file, limit) = open_staged(&target, &fixture.release).unwrap();
    let staged = closure::verify_staged_stream(file, limit, &fixture.release, &key, &present)
        .expect("verify staged stream");
    let loopback = staged.serve_loopback().await.expect("start loopback cache");
    let client = reqwest::Client::new();

    // nix-cache-info
    let cache_info = client
        .get(format!("{}/nix-cache-info", loopback.url))
        .send()
        .await
        .unwrap();
    assert_eq!(cache_info.status(), reqwest::StatusCode::OK);
    assert!(
        cache_info
            .text()
            .await
            .unwrap()
            .contains("StoreDir: /nix/store")
    );

    // Verified narinfo and streamed nar.zst for the carried member
    let extra_entry = manifest
        .store_paths
        .iter()
        .find(|entry| entry.path == extra_path)
        .unwrap();
    let narinfo_resp = client
        .get(format!("{}/{}", loopback.url, extra_entry.narinfo))
        .send()
        .await
        .unwrap();
    assert_eq!(narinfo_resp.status(), reqwest::StatusCode::OK);
    let narinfo_body = narinfo_resp.text().await.unwrap();
    let nar_url = narinfo_body
        .lines()
        .find_map(|line| line.strip_prefix("URL: "))
        .unwrap()
        .trim();
    let nar_resp = client
        .get(format!("{}/{}", loopback.url, nar_url))
        .send()
        .await
        .unwrap();
    assert_eq!(nar_resp.status(), reqwest::StatusCode::OK);
    let nar_bytes = nar_resp.bytes().await.unwrap();
    assert!(!nar_bytes.is_empty());

    // Unknown and non-narinfo root paths return 404
    let missing = client
        .get(format!("{}/manifest.json", loopback.url))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

    loopback.finish(&staged).await.expect("finish loopback");
    fs::remove_dir_all(inbox).unwrap();
}
