"""Crash-recoverable NixOS profile update; protected STATE owns every decision."""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

import appliance_state
from appliance_state import (CONTROL, STATUS, INBOX, STATE, PROFILE, UID, GID, SOURCE_COPY,
    boot_entries, boot_entry, canonical, current, directory, drop_stale_entries, emit_status, firmware_entry,
    generation_for, load, maintenance_lock, read, remove, run, save, set_default, starts_live_generation, sync_dir)

PENDING = CONTROL / 'pending-system-generation.json'
PREPARE = CONTROL / 'system-prepare-intent.json'
COMMIT = CONTROL / 'system-commit-intent.json'
ROLLBACK = CONTROL / 'system-rollback-intent.json'
INSTALLED = CONTROL / 'appliance-release.json'
KNOWN = CONTROL / 'known-good-system.json'
RETIRING = CONTROL / 'retiring-generations.json'
REQUEST = INBOX / 'appliance-update-request.json'
ROOM = INBOX / 'appliance-update-room.json'
ROOTS = Path('/nix/var/nix/gcroots/tiaris-appliance')
STAGING = Path('/var/cache/tiaris-nest/appliance-updates')


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        if not 0 < size <= 512 * 1024 ** 2:
            raise ValueError('invalid boot payload size')
        observed = 0
        while block := stream.read(1024 * 1024):
            observed += len(block)
            if observed > size:
                raise ValueError('boot payload changed during validation')
            digest.update(block)
        if observed != size:
            raise ValueError('boot payload changed during validation')
    return digest.digest()


def verify_boot_entry(generation, toplevel, entries=None):
    """The id of the entry that starts this generation, once its kernel and
    initrd on the ESP are exactly the signed system's."""
    row = boot_entry(generation, toplevel, entries)
    boot = row['path'].parents[2]
    fields = row['fields']
    if (len(fields.get('linux', [])) != 1 or not 1 <= len(fields.get('initrd', [])) <= 4
            or len(fields.get('options', [])) != 1 or 'efi' in fields
            or ('init=' + toplevel + '/init') not in fields['options'][0].split()):
        raise ValueError('boot entry does not select the exact signed system')
    def payload(value):
        relative = Path(value)
        if not value.startswith('/EFI/nixos/') or '..' in relative.parts or '.' in relative.parts:
            raise ValueError('unsafe boot payload path')
        result = boot / value.lstrip('/')
        if not result.is_file() or result.resolve() != result.absolute():
            raise ValueError('boot payload is missing or linked outside ESP')
        return file_digest(result)
    if payload(fields['linux'][0]) != file_digest(Path(toplevel) / 'kernel'):
        raise ValueError('boot kernel differs from signed system')
    initrds = [payload(value) for value in fields['initrd']]
    if file_digest(Path(toplevel) / 'initrd') not in initrds:
        raise ValueError('boot initrd differs from signed system')
    return row['id']


def observed_system_versions():
    bootctl = run('/run/current-system/sw/bin/bootctl', '--version').splitlines()[0].split()
    if len(bootctl) < 2 or bootctl[0] != 'systemd':
        raise ValueError('unknown bootloader version output')
    package = bootctl[2].strip('()') if len(bootctl) >= 3 else ''
    boot_version = package if re.fullmatch(r'[0-9]+(?:\.[0-9]+)*', package) else bootctl[1]
    return {'kernel': run('uname', '-r'), 'systemd-boot': boot_version,
        'nix': run('/run/current-system/sw/bin/nix', '--version').split()[-1],
        'tiaris-nest': run('/run/current-system/sw/bin/tiaris-nest', '--version').split()[-1]}


def verify_observed_versions(expected):
    for field, value in observed_system_versions().items():
        if value != expected[field]:
            raise ValueError('booted ' + field + ' version differs from signed system')


NIX32 = '0123456789abcdfghijklmnpqrsvwxyz'


def nar_hash_bytes(value):
    """A NAR SHA-256 in SRI, hex or Nix base32 form, as its 32 raw bytes."""
    if value.startswith('sha256-'):
        raw = base64.b64decode(value[len('sha256-'):], validate=True)
    elif value.startswith('sha256:') and re.fullmatch(r'[0-9a-f]{64}', value[len('sha256:'):]):
        raw = bytes.fromhex(value[len('sha256:'):])
    elif value.startswith('sha256:') and len(value) == len('sha256:') + 52:
        decoded = bytearray(32)
        for n, char in enumerate(reversed(value[len('sha256:'):])):
            digit = NIX32.index(char)
            i, j = divmod(n * 5, 8)
            decoded[i] |= (digit << j) & 0xff
            if i < 31:
                decoded[i + 1] |= digit >> (8 - j)
            elif digit >> (8 - j):
                raise ValueError('invalid Nix base32 NAR hash')
        raw = bytes(decoded)
    else:
        raise ValueError('unsupported NAR hash')
    if len(raw) != 32:
        raise ValueError('NAR hash is not SHA-256')
    return raw


def release_nar_hashes(cache):
    """StorePath -> NarHash of every narinfo in the root-verified release cache."""
    hashes = {}
    for path in cache.glob('*.narinfo'):
        fields = {}
        for line in read(path, maximum=1024 * 1024).decode().splitlines():
            key, separator, value = line.partition(': ')
            if separator:
                fields[key] = value
        hashes[fields['StorePath']] = nar_hash_bytes(fields['NarHash'])
    return hashes


def verify_store_closure(cache, toplevel):
    """Only the release key decides what the appliance activates. `nix copy`
    skips a closure member that is already valid in the store, whoever put
    it there: Nix's daemon also trusts the Nest's own cache key (its
    self-substituter), which the tiaris-nest service user holds. Refuse the
    candidate unless every installed member's content is the release's."""
    expected = release_nar_hashes(cache)
    listed = json.loads(run('nix', '--extra-experimental-features', 'nix-command', 'path-info',
                            '--json', '--recursive', '--offline', toplevel, timeout=600))
    rows = listed.items() if isinstance(listed, dict) else ((row.get('path'), row) for row in listed)
    members = set()
    for path, info in rows:
        if isinstance(path, str) and not path.startswith('/'):
            path = '/nix/store/' + path
        if path not in expected or not info or nar_hash_bytes(info['narHash']) != expected[path]:
            raise ValueError('installed closure member differs from the signed release: ' + str(path))
        members.add(path)
    if toplevel not in members:
        raise ValueError('installed closure does not contain the signed release toplevel')


ATTEMPT = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'


def safe_attempt(value):
    if not isinstance(value, str) or not re.fullmatch(ATTEMPT, value):
        raise ValueError('invalid attempt identity')
    return value


def pin(toplevel, name):
    directory(ROOTS, 0o755, gid=0)
    path = ROOTS / name
    if path.is_symlink():
        if str(path.resolve()) != toplevel:
            raise ValueError('conflicting protected store root')
    elif path.exists():
        raise ValueError('unsafe protected store root')
    else:
        path.symlink_to(toplevel)
        sync_dir(ROOTS)


def keep_source_bootable(source):
    """Before the candidate's boot loader installer runs, the firmware
    default becomes a copy of the source's entry under a name no NixOS
    installer removes: NixOS 26.11's installer renames every entry, the
    source's too, and an EFI default naming a file that is gone would start
    the installer's own default, the candidate."""
    row = boot_entry(source['system_generation'], source['system_toplevel'])
    if row['id'] != SOURCE_COPY:
        entries = row['path'].parent
        body = read(row['path'], maximum=64 * 1024)
        temporary = entries / ('.' + SOURCE_COPY + '.tmp')
        with temporary.open('wb') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, entries / SOURCE_COPY)
        sync_dir(entries)
    set_default(SOURCE_COPY)


def select_source(receipt):
    """Make the source's own entry, under the name its installer gave it
    last, the firmware default; the copy is then no longer needed."""
    row = boot_entry(receipt['source_generation'], receipt['source_toplevel'])
    set_default(row['id'])
    copy = row['path'].parent / SOURCE_COPY
    if row['id'] != SOURCE_COPY and copy.exists():
        copy.unlink()
        sync_dir(copy.parent)
    return row['id']


def restore_source(receipt):
    select_source(receipt)
    run('bootctl', 'set-oneshot', '')
    run('nix-env', '--profile', PROFILE, '--switch-generation', receipt['source_generation'])
    if str(PROFILE.resolve()) != receipt['source_toplevel']:
        raise ValueError('source profile restore failed')


def prune_candidate(receipt, keep_prepared=False):
    """Remove the candidate's generation and boot entry, and the store root
    of its prepared closure unless the update goes on waiting with it."""
    generation = receipt.get('candidate_generation')
    if generation:
        if generation == current()['system_generation']:
            raise ValueError('refusing to delete booted generation')
        run('nix-env', '--profile', PROFILE, '--delete-generations', generation)
        drop_stale_entries()
    if not keep_prepared:
        (ROOTS / ('pending-' + safe_attempt(receipt['attempt_id']))).unlink(missing_ok=True)
    if generation:
        (ROOTS / ('good-' + generation)).unlink(missing_ok=True)
    if ROOTS.exists():
        sync_dir(ROOTS)


def terminal_matches(receipt):
    try:
        status = load(STATUS / 'appliance-update-status.json')
    except FileNotFoundError:
        return False
    return (status.get('status') == 'succeeded' and status.get('stage') == 'committed'
            and all(status.get(key) == receipt.get(key) for key in ('attempt_id', 'target_release', 'source_revision', 'system_closure_sha256', 'system_toplevel'))
            and status.get('resulting_system_generation') == receipt.get('candidate_generation'))


def cleanup(receipt):
    attempt = safe_attempt(receipt['attempt_id'])
    try:
        request = load(REQUEST, owner=UID)
    except FileNotFoundError:
        request = None
    if request and request.get('attempt_id') != attempt:
        raise ValueError('inbox changed before terminal cleanup')
    if request:
        remove(REQUEST)
    # The archive, or the members by store path: unlink the exact untrusted
    # basenames, never follow them.
    for name in (attempt + '.tar.zst', attempt + '.members.tar'):
        (STAGING / 'inbox' / name).unlink(missing_ok=True)
    if (STAGING / 'inbox').exists():
        sync_dir(STAGING / 'inbox')
    for staging in (STAGING / 'private' / attempt, CONTROL / 'appliance-updates' / attempt):
        if staging.exists():
            if staging.is_symlink() or staging.stat().st_uid != 0:
                raise ValueError('unsafe root staging cleanup')
            shutil.rmtree(staging)
            sync_dir(staging.parent)


def clear_transaction(receipt):
    # Keep the sealed authority until every auxiliary intent and root is gone.
    # A crash during cleanup can then always replay the durable terminal result.
    for path in (PREPARE, COMMIT, ROLLBACK):
        remove(path)
    (ROOTS / ('pending-' + safe_attempt(receipt['attempt_id']))).unlink(missing_ok=True)
    if ROOTS.exists():
        sync_dir(ROOTS)
    remove(PENDING)


def known_good(identity, installed):
    return {**identity, 'release': installed['release'], 'system_closure_sha256': installed['system_closure_sha256']}


def recover_boot():
    """At every start, before the Nest's services: finish or undo the
    update this start belongs to. Retiring what a renamed boot entry left
    unable to start (`sweep`) is optional and runs on its own, after the
    commit: a slow EFI partition must not hold back the Nest's services."""
    recover_transaction()


def recover_transaction():
    booted = current()
    if not PENDING.exists():
        if PREPARE.exists():
            receipt = load(PREPARE)
            if booted['system_toplevel'] != receipt['source_toplevel']:
                raise ValueError('unsealed candidate boot is forbidden')
            if not receipt.get('candidate_generation'):
                # A crash may occur after profile creation but before its number
                # reaches the intent. Discover only the exact sealed target.
                try:
                    candidate = generation_for(receipt['system_toplevel'])
                except ValueError:
                    candidate = None
                if candidate and candidate != receipt['source_generation']:
                    receipt.update(candidate_generation=candidate)
            restore_source(receipt)
            prune_candidate(receipt)
            emit_status(receipt, 'failed', 'interrupted_preparation', 'preparation_interrupted', booted['system_generation'])
            cleanup(receipt)
            remove(PREPARE)
        if not KNOWN.exists():
            installed = load(INSTALLED)
            if installed['system_toplevel'] != booted['system_toplevel']:
                raise ValueError('initial installed system receipt differs from boot')
            set_default(booted['loader_entry'])
            save(KNOWN, {'schema': 'tiaris.nest.known-good-system.v3', 'generations': [known_good(booted, installed)]})
            pin(booted['system_toplevel'], 'good-' + booted['system_generation'])
        return
    receipt = load(PENDING)
    if receipt['schema'] != 'tiaris.nest.pending-system-generation.v3':
        raise ValueError('unknown pending generation schema')
    safe_attempt(receipt['attempt_id'])
    if terminal_matches(receipt):
        # Completed durable success wins over a later manual retained boot.
        set_default(boot_entry(receipt['candidate_generation'], receipt['system_toplevel'])['id'])
        cleanup(receipt)
        clear_transaction(receipt)
        return
    if booted['system_toplevel'] == receipt['system_toplevel']:
        if booted['system_generation'] != receipt['candidate_generation']:
            raise ValueError('candidate profile identity differs')
        emit_status(receipt, 'health_checking', 'booted_candidate')
        return
    if booted['system_toplevel'] != receipt['source_toplevel']:
        raise ValueError('booted neither sealed candidate nor predecessor')
    reason = 'candidate_boot_failed'
    if ROLLBACK.exists():
        intent = load(ROLLBACK)
        if intent.get('pending_sha256') != hashlib.sha256(read(PENDING)).hexdigest():
            raise ValueError('rollback intent differs from pending seal')
        reason = intent['reason']
    restore_source(receipt)
    save(INSTALLED, receipt['source_installed'])
    save(KNOWN, receipt['source_known_good'])
    prune_candidate(receipt)
    emit_status(receipt, 'rolled_back', 'boot_fallback', reason, booted['system_generation'])
    cleanup(receipt)
    clear_transaction(receipt)


SOURCE_NEST = Path('/run/current-system/sw/bin/tiaris-nest')
INVENTORY = Path('/usr/share/tiaris-nest/sqlite-migrations.json')
PROFILES = Path('/nix/var/nix/profiles')


class DatabaseIncompatible(ValueError):
    """The candidate's schema would strand a release that must keep running."""


def schema_changes(verified):
    """Whether the candidate carries another SQLite migration inventory."""
    installed = hashlib.sha256(read(INVENTORY, maximum=16 * 1024 ** 2)).hexdigest()
    return installed != verified['sqlite_migrations_sha256']


def opens_rollback(binary, database):
    """Whether one release still runs on the rehearsed database (exit 0).
    A release older than schema evolution does not know the option: no."""
    try:
        result = subprocess.run([str(binary), 'verify-appliance-database', '--database', str(database),
                                 '--rollback-target'], capture_output=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def rehearse_database(verified, cache):
    """A schema-changing candidate first migrates a private copy of the root
    snapshot; the running release must then still start, read and write on
    that copy, because a rollback after the candidate's first boot runs it on
    the migrated live database (docs/sqlite-schema-evolution.md). Returns the
    other retained generations that could not: they must leave the boot menu
    before the candidate touches the live database."""
    backup = cache.parent / 'database-compatibility.sqlite'
    rehearsal = cache.parent / 'database-rehearsal.sqlite'
    candidate = Path(verified['system_toplevel']) / 'sw/bin/tiaris-nest'
    try:
        run(candidate, 'rehearse-appliance-database', '--database', backup, '--output', rehearsal, timeout=600)
    except subprocess.CalledProcessError:
        raise DatabaseIncompatible('candidate cannot migrate a copy of the database') from None
    if not opens_rollback(SOURCE_NEST, rehearsal):
        raise DatabaseIncompatible('running release cannot run on the migrated copy')
    source = current()['system_generation']
    retire = [row for row in load(KNOWN)['generations'] if row['system_generation'] != source
              and not opens_rollback(Path(row['system_toplevel']) / 'sw/bin/tiaris-nest', rehearsal)]
    rehearsal.unlink()
    sync_dir(rehearsal.parent)
    return retire


def journaled():
    """What a retirement cut off half-way was removing (`retire_generations`)."""
    try:
        return [row for row in load(RETIRING)['generations']
                if re.fullmatch('[1-9][0-9]*', row.get('system_generation', ''))]
    except FileNotFoundError:
        return []


def drop_root(generation, toplevel):
    """The store root of a retained generation, unless it roots another
    system now (Nix gave the number again)."""
    root = ROOTS / ('good-' + generation)
    if root.is_symlink() and (not toplevel or os.readlink(root) == toplevel):
        root.unlink()


def retire_generations(rows):
    """Remove retained generations that could not run after the update: on
    the candidate's database schema (`rehearse_database`), or from an entry
    its installer renames (`stranded_generations`). The journal comes first:
    a generation without a record is known only by its profile link, which
    goes before its store root, so a cut in between still knows the root.
    Pruning before the record keeps this idempotent: a crash repeats the same
    removal, and a crash after it leaves nothing bootable behind. Only
    between updates: older update code restores the records an open update
    sealed, which must still name what exists (`sweep_stranded`)."""
    if not rows:
        return
    source = current()['system_generation']
    rows = [{'system_generation': row['system_generation'], 'system_toplevel': row.get('system_toplevel')}
            for row in rows]
    for row in rows:
        generation = row['system_generation']
        if generation == source or not re.fullmatch('[1-9][0-9]*', generation):
            raise ValueError('refusing to retire the booted or an invalid generation')
    pending = {row['system_generation'] for row in rows}
    save(RETIRING, {'schema': 'tiaris.nest.retiring-generations.v1',
                    'generations': rows + [row for row in journaled() if row['system_generation'] not in pending]})
    for row in rows:
        generation = row['system_generation']
        link = PROFILES / ('system-' + generation + '-link')
        # A number Nix gave again to another system is not this generation.
        if link.is_symlink() and (not row['system_toplevel'] or str(link.resolve()) == row['system_toplevel']):
            run('nix-env', '--profile', PROFILE, '--delete-generations', generation)
        drop_root(generation, row['system_toplevel'])
    if ROOTS.exists():
        sync_dir(ROOTS)
    # Its record goes last: until then every start finds it again.
    drop_stale_entries()
    known = load(KNOWN)
    save(KNOWN, {'schema': known['schema'],
                 'generations': [row for row in known['generations'] if row['system_generation'] not in pending]})
    left = [row for row in journaled() if row['system_generation'] not in pending]
    if left:
        save(RETIRING, {'schema': 'tiaris.nest.retiring-generations.v1', 'generations': left})
    else:
        remove(RETIRING)
    print('Retired generations that could not run after this update: ' + ', '.join(sorted(pending)), flush=True)


# The first release whose start-up code finds its boot entry under NixOS
# 26.11's names too (R1, commit fabe5ce). An older release reads only
# `nixos-generation-N.conf`: started from an entry a 26.11 installer renamed,
# its start-up checks fail and the Nest service, web server and SSH never
# start. Development releases count by their number (0.2.207-dev.1 is 0.2.207).
ENTRY_NAME_READERS = (0, 2, 207)
RELEASE_NUMBER = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:[-+][0-9A-Za-z.+-]*)?')


def reads_entry_names(row):
    """Whether a retained generation's release starts from any entry name.
    A row that does not say its release cannot vouch for it."""
    release = row.get('release')
    release_id = release.get('release_id') if isinstance(release, dict) else None
    match = RELEASE_NUMBER.fullmatch(release_id) if isinstance(release_id, str) else None
    return bool(match) and tuple(int(part) for part in match.groups()) >= ENTRY_NAME_READERS


def stranded_generations(rows, booted):
    """Retained generations, other than the booted one, that a renamed boot
    entry would leave unable to start their services. They leave the boot
    menu: a generation is kept only where it boots. The previous release
    (the update's source, R1 or later: release/minimum-source-release) stays."""
    return [row for row in rows if row['system_generation'] != booted and not reads_entry_names(row)]


# What a Nest system's activation installs as its release (module.nix,
# tiaris-nest-public-assets), in every release.
RELEASE_INSTALL = re.compile(rb'(\S+-nest-system-inputs\.json) /usr/share/tiaris-nest/appliance-release\.json')


def store_text(path, maximum):
    """A file of the root-owned, read-only store. The store may hard-link
    identical files, so `read`'s single-link check does not apply."""
    with open(path, 'rb') as stream:
        body = stream.read(maximum + 1)
    if len(body) > maximum:
        raise ValueError('store file too large: ' + str(path))
    return body


def system_release(toplevel):
    """The release id a Nest system was built as, read from the system
    itself, or None when it does not say."""
    try:
        paths = {match.decode() for match in RELEASE_INSTALL.findall(store_text(Path(toplevel) / 'activate', 16 * 1024 ** 2))}
        if len(paths) != 1:
            return None
        path = paths.pop()
        if not appliance_state.STORE_PATH.fullmatch(path):
            return None
        release_id = json.loads(store_text(path, 64 * 1024)).get('release_id')
    except (OSError, ValueError, UnicodeDecodeError, AttributeError):
        return None
    return release_id if isinstance(release_id, str) else None


def protected_generations():
    """What retirement never touches: the running generation, the committed
    one, and an open update's source (its way back) and candidate."""
    keep = {current()['system_generation']}
    for path, fields in ((INSTALLED, ('system_generation',)),
                         (PENDING, ('source_generation', 'candidate_generation')),
                         (PREPARE, ('source_generation', 'candidate_generation'))):
        if path.exists():
            value = load(path)
            keep.update(value[field] for field in fields if isinstance(value.get(field), str))
    return keep


def stranded(protect):
    """Every generation, other than `protect`, whose release cannot start
    from a renamed entry: by its record, and, for a generation without one
    (update code that dropped the record first and was cut off), by the
    release its system installs. A generation that says nothing stays."""
    known = load(KNOWN)['generations'] if KNOWN.exists() else []
    rows = [row for row in known if row['system_generation'] not in protect and not reads_entry_names(row)]
    recorded = {row['system_generation'] for row in known}
    for link in sorted(PROFILES.glob('system-*-link')):
        match = re.fullmatch('system-([1-9][0-9]*)-link', link.name)
        if not match or not link.is_symlink() or match.group(1) in recorded | protect:
            continue
        toplevel = str(link.resolve())
        release_id = system_release(toplevel)
        if release_id is not None and not reads_entry_names({'release': {'release_id': release_id}}):
            rows.append({'system_generation': match.group(1), 'system_toplevel': toplevel})
    return rows


def update_open():
    """Whether an update is armed or being armed. Its seal holds the records
    the update's source restores when the candidate fails, and older update
    code (0.2.213 and before) restores them as they were."""
    return PENDING.exists() or PREPARE.exists()


def hide_stranded(rows):
    """Take stranded generations off the boot menu and leave them otherwise
    whole: their entries go, nothing else. The next installer writes them
    again; the next pass between updates retires them."""
    hidden = {row['system_generation'] for row in rows}
    removed = False
    for row in boot_entries():
        if row['id'] != SOURCE_COPY and row['generation'] in hidden:
            row['path'].unlink(missing_ok=True)
            removed = True
    if removed:
        sync_dir(appliance_state.ENTRIES)
        print('Hid generations that cannot start from the boot menu until the update ends: '
              + ', '.join(sorted(hidden)), flush=True)


def forget_gone(protect):
    """Drop the records of generations that are gone: a record restored from
    an update's seal may still name one. Never those of `protect`."""
    if not KNOWN.exists():
        return
    known = load(KNOWN)
    live = [row for row in known['generations'] if row['system_generation'] in protect or starts_live_generation(
        {'generation': row['system_generation'], 'toplevel': row.get('system_toplevel')})]
    if len(live) != len(known['generations']):
        save(KNOWN, {**known, 'generations': live})


def sweep_stranded():
    """After every commit and start, and daily: retire the generations a
    renamed entry left unable to start, and the entries of generations that
    are gone, which an interrupted retirement leaves. The update that armed
    the crossing may have run older code that kept them, and a power cut may
    stop a retirement half-way; each pass finishes what the last one left.
    While an update is open the generations only leave the boot menu: older
    update code restores records that must still name them. A failure waits
    for the next pass."""
    try:
        protect = protected_generations()
        if update_open():
            hide_stranded(stranded(protect))
            return
        retire_generations([row for row in journaled() if row['system_generation'] not in protect])
        retire_generations(stranded(protect))
        if any(row['id'] != SOURCE_COPY and not starts_live_generation(row) for row in boot_entries()):
            drop_stale_entries()
        forget_gone(protect)
    except Exception as error:
        print('Retiring generations that cannot start waits for the next pass: '
              + type(error).__name__ + ': ' + str(error), flush=True)


SWEEP_LOCK_WAIT = 600


def sweep():
    """The sweep's own unit, after the commit at every start and once a
    commit asks for it. It waits a while for the update or the garbage
    collection to let go of the maintenance lock, then leaves it to the
    next pass."""
    deadline = time.monotonic() + SWEEP_LOCK_WAIT
    while True:
        try:
            with maintenance_lock():
                sweep_stranded()
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                print('Retiring generations that cannot start waits for the next pass: '
                      'the Nest is busy with maintenance.', flush=True)
                return
            time.sleep(5)


def request_sweep():
    run('systemctl', '--no-block', 'start', 'tiaris-nest-generation-sweep.service')


class BootPartitionFull(ValueError):
    """The EFI partition has no room for another kernel and initrd."""


def boot_space():
    # Nothing to free here first: at every switch NixOS's boot loader
    # installer removes the kernels and initrds that no kept generation
    # names, before it copies new ones (system.nix keeps four generations).
    if shutil.disk_usage('/boot').free < 256 * 1024 ** 2:
        raise BootPartitionFull('insufficient_esp_space')


VERIFY = ('/usr/bin/tiaris-nest', 'verify-appliance-update')
GIB = 1024 ** 3


def collect_garbage():
    for row in load(KNOWN)['generations']:
        pin(row['system_toplevel'], 'good-' + row['system_generation'])
    run('nix-store', '--gc', timeout=3600)


def make_room(required, collect=True):
    """Free disk space before an update is refused for it, until `required`
    bytes are free: the Nest drops cache files that nothing needs kept (its
    own retention, asked for more room), then the store's garbage goes, as
    in the daily collection, unless this attempt collected it before
    (`collect`). Both are best effort: the verifier looks again. Returns
    whether the collection ran now."""
    # The cache and its inventory belong to the Nest service user.
    retention = ['setpriv', '--reuid', str(UID), '--regid', str(GID), '--clear-groups',
                 '/usr/bin/tiaris-nest', 'free-cache-space', '--available-bytes', str(required)]
    steps = [('cache retention', lambda: run(*retention, timeout=1800))]
    if collect:
        steps.append(('garbage collection', collect_garbage))
    collected = False
    for name, free in steps:
        short = required - shutil.disk_usage('/nix/store').free
        if short <= 0:
            break
        print(f'The update needs {required / GIB:.1f} GiB of free disk space, {short / GIB:.1f} GiB '
              f'more than there is: making room by {name}.', flush=True)
        collected = name == 'garbage collection'
        try:
            free()
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f'Making room by {name} failed: {type(error).__name__}', flush=True)
    return collected


def make_download_room():
    """The Nest service asks for room when the disk is too full even for an
    update's download. It stages the update only once the archive is there,
    so `prepare` never sees that one. Free space as for an update that does
    not fit: the service's next try finds room, or the attempt ends here
    with the reason `insufficient_store_space`, as it would later."""
    if not ROOM.exists():
        return
    with maintenance_lock():
        try:
            # A staged update goes first; preparing it makes its own room.
            if any(path.exists() for path in (REQUEST, PENDING, PREPARE, COMMIT, ROLLBACK)):
                return
            request = load(ROOM, owner=UID, maximum=256 * 1024)
            identity = request_identity(request)
            required = request['required_available_bytes']
            if type(required) is not int or not 0 < required <= 1024 * GIB:
                raise ValueError('invalid room request')
            make_room(required)
            if shutil.disk_usage('/nix/store').free < required:
                print('The update is refused: the disk has too little free space to download it, '
                      'also after making room.', flush=True)
                emit_status(identity, 'failed', 'verification_failed', 'insufficient_store_space',
                            current()['system_generation'])
        finally:
            remove(ROOM)


def verified_cache():
    """The private cache the root verifier extracts from the staged update.
    Short of disk space the verifier changes nothing and says how many bytes
    must be free (exit 75). Make room and ask again: once for its private
    copy of the archive, once for what the archive's manifest says the
    update needs (its extracted cache and the store paths it misses). The
    store's garbage goes once: nothing becomes garbage between the two. Told
    that space was freed, the verifier ends the attempt itself, with the
    reason `insufficient_store_space`."""
    collect = True
    for space_freed in (False, False, True):
        command = [*VERIFY, '--space-freed'] if space_freed else list(VERIFY)
        result = subprocess.run(command, text=True, capture_output=True, timeout=4 * 3600)
        if result.returncode != 75:
            break
        if make_room(int(result.stdout.strip()), collect):
            collect = False
    if result.returncode:
        if 'insufficient_store_space' in result.stderr:
            print('The update is refused: the disk has too little free space for it, '
                  'also after making room.', flush=True)
        raise subprocess.CalledProcessError(result.returncode, command, result.stdout, result.stderr)
    return Path(result.stdout.strip())


WINDOW = '/usr/lib/tiaris-nest/tiaris-nest-appliance-update-window'
PREPARED_SCHEMA = 'tiaris.nest.prepared-appliance-update.v1'


def prepared_receipt_path(attempt):
    return CONTROL / 'appliance-updates' / safe_attempt(attempt) / 'prepared-update.json'


def waiting_for():
    """None when the signed policy lets the update start now, else the stage
    it waits in: the Nest being busy (`nest_busy`); and why, in plain words,
    as the policy check said it (its last line)."""
    result = subprocess.run([WINDOW, str(CONTROL / 'install-plan.json')], timeout=30,
                            capture_output=True, text=True)
    if result.returncode not in (0, 75):
        raise ValueError('invalid update policy')
    lines = result.stdout.strip().splitlines()
    waiting = None if result.returncode == 0 else 'nest_busy'
    return waiting, lines[-1] if len(lines) > (waiting is not None) else ''


def prepared_update():
    """The prepared receipt of the exact current request on the exact running
    system, with its imported closure still rooted; else None. `prepare`
    checked that closure against the signed release after rooting it, and
    the root keeps every member as it was checked: activation does not
    check it again."""
    try:
        body = read(REQUEST, owner=UID, maximum=256 * 1024)
        attempt = safe_attempt(json.loads(body)['attempt_id'])
        prepared = load(prepared_receipt_path(attempt))
        source = current()
        root = ROOTS / ('pending-' + attempt)
        if (prepared['schema'] != PREPARED_SCHEMA
                or prepared['attempt_id'] != attempt
                or prepared['request_sha256'] != hashlib.sha256(body).hexdigest()
                or prepared['source_system_generation'] != source['system_generation']
                or prepared['source_system_toplevel'] != source['system_toplevel']
                or prepared['cache_path'] != str(STAGING / 'private' / attempt / 'cache')
                or not root.is_symlink() or str(root.resolve()) != prepared['system_toplevel']
                or not Path(prepared['system_toplevel']).is_dir()
                or not isinstance(prepared['retire_generations'], list)):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return prepared


def last_report(attempt):
    """This attempt's last status report, else an empty one."""
    try:
        status = load(STATUS / 'appliance-update-status.json')
    except (OSError, ValueError):
        return {}
    return status if status.get('attempt_id') == attempt else {}


def started(attempt):
    """Whether this attempt already reported activation. Reports only move
    forward, so after a crash it never goes back to waiting."""
    return last_report(attempt).get('status') == 'preparing'


def request_identity(request):
    """Status fields of the untrusted request, only to report progress."""
    release = request['release']
    return {'attempt_id': safe_attempt(request['attempt_id']), 'target_release': release['release_id'],
            'source_revision': release['source_revision'], 'system_closure_sha256': release['system_closure']['sha256'],
            'system_toplevel': release['system_toplevel']}


def prepare():
    """Everything slow happens while the running release keeps serving:
    verify the signed bundle, import and root its closure, check it against
    the release and rehearse the database. Nothing here touches boot state."""
    identity = request_identity(load(REQUEST, owner=UID, maximum=256 * 1024))
    if not started(identity['attempt_id']):
        emit_status(identity, 'waiting_window', 'preparing_ahead')
    # Root verifier revalidates signature, exact inbox inode/archive, complete
    # NAR graph, live SQLite and signed policy before yielding private cache.
    cache = verified_cache()
    attempt = safe_attempt(cache.parent.name)
    if cache != STAGING / 'private' / attempt / 'cache':
        raise ValueError('invalid verified update cache path')
    verified = load(CONTROL / 'appliance-updates' / attempt / 'verified-update.json')
    attempt = safe_attempt(verified['attempt_id'])
    if (verified['schema'] != 'tiaris.nest.verified-appliance-update.v3'
            or cache != STAGING / 'private' / attempt / 'cache'
            or verified['cache_path'] != str(cache)):
        raise ValueError('invalid verified update receipt')
    receipt = dict(verified)
    try:
        boot_space()
        run('nix', '--extra-experimental-features', 'nix-command', 'copy', '--from', 'file://' + str(cache),
            '--option', 'substituters', '', '--option', 'require-sigs', 'true', verified['system_toplevel'], timeout=4 * 3600)
        # Root the closure first so garbage collection cannot swap a
        # checked member, then check it before running anything from it.
        pin(verified['system_toplevel'], 'pending-' + attempt)
        try:
            verify_store_closure(cache, verified['system_toplevel'])
            if verified['database_backup'] != str(cache.parent / 'database-compatibility.sqlite'):
                raise ValueError('unexpected database compatibility backup')
            run(verified['system_toplevel'] + '/sw/bin/tiaris-nest', 'verify-appliance-database',
                '--database', verified['database_backup'], timeout=60)
            # Retirement waits for activation: an update that never starts
            # must not cost the boot menu its older generations.
            retire = rehearse_database(verified, cache) if schema_changes(verified) else []
        except Exception:
            (ROOTS / ('pending-' + attempt)).unlink(missing_ok=True)
            raise
    except Exception as error:
        reason = ('rollback_database_incompatible' if isinstance(error, DatabaseIncompatible)
                  else 'insufficient_esp_space' if isinstance(error, BootPartitionFull) else 'closure_import_failed')
        emit_status(receipt, 'failed', 'verification_failed', reason, current()['system_generation'])
        cleanup(receipt)
        raise
    prepared = {**verified, 'schema': PREPARED_SCHEMA, 'retire_generations': retire,
                'prepared_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    save(prepared_receipt_path(attempt), prepared)
    return prepared


def report_contact_wait(prepared):
    """An update that had started waits for Tiaris. Its report stays
    `preparing` (reports only move forward); the stage says what it waits
    for, and `stage` asks the update policy again before it goes on."""
    emit_status(prepared, 'preparing', 'no_manage_contact')
    print('Not restarting into the update yet, because the Nest lost Tiaris while it got ready.', flush=True)


def activate(prepared):
    """The short part: arm the prepared candidate as a one-shot boot and
    restart into it. The source stays the default. The Nest must still
    reach Tiaris before anything changes and again before the restart
    (`stage` looked first)."""
    attempt = safe_attempt(prepared['attempt_id'])
    receipt = {key: value for key, value in prepared.items() if key not in ('retire_generations', 'prepared_at')}
    receipt['schema'] = 'tiaris.nest.verified-appliance-update.v3'
    try:
        emit_status(receipt, 'preparing', 'activating')
        boot_space()
        if not contact_fresh():
            # Nothing is changed yet: without Tiaris the candidate could not
            # stay, so no generation leaves the boot menu for it.
            report_contact_wait(prepared)
            return
        # Before the candidate's installer renames their entries, the
        # generations whose release could not start from the new names go.
        retire = list(prepared['retire_generations'])
        retiring = {row['system_generation'] for row in retire}
        retire += [row for row in stranded(protected_generations()) if row['system_generation'] not in retiring]
        retire_generations(retire)
    except Exception as error:
        (ROOTS / ('pending-' + attempt)).unlink(missing_ok=True)
        reason = 'insufficient_esp_space' if isinstance(error, BootPartitionFull) else 'closure_import_failed'
        emit_status(receipt, 'failed', 'verification_failed', reason, current()['system_generation'])
        cleanup(receipt)
        raise
    try:
        source = current()
        receipt.update(schema='tiaris.nest.system-prepare-intent.v3', source_generation=source['system_generation'],
            source_toplevel=source['system_toplevel'], source_loader_entry=source['loader_entry'], source_installed=load(INSTALLED), source_known_good=load(KNOWN))
        save(PREPARE, receipt)
        # Persistent EFI override protects the source before Nix rewrites
        # loader.conf and, from NixOS 26.11 on, renames the entries.
        keep_source_bootable(source)
        run('nix-env', '--profile', PROFILE, '--set', receipt['system_toplevel'], timeout=300)
        generation = generation_for(receipt['system_toplevel'])
        if generation == source['system_generation']:
            raise ValueError('candidate generation did not advance')
        receipt.update(candidate_generation=generation)
        save(PREPARE, receipt)
        run(receipt['system_toplevel'] + '/bin/switch-to-configuration', 'boot', timeout=300)
        # Both entries by what they start: the installer may have named them
        # anew. The source's own entry is the default again.
        verify_boot_entry(receipt['source_generation'], receipt['source_toplevel'])
        receipt.update(source_loader_entry=select_source(receipt),
                       candidate_loader_entry=verify_boot_entry(generation, receipt['system_toplevel']))
        save(PREPARE, receipt)
        if not contact_fresh():
            # Arming takes a while and the link to Tiaris went meanwhile. The
            # candidate would not stay, so nothing is sealed: the Nest undoes
            # the arming, keeps the prepared update and waits with it.
            restore_source(receipt)
            prune_candidate(receipt, keep_prepared=True)
            remove(PREPARE)
            report_contact_wait(prepared)
            return
        # The candidate must answer network starts if this release does
        # (`await_health`); a Nest whose PXE is down still gets its update.
        receipt['source_pxe_active'] = pxe_active()
        receipt['schema'] = 'tiaris.nest.pending-system-generation.v3'
        receipt['prepared_boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        receipt['prepared_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        save(PENDING, receipt)
        run('bootctl', 'set-oneshot', receipt['candidate_loader_entry'])
        if (firmware_entry('LoaderEntryOneShot') != receipt['candidate_loader_entry']
                or firmware_entry('LoaderEntryDefault') != receipt['source_loader_entry']):
            raise ValueError('firmware one-shot candidate/source default readback differs')
        emit_status(receipt, 'rebooting', 'reboot_pending')
        os.sync()
        run('systemctl', '--no-block', 'reboot')
    except Exception:
        if PENDING.exists():
            # Once sealed, source boot owns terminal rollback and candidate cleanup.
            restore_source(receipt)
            emit_status(receipt, 'failed', 'arming_failed', 'candidate_arm_failed')
            recover_boot()
        elif PREPARE.exists():
            restore_source(receipt)
            prune_candidate(receipt)
            emit_status(receipt, 'failed', 'preparation_failed', 'candidate_prepare_failed', current()['system_generation'])
            cleanup(receipt)
            remove(PREPARE)
        else:
            (ROOTS / ('pending-' + attempt)).unlink(missing_ok=True)
            emit_status(receipt, 'failed', 'preparation_failed', 'candidate_prepare_failed', current()['system_generation'])
            cleanup(receipt)
        raise


def drop_prepared(owner=0):
    """Remove what preparing an earlier request left: its private copy, its
    receipts and the store root of its closure. Manage replaces a waiting
    update with a newer release, and the daemon swaps the request; preparing
    the new one starts from nothing."""
    for parent in (STAGING / 'private', CONTROL / 'appliance-updates'):
        if not parent.is_dir():
            continue
        for path in parent.iterdir():
            if not re.fullmatch(ATTEMPT, path.name):
                continue
            if path.is_symlink() or path.stat().st_uid != owner:
                raise ValueError('unsafe root staging cleanup')
            shutil.rmtree(path)
            sync_dir(parent)
    if ROOTS.is_dir():
        for root in ROOTS.glob('pending-*'):
            root.unlink()
        sync_dir(ROOTS)


def stage():
    """Prepare as soon as an update arrives, wait until the signed policy lets
    it start (Update now, the Nest being idle, or the night) and the Nest has
    just reached Tiaris, then switch. The candidate must reach Tiaris again
    before it stays (`commit`), so a Nest that is cut off keeps what it
    prepared and waits (`no_manage_contact`) instead of switching, failing
    that check and going back."""
    make_download_room()
    if not REQUEST.exists():
        return
    with maintenance_lock():
        if any(path.exists() for path in (PENDING, PREPARE, COMMIT, ROLLBACK)):
            raise ValueError('pending generation transaction requires recovery')
        prepared = prepared_update()
        if prepared is None:
            drop_prepared()
            prepared = prepare()
        attempt = prepared['attempt_id']
        report = last_report(attempt)
        began = report.get('status') == 'preparing'
        # Only an activation that a restart interrupted goes on without asking
        # the policy again. One that waited for Tiaris asks: the link may come
        # back in the middle of a school day.
        interrupted = began and report.get('stage') == 'activating'
        waiting, why = (None, 'it had started before the Nest restarted') if interrupted else waiting_for()
        if waiting is None and not contact_fresh():
            waiting, why = 'no_manage_contact', 'the Nest has not reached Tiaris in the last 90 seconds'
        # The journal says why the Nest starts its own update, and once per
        # release and stage why it does not yet.
        release = prepared.get('target_release') or 'the requested release'
        if waiting is None:
            print(f'Starting the update to {release}, because {why or "the update policy allows it"}.', flush=True)
        elif report.get('stage') != waiting:
            print(f'Not starting the update to {release} yet, because {why or waiting}.', flush=True)
        if waiting:
            # Reports only move forward: an update that began stays started.
            emit_status(prepared, 'preparing' if began else 'waiting_window', waiting)
            return
        activate(prepared)


BOOTSTRAP = '/usr/lib/tiaris-nest/tiaris-nest-bootstrap'


def effective_manage_origin(stored):
    """The origin the booted build serves for a recorded one: its own, or its
    single compiled legacy name (manage.cybex.net -> manage.tiaris.com)."""
    if not isinstance(stored, str) or not stored:
        return None
    result = subprocess.run([BOOTSTRAP, 'effective-manage-origin', stored],
                            text=True, capture_output=True, timeout=10)
    if result.returncode:
        return None
    return result.stdout.strip() or None


def contact_fresh():
    """Whether this Nest, as itself, reached its Tiaris in this boot at most
    90 seconds ago. The daemon records every report Tiaris accepted, about
    every 30 seconds. Anything unreadable is no contact."""
    try:
        value = load(STATE / 'agent/manage-contact.json', owner=UID, maximum=16384)
        identity = load(STATE / 'agent/manage-state.json', owner=UID)
        plan = load(CONTROL / 'provisioning-state.json')
        timestamp = datetime.datetime.fromisoformat(value['reported_at'].replace('Z', '+00:00'))
        age = (datetime.datetime.now(datetime.timezone.utc) - timestamp).total_seconds()
        return (value['schema'] == 'tiaris.nest.manage-contact.v1'
            and value['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            and value['device_id'] == identity['device_id']
            and value['public_key_fingerprint'] == identity['public_key_fingerprint']
            and value['manage_origin'] == effective_manage_origin(plan['manage_origin'])
            and 0 <= age <= 90)
    except Exception:
        return False


PXE_STATUS = Path('/run/tiaris-nest-pxe/status.json')


def pxe_active():
    """Whether the PXE supervisor said, at most 45 seconds ago, that this Nest
    answers network starts (what the Nest service reads for its health)."""
    try:
        status = load(PXE_STATUS, maximum=4096)
        return (status['schema'] == 'tiaris.nest.pxe-status.v1' and status['status'] == 'active'
                and 0 <= time.time() - status['checked_at'] <= 45)
    except Exception:
        return False


def local_health_ready(pxe_required=True):
    """Whether the Nest's own services run and it serves computers; and
    answers network starts, when that is asked of it."""
    try:
        for unit in ('tiaris-nest', 'tiaris-nest-first-boot', 'tiaris-nest-firewall', 'nginx', 'tftpd-hpa', 'nix-daemon', 'sshd'):
            if subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=5).returncode:
                return False
        run('curl', '--fail', '--silent', '--show-error', '--noproxy', '*', '--max-time', '10',
            'http://127.0.0.1:8080/healthz?tiaris_fresh=1' + ('' if pxe_required else '&tiaris_without_pxe=1'), timeout=12)
    except Exception:
        return False
    return True


class ManageContactFailed(RuntimeError):
    """The candidate is healthy by itself but did not reach Tiaris."""


def await_health(pxe_required=True):
    """The candidate stays once three checks in a row, within 210 seconds,
    found it healthy by itself and in fresh contact with Tiaris. It must
    answer network starts only if the release before it did (`pxe_required`):
    an update must not take PXE away, and a Nest whose PXE is down must
    still get the update that may repair it. When its own health held in the
    last three checks, only the contact was missing: the Nest reached Tiaris
    just before the switch (`activate`), so the candidate lost a working
    link."""
    deadline = time.monotonic() + 210
    healthy = reached = 0
    while time.monotonic() < deadline:
        healthy = healthy + 1 if local_health_ready(pxe_required) else 0
        reached = reached + 1 if healthy and contact_fresh() else 0
        if reached >= 3:
            return
        time.sleep(5)
    if healthy >= 3:
        raise ManageContactFailed('candidate did not reach Tiaris before the health deadline')
    raise RuntimeError('candidate health deadline expired')


def retain(receipt, installed):
    """The committed generation and the two before it stay. A retained
    generation whose release cannot start from a renamed entry does not
    count among them: the update's source may be older code that kept it
    (0.2.211 kept 0.2.205). It stays recorded until `sweep_stranded`, right
    after the commit (`request_sweep`) or at a later start, removed its
    generation, store root and entries."""
    rows = load(KNOWN)['generations']
    selected = known_good(current(), installed)
    rows = [selected] + [row for row in rows if row['system_generation'] != selected['system_generation']]
    stranded_rows = stranded_generations(rows, selected['system_generation'])
    rows = [row for row in rows if row not in stranded_rows]
    keep, obsolete = rows[:3], rows[3:]
    save(KNOWN, {'schema': 'tiaris.nest.known-good-system.v3', 'generations': keep + stranded_rows})
    for row in keep:
        pin(row['system_toplevel'], 'good-' + row['system_generation'])
    return obsolete


def prune_obsolete(obsolete):
    for row in obsolete:
        run('nix-env', '--profile', PROFILE, '--delete-generations', row['system_generation'])
        (ROOTS / ('good-' + row['system_generation'])).unlink(missing_ok=True)
    drop_stale_entries()


def commit():
    if not PENDING.exists():
        return
    with maintenance_lock():
        receipt = load(PENDING)
        if current()['system_toplevel'] != receipt['system_toplevel']:
            recover_boot()
            return
        try:
            inputs = load(Path('/usr/share/tiaris-nest/appliance-release.json'))
            for field in ('source_revision', 'nixpkgs_revision', 'manage_source_revision', 'release_id', 'base_os', 'base_os_version'):
                if inputs[field] != receipt['release'][field]:
                    raise ValueError('booted immutable release inputs differ')
            if hashlib.sha256(read(Path('/usr/share/tiaris-nest/sqlite-migrations.json'))).hexdigest() != receipt['sqlite_migrations_sha256']:
                raise ValueError('booted migration inventory differs')
            verify_observed_versions(receipt['release']['required_system_versions'])
            candidate_entry = verify_boot_entry(receipt['candidate_generation'], receipt['system_toplevel'])
            # A receipt sealed by a release up to 0.2.177 does not say whether
            # PXE was active: it is required, as it was.
            await_health(receipt.get('source_pxe_active') is not False)
            save(COMMIT, {'schema': 'tiaris.nest.system-commit-intent.v3', 'pending_sha256': hashlib.sha256(read(PENDING)).hexdigest(), 'attempt_id': receipt['attempt_id']})
            set_default(candidate_entry)
            installed = {'schema': 'tiaris.nest.installed-appliance.v3', 'release': receipt['release'],
                'system_generation': receipt['candidate_generation'], 'system_toplevel': receipt['system_toplevel'],
                'system_closure_sha256': receipt['system_closure_sha256'], 'at_rest_protection': 'none',
                'base_os': 'nixos', 'base_os_version': receipt['release']['base_os_version']}
            save(INSTALLED, installed)
            obsolete = retain(receipt, installed)
            emit_status(receipt, 'succeeded', 'committed', resulting=receipt['candidate_generation'])
            cleanup(receipt)
            clear_transaction(receipt)
            try:
                prune_obsolete(obsolete)
            except Exception as error:
                # Success is already durable; pruning is separate maintenance.
                print('Committed generation needs retained-generation cleanup: ' + type(error).__name__, flush=True)
            try:
                request_sweep()
            except Exception as error:
                print('Retiring generations that cannot start waits for the next start: '
                      + type(error).__name__, flush=True)
        except Exception as failure:
            if terminal_matches(receipt):
                raise # durable success must never be rewritten as rollback
            reason = 'manage_contact_failed' if isinstance(failure, ManageContactFailed) else 'local_health_failed'
            save(ROLLBACK, {'schema': 'tiaris.nest.system-rollback-intent.v3',
                'pending_sha256': hashlib.sha256(read(PENDING)).hexdigest(), 'reason': reason, 'attempt_id': receipt['attempt_id']})
            restore_source(receipt)
            emit_status(receipt, 'health_checking', 'rollback_pending', reason)
            os.sync()
            run('systemctl', '--no-block', 'reboot')
            raise


def gc():
    with maintenance_lock():
        if update_open():
            return
        # Records of retired generations must not be rooted again.
        sweep_stranded()
        collect_garbage()
