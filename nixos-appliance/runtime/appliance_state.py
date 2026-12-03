"""Privileged state primitives shared by first boot and generation supervision."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

STATE = Path('/var/lib/tiaris-nest/state')
CONTROL = Path('/var/lib/tiaris-nest/control')
STATUS = Path('/var/lib/tiaris-nest/status')
INBOX = STATE / 'inbox'
PROFILE = Path('/nix/var/nix/profiles/system')
CURRENT_SYSTEM = Path('/run/current-system')
STORE_PATH = re.compile(r'/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]+')
EFIVARS = Path('/sys/firmware/efi/efivars')
UID = GID = 985


def run(*arguments, **kwargs):
    return subprocess.run([str(a) for a in arguments], check=True, text=True, capture_output=True, timeout=kwargs.pop('timeout', 60), **kwargs).stdout.strip()


def read(path, maximum=1024 * 1024, owner=0, mode=None):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != owner or info.st_mode & 0o022 or info.st_size > maximum:
            raise ValueError('unsafe appliance state file: ' + str(path))
        if mode is not None and stat.S_IMODE(info.st_mode) != mode:
            raise ValueError('unexpected appliance state file permissions: ' + str(path))
        body = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    if len(body) > maximum or len(body) != info.st_size or (info.st_size, info.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError('appliance state changed during read')
    return body


def load(path, **kwargs):
    return json.loads(read(path, **kwargs))


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False) + '\n').encode()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, body, mode=0o640, owner=0, group=GID):
    path = Path(path)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), owner, group)
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def save(path, value):
    write(path, canonical(value))


def remove(path):
    path.unlink(missing_ok=True)
    sync_dir(path.parent)


def directory(path, mode, uid=0, gid=GID):
    path = Path(path)
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid):
        raise ValueError('unsafe state directory')
    os.chown(path, uid, gid, follow_symlinks=False)
    os.chmod(path, mode, follow_symlinks=False)


@contextlib.contextmanager
def maintenance_lock():
    path = Path('/run/lock/tiaris-nest/maintenance.lock')
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != GID or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o660:
            raise ValueError('unsafe maintenance lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def generation_for(toplevel):
    matches = []
    for link in PROFILE.parent.glob('system-*-link'):
        match = re.fullmatch('system-([1-9][0-9]*)-link', link.name)
        if match and link.is_symlink() and str(link.resolve()) == toplevel:
            matches.append(int(match.group(1)))
    if not matches:
        raise ValueError('booted system has no profile generation')
    return str(max(matches))


# NixOS up to 26.05 names a boot entry after its generation; 26.11 after
# the SHA-256 of its contents (with systemd's boot counter when enabled),
# and renames every entry it keeps at its first switch. An entry is
# therefore known by what it starts: `version Generation N` and
# `options init=<toplevel>/init`, which both installers write.
ENTRIES = Path('/boot/loader/entries')
LEGACY_ENTRY = re.compile(r'nixos-generation-([1-9][0-9]*)\.conf')
HASHED_ENTRY = re.compile(r'(nixos-[0-9a-f]{64})(?:\+[0-9]+(?:-[0-9]+)?)?\.conf')
# A copy of the source's entry that no NixOS installer removes: the firmware
# default while the candidate's installer renames the source's own entry.
SOURCE_COPY = 'tiaris-nest-source.conf'
EFI_LOADER = '4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'


def firmware_entry(name):
    path = EFIVARS / (name + '-' + EFI_LOADER)
    body = read(path, maximum=1024)
    if len(body) < 6 or len(body) % 2:
        raise ValueError('invalid loader EFI variable')
    return body[4:].decode('utf-16-le').rstrip('\0')


def entry_id(name):
    """What systemd-boot calls an entry file (a boot counter is not part of
    it), or None for files that are not appliance entries."""
    hashed = HASHED_ENTRY.fullmatch(name)
    if hashed:
        return hashed.group(1) + '.conf'
    return name if LEGACY_ENTRY.fullmatch(name) or name == SOURCE_COPY else None


def entry_fields(body):
    fields = {}
    for line in body.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        name, _, value = line.strip().partition(' ')
        fields.setdefault(name, []).append(value.strip())
    return fields


def boot_entries(entries=None):
    """Every appliance boot entry: its id and file, and the generation and
    system it starts. Entries that say neither are not the appliance's."""
    entries = ENTRIES if entries is None else entries
    rows = []
    for path in sorted(entries.iterdir()):
        identity = entry_id(path.name)
        if identity is None:
            continue
        try:
            fields = entry_fields(read(path, maximum=64 * 1024))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        version, options = fields.get('version', []), fields.get('options', [])
        generation = re.match(r'Generation ([1-9][0-9]*)(?: |$)', version[0]) if len(version) == 1 else None
        inits = [word[len('init='):] for word in options[0].split() if word.startswith('init=')] if len(options) == 1 else []
        if not generation or len(inits) != 1 or not inits[0].endswith('/init'):
            continue
        legacy = LEGACY_ENTRY.fullmatch(path.name)
        if legacy and legacy.group(1) != generation.group(1):
            continue
        rows.append({'id': identity, 'path': path, 'fields': fields, 'generation': generation.group(1),
                     'toplevel': inits[0][:-len('/init')]})
    return rows


def entry_rank(row):
    # The installer that runs now rewrites its own names at every switch: a
    # 26.05 installer leaves 26.11's names behind after a rollback, never
    # the other way round. The copy is the last resort.
    return (2 if row['id'] == SOURCE_COPY else 0 if LEGACY_ENTRY.fullmatch(row['id']) else 1, row['id'])


def boot_entry(generation, toplevel, entries=None):
    """The entry that starts exactly this generation, whatever its name."""
    rows = sorted((row for row in boot_entries(entries)
                   if row['generation'] == generation and row['toplevel'] == toplevel), key=entry_rank)
    if not rows:
        raise ValueError('no boot entry starts generation ' + generation)
    return rows[0]


def profile_generation(generation, toplevel):
    link = PROFILE.parent / ('system-' + generation + '-link')
    return link.is_symlink() and str(link.resolve()) == toplevel


def current():
    toplevel = str(CURRENT_SYSTEM.resolve(strict=True))
    if not STORE_PATH.fullmatch(toplevel):
        raise ValueError('invalid booted system identity')
    selected = firmware_entry('LoaderEntrySelected')
    if entry_id(selected) != selected:
        raise ValueError('booted loader entry is not an appliance generation')
    rows = boot_entries()
    booted = [row for row in rows if row['id'] == selected]
    if booted:
        if booted[0]['toplevel'] != toplevel:
            raise ValueError('selected loader entry differs from booted system')
        generation = booted[0]['generation']
    elif LEGACY_ENTRY.fullmatch(selected):
        # NixOS 26.11's installer renamed the entry this boot started from.
        generation = LEGACY_ENTRY.fullmatch(selected).group(1)
    else:
        found = {row['generation'] for row in rows if row['toplevel'] == toplevel and profile_generation(row['generation'], toplevel)}
        if len(found) != 1:
            raise ValueError('booted loader entry is gone and its generation is ambiguous')
        generation = found.pop()
    if not profile_generation(generation, toplevel):
        raise ValueError('selected loader entry differs from booted system')
    return {'system_generation': generation, 'system_toplevel': toplevel,
            'loader_entry': boot_entry(generation, toplevel)['id']}


def starts_live_generation(row):
    """Whether an entry starts its generation's system, or one of that
    system's specialisations."""
    link = PROFILE.parent / ('system-' + row['generation'] + '-link')
    if not link.is_symlink():
        return False
    system = link.resolve()
    if str(system) == row['toplevel']:
        return True
    specialisations = system / 'specialisation'
    return specialisations.is_dir() and any(str(path.resolve()) == row['toplevel'] for path in specialisations.iterdir())


def drop_stale_entries():
    """Remove the boot entries of generations that are gone, whichever
    installer named them. A 26.05 installer never removes 26.11's names."""
    removed = False
    for row in boot_entries():
        if row['id'] != SOURCE_COPY and not starts_live_generation(row):
            row['path'].unlink(missing_ok=True)
            removed = True
    if removed:
        sync_dir(ENTRIES)


def set_default(entry):
    run('bootctl', 'set-default', entry)
    entries = json.loads(run('bootctl', '--json=short', 'list'))
    if not any(item.get('id') == entry and item.get('isDefault') is True for item in entries):
        raise RuntimeError('firmware default did not select known entry')


def emit_status(receipt, status, stage, reason='', resulting=''):
    import datetime
    value = {key: receipt[key] for key in ('attempt_id', 'target_release', 'source_revision', 'system_closure_sha256', 'system_toplevel') if key in receipt}
    value.update(status=status, stage=stage, rollback_reason=reason, progress_percent=100 if status in ('succeeded', 'failed', 'rolled_back') else 50,
                 reported_at=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    for key, generation in (('candidate_system_generation', receipt.get('candidate_generation')), ('resulting_system_generation', resulting)):
        if generation:
            if not re.fullmatch('[1-9][0-9]*', generation):
                raise ValueError('invalid status generation')
            value[key] = generation
    save(STATUS / 'appliance-update-status.json', value)
