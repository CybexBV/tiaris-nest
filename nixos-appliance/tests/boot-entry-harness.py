"""Runs the appliance update's boot steps in a test VM (boot-entry-names-vm.nix and
pre-r1-generation-vm.nix).

The real generation_update and appliance_state code drives the real profile,
ESP, EFI variables, bootctl and boot loader installers. Only what has nothing
to do with booting is stood in for: the signed bundle and its store import,
Tiaris contact, the health checks, the release inputs and the status
directory's owner. The test script restarts the machine itself.

    harness.py init | arm TOPLEVEL [--cut-after-installer] | commit [--unhealthy] | recover | sweep | state | forget N

`--release ID` names the release being installed (init, arm, commit;
default 0.2.300). `--older` runs arm, commit and recover as the update code
of 0.2.213 and older: it keeps every retained generation, whatever its
release, and never sweeps. `sweep` is the sweep's own unit
(tiaris-nest-generation-sweep), which the start-up step and the commit no
longer run themselves. `--fail-retire` fails every profile generation
deletion; `--cut-retire` cuts the power right after the first one. `forget N`
drops generation N's record, as older code's cut-off cleanup could.
"""
import contextlib
import json
import os
import subprocess
from pathlib import Path
import sys
import uuid

sys.path.insert(0, os.environ['TIARIS_RUNTIME'])
import appliance_state as state
import generation_update as update

ROOT = Path('/var/lib/boot-entry-test')
RELEASE = {'source_revision': 'r', 'nixpkgs_revision': 'n', 'manage_source_revision': 'm', 'release_id': '0.2.300',
           'base_os': 'nixos', 'base_os_version': '26.05', 'required_system_versions': {}}
INVENTORY = b'inventory'


class PowerCut(BaseException):
    """No handler of the update code runs after this."""


def setup(cut_after_installer=False, unhealthy=False, older=False, fail_retire=False, cut_retire=False):
    for name in ('control', 'status', 'roots'):
        (ROOT / name).mkdir(parents=True, exist_ok=True)
    state.STATUS = update.STATUS = ROOT / 'status'
    for name in ('PENDING', 'PREPARE', 'COMMIT', 'ROLLBACK', 'INSTALLED', 'KNOWN', 'RETIRING'):
        setattr(update, name, ROOT / 'control' / getattr(update, name).name)
    update.ROOTS = ROOT / 'roots'
    real_load, real_read, real_run = update.load, update.read, update.run

    def load(path, **kwargs):
        if str(path) == '/usr/share/tiaris-nest/appliance-release.json':
            return RELEASE
        return real_load(path, **kwargs)

    def read(path, **kwargs):
        if str(path) == '/usr/share/tiaris-nest/sqlite-migrations.json':
            return INVENTORY
        return real_read(path, **kwargs)

    def run(*command, **kwargs):
        if str(command[0]) == 'systemctl':
            print('HARNESS restart requested', flush=True)
            return ''
        deletion = '--delete-generations' in [str(part) for part in command]
        if fail_retire and deletion:
            raise subprocess.CalledProcessError(1, [str(part) for part in command])
        result = real_run(*command, **kwargs)
        if (cut_after_installer and str(command[0]).endswith('/bin/switch-to-configuration')) or (cut_retire and deletion):
            os.sync()
            raise PowerCut()
        return result

    update.load, update.read, update.run = load, read, run
    update.contact_fresh = lambda: True
    update.pxe_active = lambda: True
    update.boot_space = lambda: None
    update.cleanup = lambda receipt: None
    update.verify_observed_versions = lambda expected: None
    update.maintenance_lock = contextlib.nullcontext
    if older:
        update.reads_entry_names = lambda row: True
        update.sweep_stranded = lambda: None
    if unhealthy:
        def fail_health(pxe_required):
            raise RuntimeError('candidate health deadline expired')
        update.await_health = fail_health
    else:
        update.await_health = lambda pxe_required: None


def status():
    path = state.STATUS / 'appliance-update-status.json'
    return json.loads(path.read_text()) if path.exists() else {}


def variable(name):
    try:
        return state.firmware_entry(name)
    except FileNotFoundError:
        return None


def report():
    known = update.KNOWN
    return {
        'current': state.current(),
        'entries': sorted([row['id'], row['generation'], row['toplevel']] for row in state.boot_entries()),
        'files': sorted(path.name for path in state.ENTRIES.iterdir()),
        'loader_conf': (state.ENTRIES.parent / 'loader.conf').read_text(),
        'default': variable('LoaderEntryDefault'), 'oneshot': variable('LoaderEntryOneShot'),
        'selected': variable('LoaderEntrySelected'),
        'generations': sorted(int(link.name.split('-')[1]) for link in state.PROFILE.parent.glob('system-*-link')),
        'known': [row['system_generation'] for row in json.loads(known.read_text())['generations']] if known.exists() else [],
        'status': [status().get('status'), status().get('stage'), status().get('rollback_reason')],
        'pending': update.PENDING.exists(), 'prepare': update.PREPARE.exists(),
        'roots': sorted(path.name for path in update.ROOTS.iterdir()) if update.ROOTS.exists() else [],
        'retiring': [row['system_generation'] for row in update.journaled()],
    }


def main():
    command, arguments = sys.argv[1], sys.argv[2:]
    if '--release' in arguments:
        RELEASE['release_id'] = arguments[arguments.index('--release') + 1]
    setup(cut_after_installer='--cut-after-installer' in arguments, unhealthy='--unhealthy' in arguments,
          older='--older' in arguments, fail_retire='--fail-retire' in arguments, cut_retire='--cut-retire' in arguments)
    if command == 'init':
        booted = state.current()
        state.save(update.INSTALLED, {'schema': 'tiaris.nest.installed-appliance.v3', 'release': RELEASE,
                                      'system_generation': booted['system_generation'],
                                      'system_toplevel': booted['system_toplevel'],
                                      'system_closure_sha256': 'c' * 64})
        update.recover_boot()
    elif command == 'arm':
        update.activate({'attempt_id': str(uuid.uuid4()), 'system_toplevel': arguments[0], 'retire_generations': [],
                         'release': RELEASE, 'system_closure_sha256': 'c' * 64, 'prepared_at': 'x',
                         'target_release': RELEASE['release_id'], 'source_revision': 'r',
                         'sqlite_migrations_sha256': __import__('hashlib').sha256(INVENTORY).hexdigest()})
    elif command == 'commit':
        update.commit()
    elif command == 'recover':
        update.recover_boot()
    elif command == 'sweep':
        update.sweep()
    elif command == 'forget':
        known = state.load(update.KNOWN)
        state.save(update.KNOWN, {**known, 'generations': [row for row in known['generations']
                                                           if row['system_generation'] != arguments[0]]})
    elif command != 'state':
        raise SystemExit('unknown command ' + command)
    print('HARNESS_STATE ' + json.dumps(report(), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
