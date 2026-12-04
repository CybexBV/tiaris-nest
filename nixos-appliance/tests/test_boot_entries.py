"""The appliance update across NixOS 26.11's boot entry names.

NixOS up to 26.05 names a systemd-boot entry `nixos-generation-N.conf`; 26.11
names it `nixos-<SHA-256 of its contents>.conf` and renames every entry it
keeps at its first switch (nixpkgs ddb397f,
nixos/modules/system/boot/loader/systemd-boot/systemd-boot-builder.py). The
update that crosses runs the 26.05 release's code. A small ESP, firmware and
both installers, written after the real ones, let the real update code run
through the crossing, a rollback over it and the next update after it.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

RUNTIME = Path(__file__).resolve().parents[1] / 'runtime'
sys.path.insert(0, str(RUNTIME))
import appliance_state as state
import generation_update as update

LIMIT = 4  # system.nix: boot.loader.systemd-boot.configurationLimit


class PowerCut(BaseException):
    """The installer stopped half-way: no handler of the update code runs."""


class Machine:
    """A Nest's ESP, EFI variables, profiles and store, and its boot loader."""

    def __init__(self, root):
        self.root = root
        self.store = root / 'store'
        self.profiles = root / 'profiles'
        self.boot = root / 'boot'
        self.entries = self.boot / 'loader/entries'
        self.efivars = root / 'efivars'
        self.current = root / 'current-system'
        for path in (self.store, self.profiles, self.entries, self.boot / 'EFI/nixos', self.efivars):
            path.mkdir(parents=True)
        self.rebooted = False
        self.power_cut = None

    # The store and the system profile.
    def system(self, name, scheme):
        """A system toplevel whose boot loader installer is NixOS `scheme`'s."""
        toplevel = self.store / (hashlib.sha256(name.encode()).hexdigest()[:32] + '-nixos-system-' + name)
        toplevel.mkdir()
        for part in ('kernel', 'initrd'):
            (toplevel / part).write_bytes((name + part).encode() * 64)
        (toplevel / 'scheme').write_text(scheme)
        return str(toplevel)

    def label(self, toplevel, release):
        """Give a system the release its activation installs, as module.nix
        writes it (tiaris-nest-public-assets)."""
        inputs = self.store / (hashlib.sha256(release.encode()).hexdigest()[:32] + '-nest-system-inputs.json')
        inputs.write_text(json.dumps({'schema': 'tiaris.nest.system-inputs.v3', 'release_id': release}))
        (Path(toplevel) / 'activate').write_text(
            '#!/bin/sh\ninstall -d -m0755 /usr/share/tiaris-nest\n'
            f'install -m0444 {inputs} /usr/share/tiaris-nest/appliance-release.json\n'
            f'install -m0444 {inputs} /usr/share/tiaris-nest/system-identity.json\n')

    def generations(self):
        return sorted(int(link.name.split('-')[1]) for link in self.profiles.glob('system-*-link'))

    def link(self, generation):
        return self.profiles / f'system-{generation}-link'

    def profile_set(self, toplevel):
        number = max(self.generations(), default=0) + 1
        self.link(number).symlink_to(toplevel)
        self.select_profile(number)

    def select_profile(self, generation):
        profile = self.profiles / 'system'
        profile.unlink(missing_ok=True)
        profile.symlink_to(f'system-{generation}-link')

    # The boot loader installers, after nixpkgs 74cc63f (26.05) and ddb397f (26.11).
    def install(self, default_toplevel, scheme):
        kept = self.generations()[-LIMIT:]
        files, entries, default = {}, {}, None
        for generation in kept:
            toplevel = Path(os.readlink(self.link(generation)))
            kernel = f'EFI/nixos/{toplevel.name}-kernel.efi'
            initrd = f'EFI/nixos/{toplevel.name}-initrd.efi'
            files.update({kernel: toplevel / 'kernel', initrd: toplevel / 'initrd'})
            version = f'Generation {generation} NixOS Zokor 26.11, built on 2026-12-03'
            if scheme == '26.05':
                name = f'nixos-generation-{generation}.conf'
                body = (f'title NixOS\nsort-key nixos\nversion {version}\nlinux /{kernel}\ninitrd /{initrd}\n'
                        f'options init={toplevel}/init loglevel=4\nmachine-id 0123\n')
            else:
                body = '\n'.join(['title NixOS', f'version {version}', f'linux /{kernel}', f'initrd /{initrd}',
                                  f'options init={toplevel}/init loglevel=4', 'machine-id 0123', 'sort-key nixos'])
                name = 'nixos-' + hashlib.sha256(body.encode()).hexdigest() + '.conf'
            entries[name] = body
            if str(toplevel) == default_toplevel:
                default = name
        if scheme == '26.05':
            # remove_old_entries: only its own names of dropped generations.
            for path in self.entries.glob('nixos*-generation-[1-9]*.conf'):
                if int(path.name.split('-')[-1].split('.')[0]) not in kept:
                    path.unlink()
        else:
            # garbage_collect, before anything is written.
            for path in self.entries.iterdir():
                if path.name.startswith('nixos-') and path.name.endswith('.conf') and path.name not in entries:
                    path.unlink()
        for path in (self.boot / 'EFI/nixos').iterdir():
            if f'EFI/nixos/{path.name}' not in files:
                path.unlink()
        if self.power_cut == 'inside':
            raise PowerCut()
        for target, source in files.items():
            if not (self.boot / target).exists():
                (self.boot / target).write_bytes(source.read_bytes())
        for name, body in entries.items():
            (self.entries / name).write_text(body)
        (self.boot / 'loader/loader.conf').write_text(f'timeout 3\ndefault {default or "nixos-*"}\n')
        if self.power_cut == 'after':
            raise PowerCut()

    # EFI variables and bootctl.
    def variable(self, name):
        path = self.efivars / f'{name}-{state.EFI_LOADER}'
        return path.read_bytes()[4:].decode('utf-16-le').rstrip('\0') if path.exists() else None

    def set_variable(self, name, value):
        path = self.efivars / f'{name}-{state.EFI_LOADER}'
        if value:
            path.write_bytes(b'\x07\x00\x00\x00' + (value + '\0').encode('utf-16-le'))
        else:
            path.unlink(missing_ok=True)

    def ids(self):
        return {state.entry_id(path.name): path for path in self.entries.iterdir() if state.entry_id(path.name)}

    def loader_default(self):
        configured = self.variable('LoaderEntryDefault')
        if configured in self.ids():
            return configured
        line = (self.boot / 'loader/loader.conf').read_text().split('default ')[1].split()[0]
        return line if line in self.ids() else max(self.ids())

    def bootctl(self, verb, *arguments):
        if verb == '--json=short':
            default, selected = self.loader_default(), self.variable('LoaderEntrySelected')
            return json.dumps([{'id': entry, 'isDefault': entry == default, 'isSelected': entry == selected}
                               for entry in sorted(self.ids())])
        self.set_variable({'set-default': 'LoaderEntryDefault', 'set-oneshot': 'LoaderEntryOneShot'}[verb], arguments[0])
        return ''

    def start(self):
        """What systemd-boot starts: the one-shot entry, once, else the default."""
        oneshot = self.variable('LoaderEntryOneShot')
        self.set_variable('LoaderEntryOneShot', '')
        entry = oneshot if oneshot in self.ids() else self.loader_default()
        self.set_variable('LoaderEntrySelected', entry)
        options = [line for line in self.ids()[entry].read_text().splitlines() if line.startswith('options ')][0]
        toplevel = options.split('init=')[1].split()[0][:-len('/init')]
        self.current.unlink(missing_ok=True)
        self.current.symlink_to(toplevel)
        self.rebooted = False
        return entry

    def run(self, *command, **kwargs):
        command = [str(part) for part in command]
        if command[0] == 'bootctl':
            return self.bootctl(*command[1:])
        if command[0] == 'nix-env':
            if command[3] == '--set':
                self.profile_set(command[4])
            elif command[3] == '--switch-generation':
                self.select_profile(command[4])
            elif command[3] == '--delete-generations':
                self.link(command[4]).unlink()
            return ''
        if command[0].endswith('/bin/switch-to-configuration'):
            toplevel = command[0][:-len('/bin/switch-to-configuration')]
            self.install(toplevel, (Path(toplevel) / 'scheme').read_text())
            return ''
        if command[0] == 'systemctl':
            self.rebooted = True
            return ''
        raise AssertionError('unexpected command ' + ' '.join(command))


class AcrossTheRename(unittest.TestCase):
    ATTEMPT = '11111111-1111-4111-8111-111111111111'

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.machine = machine = Machine(root)
        self.control = root / 'control'
        self.control.mkdir()
        self.statuses = []
        plain_read = lambda path, **kwargs: Path(path).read_bytes() if str(path).startswith(str(root)) else b'inventory'
        def load(path, **kwargs):
            if str(path) == '/usr/share/tiaris-nest/appliance-release.json':
                return self.release
            return json.loads(Path(path).read_text())
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for module in (state, update):
            stack.enter_context(patch.object(module, 'run', machine.run))
            stack.enter_context(patch.object(module, 'read', plain_read))
            stack.enter_context(patch.object(module, 'PROFILE', machine.profiles / 'system'))
            stack.enter_context(patch.object(module, 'sync_dir', lambda path: None))
        for name, value in (('ENTRIES', machine.entries), ('EFIVARS', machine.efivars), ('CURRENT_SYSTEM', machine.current),
                            ('STORE_PATH', __import__('re').compile(str(machine.store) + '/[0-9a-f]{32}-[a-z0-9.-]+'))):
            stack.enter_context(patch.object(state, name, value))
        for name in ('PENDING', 'PREPARE', 'COMMIT', 'ROLLBACK', 'INSTALLED', 'KNOWN', 'RETIRING'):
            stack.enter_context(patch.object(update, name, self.control / name.lower()))
        for name, value in (('PROFILES', machine.profiles), ('ROOTS', root / 'roots'), ('load', load),
                            ('save', lambda path, value: Path(path).write_bytes(state.canonical(value))),
                            ('remove', lambda path: Path(path).unlink(missing_ok=True)),
                            ('emit_status', lambda receipt, *status, **kw: self.statuses.append(status[:2])),
                            ('contact_fresh', lambda: True), ('pxe_active', lambda: True), ('await_health', lambda pxe: None),
                            ('boot_space', lambda: None), ('verify_observed_versions', lambda expected: None),
                            ('cleanup', lambda receipt: None), ('pin', lambda toplevel, name: None),
                            ('maintenance_lock', contextlib.nullcontext),
                            # The sweep's own unit, which the commit starts.
                            ('request_sweep', lambda: update.sweep_stranded())):
            stack.enter_context(patch.object(update, name, value))
        stack.enter_context(patch.object(update.os, 'sync'))
        self.release = {'source_revision': 'r', 'nixpkgs_revision': 'n', 'manage_source_revision': 'm', 'release_id': '0.2.300',
                        'base_os': 'nixos', 'base_os_version': '26.11', 'required_system_versions': {}}
        # A Nest on NixOS 26.05: three updates done, generation 5 booted.
        self.systems = {n: machine.system(f'g{n}', '26.05') for n in (1, 2, 3, 4, 5)}
        for n in (1, 2, 3, 4, 5):
            machine.profile_set(self.systems[n])
            machine.install(self.systems[n], '26.05')
        for n in (1, 2):
            machine.link(n).unlink()
        machine.install(self.systems[5], '26.05')
        machine.bootctl('set-default', 'nixos-generation-5.conf')
        self.assertEqual(machine.start(), 'nixos-generation-5.conf')
        self.save('installed', self.installed(5))
        self.save('known', {'schema': 'tiaris.nest.known-good-system.v3', 'generations': [
            {'system_generation': str(n), 'system_toplevel': self.systems[n], 'loader_entry': f'nixos-generation-{n}.conf',
             'release': self.release, 'system_closure_sha256': 'c' * 64} for n in (5, 4, 3)]})

    def save(self, name, value):
        (self.control / name).write_bytes(state.canonical(value))

    def read_control(self, name):
        path = self.control / name
        return json.loads(path.read_text()) if path.exists() else None

    def installed(self, generation):
        return {'release': self.release, 'system_toplevel': self.systems[generation], 'system_generation': str(generation),
                'system_closure_sha256': 'c' * 64}

    def arm(self, toplevel):
        update.activate({'attempt_id': self.ATTEMPT, 'system_toplevel': toplevel, 'retire_generations': [],
                         'release': self.release, 'system_closure_sha256': 'c' * 64, 'prepared_at': 'x',
                         'sqlite_migrations_sha256': hashlib.sha256(b'inventory').hexdigest()})

    def names(self):
        return sorted(path.name for path in self.machine.entries.iterdir())

    def entry_of(self, generation):
        return state.boot_entry(str(generation), self.systems[generation])['id']

    def hashed(self):
        return all(state.HASHED_ENTRY.fullmatch(name) for name in self.names())

    def test_the_crossing_update_arms_finds_commits_and_prunes_by_what_entries_start(self):
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        self.arm(self.systems[6])
        # The 26.11 installer renamed every entry; the copy is gone again.
        self.assertTrue(self.hashed(), self.names())
        self.assertEqual(len(self.names()), 4)
        sealed = self.read_control('pending')
        self.assertEqual(sealed['candidate_generation'], '6')
        self.assertEqual(sealed['source_loader_entry'], self.entry_of(5))
        self.assertEqual(sealed['candidate_loader_entry'], self.entry_of(6))
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(5))
        self.assertEqual(machine.variable('LoaderEntryOneShot'), self.entry_of(6))
        self.assertTrue(machine.rebooted)
        # The candidate starts once and stays.
        self.assertEqual(machine.start(), self.entry_of(6))
        self.assertEqual(state.current(), {'system_generation': '6', 'system_toplevel': self.systems[6],
                                           'loader_entry': self.entry_of(6)})
        update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(6))
        # Generation 3 is the fourth: its 26.11-named entry goes with it.
        self.assertEqual(machine.generations(), [4, 5, 6])
        self.assertEqual(len(self.names()), 3)
        self.assertEqual([row['system_generation'] for row in self.read_control('known')['generations']], ['6', '5', '4'])
        # Without the one-shot, the next start is the candidate, by default.
        self.assertEqual(machine.start(), self.entry_of(6))

        # The next update, all on 26.11: the names stay what they are.
        before = self.entry_of(5)
        self.systems[7] = machine.system('g7', '26.11')
        self.arm(self.systems[7])
        self.assertEqual(self.entry_of(5), before)
        self.assertEqual(machine.start(), self.entry_of(7))
        update.commit()
        self.assertEqual(machine.generations(), [5, 6, 7])
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(7))

    def test_a_failed_crossing_falls_back_to_the_renamed_source_and_drops_the_candidate(self):
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        self.arm(self.systems[6])
        # The candidate does not start: the firmware's default is the source.
        machine.set_variable('LoaderEntryOneShot', '')
        self.assertEqual(machine.start(), self.entry_of(5))
        # The source's entry was renamed under it; the boot still knows it.
        self.assertEqual(state.current()['system_generation'], '5')
        update.recover_boot()
        self.assertEqual(self.statuses[-1], ('rolled_back', 'boot_fallback'))
        self.assertEqual(machine.generations(), [3, 4, 5])
        self.assertEqual(len(self.names()), 3)
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(5))
        self.assertEqual(machine.start(), self.entry_of(5))

        # The next update is a 26.05 release again. Its installer writes the
        # old names and leaves 26.11's: both are found, and the old ones of
        # pruned generations go.
        self.systems[6] = machine.system('g6b', '26.05')
        self.arm(self.systems[6])
        self.assertEqual(machine.variable('LoaderEntryDefault'), 'nixos-generation-5.conf')
        self.assertEqual(machine.variable('LoaderEntryOneShot'), 'nixos-generation-6.conf')
        self.assertEqual(machine.start(), 'nixos-generation-6.conf')
        update.commit()
        self.assertEqual(machine.generations(), [4, 5, 6])
        self.assertEqual({row['generation'] for row in state.boot_entries()}, {'4', '5', '6'})
        self.assertEqual(machine.variable('LoaderEntryDefault'), 'nixos-generation-6.conf')

    def test_a_candidate_that_fails_its_checks_restores_the_source_under_its_new_name(self):
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        self.arm(self.systems[6])
        self.assertEqual(machine.start(), self.entry_of(6))
        with patch.object(update, 'await_health', side_effect=RuntimeError('candidate health deadline expired')):
            with self.assertRaises(RuntimeError):
                update.commit()
        self.assertEqual(self.statuses[-1], ('health_checking', 'rollback_pending'))
        self.assertTrue(machine.rebooted)
        self.assertEqual(machine.start(), self.entry_of(5))
        update.recover_boot()
        self.assertEqual(self.statuses[-1], ('rolled_back', 'boot_fallback'))
        self.assertEqual(machine.generations(), [3, 4, 5])
        self.assertEqual(self.read_control('installed'), self.installed(5))

    def test_a_power_cut_inside_the_installer_starts_the_source_from_its_copy(self):
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        machine.power_cut = 'inside'
        with self.assertRaises(PowerCut):
            self.arm(self.systems[6])
        machine.power_cut = None
        # The installer removed every old entry and wrote none: only the
        # copy of the source's entry is left, and it is the default.
        self.assertEqual(self.names(), [state.SOURCE_COPY])
        self.assertEqual(machine.start(), state.SOURCE_COPY)
        self.assertEqual(state.current()['system_generation'], '5')
        update.recover_boot()
        self.assertEqual(self.statuses[-1], ('failed', 'interrupted_preparation'))
        self.assertEqual(machine.generations(), [3, 4, 5])
        # The copy stays the way back until an installer writes the source's
        # entry again; the next update starts from it.
        self.assertEqual(machine.start(), state.SOURCE_COPY)
        self.arm(self.systems[6])
        self.assertTrue(self.hashed(), self.names())
        self.assertEqual(machine.start(), self.entry_of(6))
        update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))

    def test_a_power_cut_after_the_installer_starts_the_source_not_its_default(self):
        # The installer made the candidate loader.conf's default and renamed
        # the source's entry: the EFI default must still name a file.
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        machine.power_cut = 'after'
        with self.assertRaises(PowerCut):
            self.arm(self.systems[6])
        machine.power_cut = None
        self.assertEqual(machine.start(), state.SOURCE_COPY)
        update.recover_boot()
        self.assertEqual(self.statuses[-1], ('failed', 'interrupted_preparation'))
        self.assertEqual(machine.generations(), [3, 4, 5])
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(5))
        self.assertNotIn(state.SOURCE_COPY, self.names())
        self.assertEqual(machine.start(), self.entry_of(5))

    def test_a_seal_written_before_the_rename_still_commits(self):
        # A release before this one sealed its candidate by the old names;
        # the candidate's installer renamed them since.
        machine = self.machine
        self.systems[6] = machine.system('g6', '26.11')
        self.arm(self.systems[6])
        sealed = self.read_control('pending')
        self.save('pending', {**sealed, 'candidate_loader_entry': 'nixos-generation-6.conf',
                              'source_loader_entry': 'nixos-generation-5.conf'})
        self.assertEqual(machine.start(), self.entry_of(6))
        update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        self.assertEqual(machine.variable('LoaderEntryDefault'), self.entry_of(6))

    def keep_a_release_before_r1(self):
        """What 0.2.205 -> 0.2.211 (R1) left: generation 4 runs 0.2.205,
        whose start-up code reads only 26.05's entry names, and generation 5,
        booted, runs R1. Generation 3 is gone."""
        machine = self.machine
        machine.link(3).unlink()
        machine.install(self.systems[5], '26.05')
        self.save('known', {'schema': 'tiaris.nest.known-good-system.v3', 'generations': [
            {'system_generation': str(n), 'system_toplevel': self.systems[n], 'loader_entry': f'nixos-generation-{n}.conf',
             'release': {**self.release, 'release_id': release}, 'system_closure_sha256': 'c' * 64}
            for n, release in ((5, '0.2.211'), (4, '0.2.205'))]})
        self.assertEqual(machine.generations(), [4, 5])

    def offered(self):
        return {row['generation'] for row in state.boot_entries()}

    def test_the_commit_retires_a_release_before_r1_that_older_update_code_kept(self):
        # Production's 0.2.205 -> 0.2.211 -> 0.2.213: the crossing was armed
        # by R1's code, which keeps every retained generation, and its
        # installer renamed 0.2.205's entry too.
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        with patch.object(update, 'reads_entry_names', lambda row: True):
            self.arm(self.systems[6])
        self.assertTrue(self.hashed(), self.names())
        self.assertEqual(self.offered(), {'4', '5', '6'})
        self.assertEqual(machine.start(), self.entry_of(6))
        update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        # Three generations fit, but 0.2.205 could not start from its new
        # name: it leaves the boot menu with the commit.
        self.assertEqual(machine.generations(), [5, 6])
        self.assertEqual([row['system_generation'] for row in self.read_control('known')['generations']], ['6', '5'])
        self.assertEqual(self.offered(), {'5', '6'})
        # The way back to R1 stays: picked by hand, it starts and knows itself.
        machine.set_variable('LoaderEntryOneShot', self.entry_of(5))
        self.assertEqual(machine.start(), self.entry_of(5))
        self.assertEqual(state.current()['system_generation'], '5')
        update.recover_boot()
        self.assertEqual(machine.start(), self.entry_of(6))

    def test_arming_retires_a_release_before_r1_before_the_installer_renames_it(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        installed_with = []
        install = machine.install
        def recording_install(toplevel, scheme):
            installed_with.append(machine.generations())
            install(toplevel, scheme)
        with patch.object(machine, 'install', recording_install):
            self.arm(self.systems[6])
        self.assertEqual(installed_with, [[5, 6]])
        self.assertEqual(self.offered(), {'5', '6'})
        # The candidate does not start: the way back is R1, and 0.2.205
        # stays gone, also from the receipts the rollback restores.
        machine.set_variable('LoaderEntryOneShot', '')
        self.assertEqual(machine.start(), self.entry_of(5))
        update.recover_boot()
        self.assertEqual(self.statuses[-1], ('rolled_back', 'boot_fallback'))
        self.assertEqual(machine.generations(), [5])
        self.assertEqual([row['system_generation'] for row in self.read_control('known')['generations']], ['5'])
        self.assertEqual(self.offered(), {'5'})

    def arm_with_older_code(self, toplevel):
        """What R1 or R3 does when it arms the crossing: it keeps every
        retained generation and never sweeps."""
        with patch.object(update, 'reads_entry_names', lambda row: True), \
                patch.object(update, 'sweep_stranded', lambda: None):
            self.arm(toplevel)

    def known(self):
        return [row['system_generation'] for row in self.read_control('known')['generations']]

    def start_up(self):
        """A start: the start-up step, then the sweep's own unit."""
        update.recover_boot()
        update.sweep_stranded()

    def test_before_the_commit_what_older_update_code_kept_only_leaves_the_boot_menu(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        self.assertEqual(self.offered(), {'4', '5', '6'})
        # The start-up step leaves the generations alone; a sweep before the
        # commit only hides 0.2.205: the source's code may still restore the
        # records it sealed, which name it.
        self.assertEqual(machine.start(), self.entry_of(6))
        self.start_up()
        self.assertEqual(self.statuses[-1], ('health_checking', 'booted_candidate'))
        self.assertEqual(machine.generations(), [4, 5, 6])
        self.assertEqual(self.offered(), {'5', '6'})
        self.assertEqual(self.known(), ['5', '4'])
        # The update goes on; the commit retires it, and the way back stays R1.
        self.assertTrue(self.control.joinpath('pending').exists())
        update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        self.assertEqual(machine.generations(), [5, 6])
        self.assertEqual(self.known(), ['6', '5'])
        self.assertEqual(self.offered(), {'5', '6'})

    def test_older_code_rolling_back_restores_records_that_name_what_exists(self):
        # The candidate fails after a sweep; R1 or R3 rolls back with the
        # records it sealed, which still name 0.2.205.
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        sealed = self.read_control('pending')['source_known_good']
        self.assertEqual(machine.start(), self.entry_of(6))
        self.start_up()
        with patch.object(update, 'await_health', side_effect=RuntimeError('candidate health deadline expired')):
            with self.assertRaises(RuntimeError):
                update.commit()
        self.assertEqual(machine.start(), self.entry_of(5))
        with patch.object(update, 'reads_entry_names', lambda row: True), \
                patch.object(update, 'sweep_stranded', lambda: None):
            update.recover_boot()
        self.assertEqual(self.statuses[-1], ('rolled_back', 'boot_fallback'))
        self.assertEqual(self.read_control('known'), sealed)
        # Every record still names a generation that exists, whole.
        self.assertEqual(machine.generations(), [4, 5])
        for row in sealed['generations']:
            self.assertTrue(state.profile_generation(row['system_generation'], row['system_toplevel']), row)
        # Only its entry went; the next pass between updates retires it.
        self.assertEqual(self.offered(), {'5'})
        update.sweep_stranded()
        self.assertEqual(machine.generations(), [5])
        self.assertEqual(self.known(), ['5'])

    def test_a_record_of_a_generation_that_is_gone_is_forgotten(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        known = self.read_control('known')
        self.save('known', {**known, 'generations': known['generations'] + [
            {**known['generations'][0], 'system_generation': '3', 'system_toplevel': self.systems[3]}]})
        update.sweep_stranded()
        self.assertEqual(self.known(), ['5'])
        self.assertEqual(machine.generations(), [5])

    def test_retirement_never_touches_the_running_source_or_candidate(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        machine.start()
        # Even records that say otherwise cannot take them away.
        known = self.read_control('known')
        for row in known['generations']:
            row['release'] = {**row['release'], 'release_id': '0.2.100'}
        self.save('known', known)
        self.start_up()
        self.assertEqual(machine.generations(), [4, 5, 6])
        self.assertEqual(self.offered(), {'5', '6'})
        self.assertEqual(update.protected_generations(), {'5', '6'})

    def test_a_deletion_error_at_the_commit_waits_for_the_next_start(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        self.assertEqual(machine.start(), self.entry_of(6))
        plain = machine.run
        def failing(*command, **kwargs):
            if '--delete-generations' in command:
                raise OSError('profile lock busy')
            return plain(*command, **kwargs)
        with patch.object(update, 'run', failing):
            update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        # Still recorded, so it is not lost: the record goes last.
        self.assertEqual(self.known(), ['6', '5', '4'])
        self.assertEqual(self.offered(), {'4', '5', '6'})
        self.assertEqual(machine.start(), self.entry_of(6))
        self.start_up()
        self.assertEqual(machine.generations(), [5, 6])
        self.assertEqual(self.known(), ['6', '5'])
        self.assertEqual(self.offered(), {'5', '6'})
        self.assertIsNone(self.read_control('retiring'))

    def test_a_power_cut_in_the_commits_retirement_is_finished_by_the_next_start(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        self.assertEqual(machine.start(), self.entry_of(6))
        plain = machine.run
        def cut(*command, **kwargs):
            result = plain(*command, **kwargs)
            if '--delete-generations' in command:
                raise PowerCut()
            return result
        with patch.object(update, 'run', cut), self.assertRaises(PowerCut):
            update.commit()
        self.assertEqual(self.statuses[-1], ('succeeded', 'committed'))
        # The profile generation went; its renamed entry and record stayed.
        self.assertEqual(machine.generations(), [5, 6])
        self.assertIn('4', {row['generation'] for row in state.boot_entries()})
        self.assertEqual(self.known(), ['6', '5', '4'])
        self.assertEqual(machine.start(), self.entry_of(6))
        self.start_up()
        self.assertEqual(self.offered(), {'5', '6'})
        self.assertEqual(self.known(), ['6', '5'])

    def test_a_cut_after_an_unrecorded_generation_lost_its_link_still_drops_its_root(self):
        # 0.2.205 has no record; only its system says what it is. The power
        # goes right after its profile link did.
        machine = self.machine
        self.keep_a_release_before_r1()
        machine.label(self.systems[4], '0.2.205')
        self.save('known', {**self.read_control('known'), 'generations': self.read_control('known')['generations'][:1]})
        roots = self.machine.root / 'roots'
        roots.mkdir()
        (roots / 'good-4').symlink_to(self.systems[4])
        (roots / 'good-5').symlink_to(self.systems[5])
        plain = machine.run
        def cut(*command, **kwargs):
            result = plain(*command, **kwargs)
            if '--delete-generations' in command:
                raise PowerCut()
            return result
        with patch.object(update, 'run', cut), self.assertRaises(PowerCut):
            update.sweep_stranded()
        self.assertEqual(machine.generations(), [5])
        self.assertTrue((roots / 'good-4').is_symlink())
        self.assertEqual(self.read_control('retiring')['generations'],
                         [{'system_generation': '4', 'system_toplevel': self.systems[4]}])
        # Nothing else says what generation 4 was; the journal does.
        self.start_up()
        self.assertFalse((roots / 'good-4').is_symlink())
        self.assertTrue((roots / 'good-5').is_symlink())
        self.assertIsNone(self.read_control('retiring'))
        self.assertEqual(self.offered(), {'5'})

    def test_a_root_that_roots_another_system_now_stays(self):
        machine = self.machine
        self.keep_a_release_before_r1()
        roots = self.machine.root / 'roots'
        roots.mkdir()
        (roots / 'good-4').symlink_to(self.systems[5])
        self.save('retiring', {'schema': 'tiaris.nest.retiring-generations.v1', 'generations': [
            {'system_generation': '4', 'system_toplevel': self.systems[4]}]})
        update.sweep_stranded()
        self.assertTrue((roots / 'good-4').is_symlink())
        self.assertEqual(machine.generations(), [5])

    def test_an_entry_left_without_generation_or_record_goes_at_the_next_start(self):
        # What a cut in older code's cleanup leaves: the record went first.
        machine = self.machine
        self.keep_a_release_before_r1()
        self.systems[6] = machine.system('g6', '26.11')
        self.arm_with_older_code(self.systems[6])
        machine.start()
        update.commit()
        machine.link(5).unlink()
        self.save('known', {**self.read_control('known'), 'generations': self.read_control('known')['generations'][:1]})
        self.assertIn('5', {row['generation'] for row in state.boot_entries()})
        self.start_up()
        self.assertEqual(self.offered(), {'6'})

    def test_a_generation_without_a_record_is_known_by_the_release_its_system_installs(self):
        machine = self.machine
        # Generation 3 runs 0.2.205, generation 4 R1: neither has a record.
        machine.label(self.systems[3], '0.2.205')
        machine.label(self.systems[4], '0.2.211')
        self.save('known', {**self.read_control('known'), 'generations': self.read_control('known')['generations'][:1]})
        self.assertEqual(update.system_release(self.systems[3]), '0.2.205')
        self.assertIsNone(update.system_release(self.systems[5]))
        self.start_up()
        self.assertEqual(machine.generations(), [4, 5])
        self.assertEqual(self.offered(), {'4', '5'})
        self.assertEqual(self.known(), ['5'])
        # A system that does not say its release stays.
        machine.label(self.systems[4], '0.2.205')
        (Path(self.systems[4]) / 'activate').write_text('#!/bin/sh\n')
        self.start_up()
        self.assertEqual(machine.generations(), [4, 5])

    def test_a_release_reads_the_new_names_from_r1_on(self):
        for release, reads in (('0.2.205', False), ('0.2.206-dev.4', False), ('0.2.21', False), ('0.2.207', True),
                               ('0.2.207-dev.1', True), ('0.2.213', True), ('0.3.0', True), ('1.0.0', True),
                               ('', False), ('0.2', False), ('v0.2.213', False), ('00.2.213', False)):
            self.assertIs(update.reads_entry_names({'release': {'release_id': release}}), reads, release)
        for row in ({}, {'release': {}}, {'release': None}, {'release': {'release_id': 213}}):
            self.assertFalse(update.reads_entry_names(row), row)


class BootedEntry(unittest.TestCase):
    """Which generation runs, whatever happened to the entry it started from."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.machine = Machine(Path(self.temporary.name).resolve())
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for name, value in (('ENTRIES', self.machine.entries), ('EFIVARS', self.machine.efivars),
                            ('CURRENT_SYSTEM', self.machine.current), ('PROFILE', self.machine.profiles / 'system'),
                            ('STORE_PATH', __import__('re').compile(str(self.machine.store) + '/.+')),
                            ('read', lambda path, **kwargs: Path(path).read_bytes())):
            stack.enter_context(patch.object(state, name, value))
        self.old = self.machine.system('old', '26.05')
        self.new = self.machine.system('new', '26.05')
        for toplevel in (self.old, self.new):
            self.machine.profile_set(toplevel)
            self.machine.install(toplevel, '26.05')
        self.machine.bootctl('set-default', 'nixos-generation-2.conf')
        self.machine.start()

    def test_an_entry_renamed_during_this_boot_still_names_its_generation(self):
        # Generation 3 starts the same system: only the old name says which ran.
        self.machine.profile_set(self.new)
        self.machine.install(self.new, '26.11')
        self.assertEqual(state.current()['system_generation'], '2')
        self.assertTrue(state.HASHED_ENTRY.fullmatch(state.current()['loader_entry']))

    def test_a_26_11_entry_gone_during_this_boot_is_found_by_its_system(self):
        self.machine.install(self.new, '26.11')
        self.machine.start()
        (self.machine.entries / (state.current()['loader_entry'])).rename(self.machine.entries / ('nixos-' + 'f' * 64 + '+3-0.conf'))
        self.assertEqual(state.current(), {'system_generation': '2', 'system_toplevel': self.new,
                                           'loader_entry': 'nixos-' + 'f' * 64 + '.conf'})

    def test_an_entry_that_starts_another_system_is_refused(self):
        self.machine.set_variable('LoaderEntrySelected', 'nixos-generation-1.conf')
        with self.assertRaisesRegex(ValueError, 'differs from booted system'):
            state.current()
        self.machine.set_variable('LoaderEntrySelected', 'auto-efi-shell')
        with self.assertRaisesRegex(ValueError, 'not an appliance generation'):
            state.current()

    def test_entries_of_a_live_generations_specialisation_stay(self):
        specialisation = Path(self.new) / 'specialisation/exam'
        specialisation.parent.mkdir()
        specialisation.symlink_to(self.old)
        body = f'version Generation 2 x\noptions init={self.old}/init\n'
        for name in ('nixos-' + 'e' * 64 + '.conf', 'nixos-' + 'd' * 64 + '.conf'):
            (self.machine.entries / name).write_text(body)
        (self.machine.entries / ('nixos-' + 'd' * 64 + '.conf')).write_text(body.replace('Generation 2', 'Generation 7'))
        with patch.object(state, 'sync_dir', lambda path: None):
            state.drop_stale_entries()
        self.assertTrue((self.machine.entries / ('nixos-' + 'e' * 64 + '.conf')).exists())
        self.assertFalse((self.machine.entries / ('nixos-' + 'd' * 64 + '.conf')).exists())

    def test_boot_counters_are_not_part_of_an_entry_id(self):
        self.assertEqual(state.entry_id('nixos-' + 'a' * 64 + '+3.conf'), 'nixos-' + 'a' * 64 + '.conf')
        self.assertEqual(state.entry_id('nixos-' + 'a' * 64 + '+0-3.conf'), 'nixos-' + 'a' * 64 + '.conf')
        self.assertIsNone(state.entry_id('nixos-generation-2-specialisation-x.conf'))
        self.assertIsNone(state.entry_id('memtest86.conf'))


if __name__ == '__main__':
    unittest.main()
