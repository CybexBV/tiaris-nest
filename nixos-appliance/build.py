#!/usr/bin/env python3
"""Build exact public inputs; release signing is always outside Nix evaluation."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

REPO = Path(__file__).resolve().parent.parent


def run(*command, **options):
    return subprocess.run([str(item) for item in command], check=True, text=True,
                          stdout=subprocess.PIPE, **options).stdout.strip()


def sha256(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require_legacy_origin(compiled, expected_origin):
    """A production build accepts exactly the rename's former name, nothing else."""
    origins = {}
    exec((REPO / 'tools/production_origins.py').read_text(), origins)
    fixed = {origins['PRODUCTION_MANAGE_ORIGIN']: origins['FORMER_PRODUCTION_MANAGE_ORIGIN'],
             origins['FORMER_PRODUCTION_MANAGE_ORIGIN']: ''}
    if expected_origin in fixed and compiled != fixed[expected_origin]:
        raise ValueError('compiled bootstrap legacy Tiaris origin differs from the production rename')


def github_repositories():
    """tools/github_repositories.py: the current and former names of each repository."""
    spec = importlib.util.spec_from_file_location('github_repositories', REPO / 'tools/github_repositories.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def repository_names(repository):
    """Every GitHub name of `repository` (old and new, after a rename)."""
    return github_repositories().names(repository)


def clean_checkout(directory, revision, repository):
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('source revision must be exact lowercase 40-hex')
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('source checkout must be an ordinary directory')
    if run('git', '-C', directory, 'rev-parse', '--show-toplevel') != str(directory):
        raise ValueError('source path is not a checkout root')
    origins = {'https://github.com/' + name for name in repository_names(repository)}
    if run('git', '-C', directory, 'remote', 'get-url', 'origin').removesuffix('.git') not in origins:
        raise ValueError('source checkout origin differs from its environment')
    if run('git', '-C', directory, 'rev-parse', 'HEAD') != revision:
        raise ValueError('source checkout differs from requested revision')
    if run('git', '-C', directory, 'status', '--porcelain', '--untracked-files=all'):
        raise ValueError('release builds require clean source checkouts')


def public_key(value):
    if len(base64.b64decode(value, validate=True)) != 32:
        raise ValueError('public key must contain 32 bytes')
    return value


def publish(source, destination):
    # Never replace an artifact another invocation has already produced.
    with Path(source).open('rb') as incoming, destination.open('xb') as output:
        shutil.copyfileobj(incoming, output, 1024 * 1024)
        output.flush()
        os.fsync(output.fileno())
    destination.chmod(0o444)


def extract(iso, path, destination):
    run('xorriso', '-osirrox', 'on', '-indev', iso, '-extract', path, destination,
        stderr=subprocess.DEVNULL)


def inspect_template(iso, package, args, work):
    expected = {
        '/tiaris/release-public-key': (args.release_public_key + '\n').encode(),
        '/tiaris/provisioning-public-keys': ('\n'.join(args.provisioning_public_key) + '\n').encode(),
        '/tiaris/nixos-appliance': b'3\n',
        '/TIARIS_PROVISIONING.BIN': bytes(8192),
    }
    for index, (path, content) in enumerate(expected.items()):
        target = work / ('inspect-' + str(index))
        extract(iso, path, target)
        if target.read_bytes() != content:
            raise ValueError('built ISO public trust or personalization input differs')
    bootstrap = work / 'embedded-bootstrap'
    extract(iso, '/tiaris/bootstrap/tiaris-nest-bootstrap', bootstrap)
    if sha256(bootstrap) != sha256(package / 'bin/tiaris-nest-bootstrap'):
        raise ValueError('ISO bootstrap differs from verified compiled package')
    if run(package / 'bin/tiaris-nest-bootstrap', 'required-manage-origin') != args.expected_manage_origin:
        raise ValueError('compiled bootstrap Tiaris origin differs')
    require_legacy_origin(run(package / 'bin/tiaris-nest-bootstrap', 'legacy-manage-origin'),
                          args.expected_manage_origin)
    grub = work / 'grub.cfg'
    extract(iso, '/EFI/BOOT/grub.cfg', grub)
    content = grub.read_text()
    entries = re.findall(r'^\s*menuentry\s+[\'"]([^\'"]+)[\'"]', content, re.MULTILINE)
    if entries != ['Install Tiaris Nest'] or re.search(r'^\s*submenu\s', content, re.MULTILINE):
        raise ValueError('ISO must expose exactly one branded installer entry')
    report = subprocess.run(['xorriso', '-indev', str(iso), '-find', '/TIARIS_PROVISIONING.BIN', '-exec', 'report_lba', '--'],
                            check=True, text=True, capture_output=True)
    rows = re.findall(r'File data lba:\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,', report.stdout + report.stderr)
    if len(rows) != 1 or int(rows[0][0]) != 0 or int(rows[0][2]) != 4 or int(rows[0][3]) != 8192:
        raise ValueError('personalization slot must have one contiguous 8192-byte ISO extent')
    offset = int(rows[0][1]) * 2048
    with iso.open('rb') as stream:
        stream.seek(offset)
        if stream.read(8192) != bytes(8192):
            raise ValueError('personalization offset does not contain the zero placeholder')
    return offset


USB_INSTALLER_FILES = ('tiaris-usb-installer.img', 'tiaris-usb-installer.json')


def export_usb_installer(stick, output):
    """Copy the stick image and its build record beside the template ISO.

    Release signing names the image in the manifest (`nest-release.py manifest
    --usb-installer-image`). The record must describe the image it sits beside."""
    image, record = (Path(stick) / name for name in USB_INSTALLER_FILES)
    metadata = json.loads(record.read_text())
    if (metadata.get('image') != USB_INSTALLER_FILES[0] or metadata.get('size_bytes') != image.stat().st_size
            or metadata.get('sha256') != sha256(image)):
        raise ValueError('USB installer build record differs from its image')
    for name in USB_INSTALLER_FILES:
        publish(Path(stick) / name, output / name)


def require_workstation_agent_cache(cache, agent):
    manifest = json.loads((cache / 'manifest.json').read_bytes())
    paths = {row['path'] for row in manifest['store_paths']}
    if str(agent) not in paths:
        raise ValueError('signed appliance cache omits the exact workstation agent output')


def require_workstation_custom_cache(cache, outputs):
    manifest = json.loads((cache / 'manifest.json').read_bytes())
    paths = {row['path'] for row in manifest['store_paths']}
    if not outputs or any(str(output) not in paths for output in outputs):
        raise ValueError('signed appliance cache omits current Blueprint custom outputs')


# Release size budgets (guard against accidental closure regressions).
ISO_SIZE_BUDGET_BYTES = 1024 * 1024 * 1024
CLOSURE_SIZE_BUDGET_BYTES = 1500 * 1024 * 1024


def report_closure_sizes(cache):
    manifest = json.loads((cache / 'manifest.json').read_bytes())
    nar_dir = cache / 'nar'
    entries = []
    for row in manifest['store_paths']:
        store_hash = Path(row['path']).name.split('-', 1)[0]
        archive = nar_dir / f'{store_hash}.nar.zst'
        compressed = archive.stat().st_size if archive.is_file() else 0
        entries.append((compressed, row['nar_size'], row['path']))
    entries.sort(reverse=True)
    total_compressed = sum(item[0] for item in entries)
    total_nar = sum(item[1] for item in entries)
    print(f'==> Closure size: {total_compressed / (1024 ** 2):.1f} MiB compressed '
          f'({total_nar / (1024 ** 2):.1f} MiB NAR across {len(entries)} store paths)',
          file=sys.stderr, flush=True)
    for compressed, nar_size, path in entries[:15]:
        print(f'    {compressed / (1024 ** 2):6.1f} MiB zst ({nar_size / (1024 ** 2):6.1f} MiB NAR)  {Path(path).name}',
              file=sys.stderr, flush=True)
    if total_compressed > CLOSURE_SIZE_BUDGET_BYTES:
        raise ValueError(
            f'system closure compressed size ({total_compressed} bytes) exceeds budget ({CLOSURE_SIZE_BUDGET_BYTES} bytes)'
        )


def build(args):
    manage = Path(args.manage_source_dir).absolute()
    repositories = github_repositories()
    clean_checkout(REPO, args.source_revision, repositories.NEST)
    clean_checkout(manage, args.manage_source_revision, repositories.TIARIS)
    run(sys.executable, REPO / 'tools/nest-release.py', 'validate-manage-origin',
        '--expected-manage-origin', args.expected_manage_origin)
    public_key(args.release_public_key)
    keys = args.provisioning_public_key
    if not 1 <= len(keys) <= 8 or sorted(set(keys)) != keys:
        raise ValueError('provisioning public keys must be sorted and unique')
    for key in keys:
        public_key(key)
    version = tomllib.loads((REPO / 'Cargo.toml').read_text())['package']['version']
    output = Path(args.unsigned_output_dir or args.output_dir).absolute()
    output.mkdir(parents=True, exist_ok=True)
    if output.is_symlink() or any(output.iterdir()):
        raise ValueError('output directory must be an ordinary empty directory')
    with tempfile.TemporaryDirectory(prefix='.nest-build-', dir=output.parent) as temporary:
        work = Path(temporary)
        archive_dir = work / 'manage-source'
        archive = Path(run(REPO / 'nixos-appliance/build-manage-source-archive.sh',
                           '--source-dir', manage, '--revision', args.manage_source_revision, '--output-dir', archive_dir))
        inputs = dict(manageRepo=str(manage), manageSourceArchive=str(archive),
                      manageSourceRevision=args.manage_source_revision, sourceRevision=args.source_revision,
                      releasePublicKey=args.release_public_key, provisioningPublicKeys=keys,
                      manageOrigin=args.expected_manage_origin, sourceDateEpoch=args.source_date_epoch)
        if args.journey_ca_certificate:
            # The install journey only: a test CA its Nest trusts (default.nix).
            inputs['journeyCaCertificate'] = str(Path(args.journey_ca_certificate).absolute())
        expression = work / 'build.nix'
        expression.write_text('let args = builtins.fromJSON ' + json.dumps(json.dumps(inputs))
                              + '; in import ' + str(REPO / 'nixos-appliance') + ' args\n')
        def nix(attribute):
            return Path(run('nix-build', expression, '-A', attribute, '--no-out-link'))
        if args.kind == 'template':
            image = nix('iso')
            candidates = list((image / 'iso').glob('*.iso'))
            if len(candidates) != 1:
                raise ValueError('Nix ISO output must contain one image')
            iso = candidates[0]
            bootstrap = nix('bootstrap')
            offset = inspect_template(iso, bootstrap, args, work)
            iso_size = iso.stat().st_size
            print(f'==> Setup ISO size: {iso_size / (1024 ** 2):.1f} MiB', file=sys.stderr, flush=True)
            if iso_size >= 2 * 1024 ** 3:
                raise ValueError('installer exceeds the GitHub per-asset publication limit')
            if iso_size > ISO_SIZE_BUDGET_BYTES:
                raise ValueError(f'setup ISO size ({iso_size} bytes) exceeds budget ({ISO_SIZE_BUDGET_BYTES} bytes)')
            pin = json.loads(run('nix-instantiate', '--eval', '--strict', '--json', '--expr',
                                 'let pin = import ' + str(REPO / 'release/nixpkgs.nix')
                                 + '; in { inherit (pin) revision release; }'))
            metadata = dict(schema='tiaris.nest.installer-template-build.v3', version=version,
                            architecture='x86_64-linux', base_os='nixos', base_os_version=pin['release'],
                            manage_origin=args.expected_manage_origin, package_delivery='system-closure-v1',
                            size_bytes=iso_size, template_sha256=sha256(iso),
                            personalization_offset=offset, personalization_size=8192,
                            placeholder_sha256=hashlib.sha256(bytes(8192)).hexdigest(),
                            nixpkgs_revision=pin['revision'], provisioning_public_keys=keys,
                            envelope_max_validity_hours=int(run(
                                bootstrap / 'bin/tiaris-nest-bootstrap',
                                'envelope-max-validity-hours')),
                            # Signed after the validity: this ISO can stay
                            # generic (all-zero slot) and be claimed.
                            setup_claim_protocol=int(run(
                                bootstrap / 'bin/tiaris-nest-bootstrap',
                                'setup-claim-protocol')))
            name = 'tiaris-nest-appliance-template-' + version + '-x86_64-linux'
            metadata_file = work / 'template.json'
            metadata_file.write_text(json.dumps(metadata, sort_keys=True, separators=(',', ':')) + '\n')
            publish(iso, output / (name + '.iso'))
            publish(metadata_file, output / (name + '.json'))
            # Every release carries the stick: a Tiaris revision without one does not build.
            export_usb_installer(nix('usbInstaller'), output)
        else:
            cache, metadata = nix('unsignedCache'), nix('buildMetadata')
            require_workstation_agent_cache(cache, nix('workstationAgent'))
            custom_outputs = json.loads(run('nix-instantiate', '--eval', '--strict', '--json',
                                            expression, '-A', 'workstationCacheSeedPaths'))
            require_workstation_custom_cache(cache, custom_outputs)
            report_closure_sizes(cache)
            if args.unsigned_output_dir:
                # Ordinary files survive transfer into an isolated signing job.
                shutil.copytree(cache, output / 'cache')
                publish(metadata, output / 'build-metadata.json')
            else:
                name = 'tiaris-nest-appliance-closure-' + version + '-x86_64-linux'
                subprocess.run([sys.executable, str(REPO / 'tools/pack-system-closure.py'),
                                '--cache', str(cache), '--build-metadata', str(metadata),
                                '--private-key', args.private_key, '--output', str(output / (name + '.tar.zst')),
                                '--metadata-output', str(output / (name + '.json'))], check=True)
    print(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('kind', choices=['template', 'closure'])
    for option in ('manage-source-dir', 'manage-source-revision', 'source-revision', 'expected-manage-origin', 'release-public-key'):
        parser.add_argument('--' + option, required=True)
    parser.add_argument('--provisioning-public-key', action='append', required=True)
    parser.add_argument('--source-date-epoch', type=int, required=True)
    parser.add_argument('--private-key')
    parser.add_argument('--journey-ca-certificate',
                        help='install journey only: the public certificate of its test CA; never for a release')
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--output-dir')
    destination.add_argument('--unsigned-output-dir')
    args = parser.parse_args()
    if args.source_date_epoch < 1:
        parser.error('source date epoch must be positive')
    if args.kind == 'template' and (args.unsigned_output_dir or args.private_key):
        parser.error('template builds require --output-dir and never take a private key')
    if args.kind == 'closure' and bool(args.private_key) == bool(args.unsigned_output_dir):
        parser.error('closure requires either --unsigned-output-dir or --output-dir with --private-key')
    build(args)


if __name__ == '__main__':
    main()
