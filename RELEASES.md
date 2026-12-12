# Nest releases

Current appliance builds use NixOS from the same non-flake nixpkgs pin as the
workstation runtime. Ubuntu appliances require human reinstall; they are never
an update predecessor for a NixOS candidate.

See [Preparing a Tiaris Live image](docs/live-image.md) for the separate, opt-in practice exam build.

## Signed artifacts

The outer `tiaris.nest.release.v1` remains stable:

- `artifact`: the Nest service binary.
- `installer_iso_template_v3`: immutable x86-64 UEFI/USB ISO, exact 8192-byte
  zero personalization slot, `system-closure-v1`, public provisioning keys,
  canonical HTTPS `manage_origin` and its separate V3 signature.
- `appliance_release_v1`: inner `tiaris.nest.appliance-release.v3`, signing the
  closure URL/size/SHA-256, system toplevel, NixOS release, Nest/Tiaris/nixpkgs
  revisions, SQLite migration inventory and five system version anchors.
- `workstation_netboot`: the signed kernel, bootstrap initrd and store squashfs.
- `usb_installer_image_v1`: the generic USB installer stick for computers,
  asset `tiaris-usb-installer-VERSION.img`. Exactly `version`, `url`,
  `size_bytes`, `sha256`, `manage_source_revision` (the pinned Tiaris revision
  it was built from, equal to the closure's) and `signature`, over
  `TIARIS-NEST-USB-INSTALLER-IMAGE-V1\n` and those five values, one per line
  in the order version, revision, size, SHA-256, URL. Releases before it have
  no stick; every release built by `release.yml` or the development release
  script has one. The key is not in the compatibility asset's artifact set:
  that asset binds the whole manifest by SHA-256. Signing refuses a stick whose
  protocol is below the Nest's `MINIMUM_STICK_PROTOCOL`.

The closure filename is
`tiaris-nest-appliance-closure-VERSION-x86_64-linux.tar.zst`. Installer admission
caps it at 4 GiB compressed; publication assets must each remain below 2 GiB.
The bounded canonical USTAR contains its manifest, cache metadata, NARInfos,
`nar/` and signed NARs. Regular tar members are root-owned mode 0644; the directory
is mode 0755. NAR integrity, signatures, graph closure and actual embedded Tiaris
source bytes are checked independently by both release tooling and Rust.

The companion `tiaris.nest.release-compatibility.v1` asset keeps its historical
`appliance_package_snapshot` identity slot for the system closure. Canonical
UTF-8 sorted compact JSON plus one LF is signed with
`TIARIS-NEST-RELEASE-COMPATIBILITY-V1\n`. It binds the exact main manifest,
component compatibility contract, and all artifact identities. Protocol 4 and
workstation runtime epoch 1 / `split-squashfs-v1` remain unchanged. The additive
`workstation_netboot_transport_v1` capability permits an unsigned fixture endpoint
only after normal signed-descriptor verification; see the
[transport contract](protocol/workstation-transport-v1.md).

See [the exact V3 protocol](protocol/appliance-v3.md) and the
[build/layout guide](nixos-appliance/README.md).

## Build, sign and verify

Build clean committed Nest and Tiaris sources. `release/workstation-netboot-source.json`
pins the development repository and exact Tiaris revision. Both appliance and
workstation evaluate the one `release/nixpkgs.nix` pin. The unsigned builder never
receives private signing credentials. `build-closure.sh --unsigned-output-dir`
exports cache plus `build-metadata.json`; `tools/pack-system-closure.py` verifies,
signs and packs it outside Nix. `build-template.sh` checks the embedded origin,
public keys, one branded boot entry and contiguous zero slot.

```sh
python3 -B -m unittest discover -s tools/tests -v
cargo test --locked python_packer_archive_verifies_and_extracts_in_rust -- --ignored
python3 tools/nest-release.py verify \
  --manifest dist/tiaris-nest-release.json \
  --artifact dist/tiaris-nest-x86_64-linux \
  --installer-iso-template dist/tiaris-nest-appliance-template-VERSION-x86_64-linux.iso \
  --appliance-system-closure dist/tiaris-nest-appliance-closure-VERSION-x86_64-linux.tar.zst \
  --workstation-netboot-bundle "$WORKSTATION_BUNDLE" \
  --workstation-netboot-tree "$WORKSTATION_TREE" \
  --usb-installer-image dist/tiaris-usb-installer-VERSION.img \
  --expected-manage-origin "$TIARIS_NEST_BUILD_MANAGE_ORIGIN" \
  --trusted-public-key "$TIARIS_NEST_UPDATE_TRUSTED_PUBLIC_KEY"
```

Signer-side build metadata is additional local provenance, not a published
artifact. Verification remains self-contained from signed descriptors and
artifact bytes. The embedded plain-file Tiaris source store root must match
both the exact Git revision and workstation source digest/size. Source archives
from historical releases remain available with those releases; the new closure
contains its exact current source.

Within a runtime compatibility epoch, reusing the same runtime SemVer requires
an identical descriptor, including its immutable URL. A changed descriptor
requires greater runtime SemVer; advancing a runtime or compatibility epoch
also requires changed bundle bytes. Successor verification runs before signing
compatibility and again immediately before immutable publication.

### Production Management origin

Production Manage is `https://manage.tiaris.com`. Every Nest release is built
for one Management origin, named in its signed installer descriptor; a Nest
connects only to that origin. A production release is built with the repository
variable `CYBEX_JAMES_BUILD_MANAGE_ORIGIN` set to `https://manage.tiaris.com`.
When that variable is unset, the Nest binaries are still built for
`https://manage.tiaris.com`, never for the former name.

Production releases up to and including v0.2.99 were built for the former name,
`https://manage.cybex.net`. The publish and promotion gates accept both names as
production (`tools/production_origins.py`) and refuse every other origin.

A release lineage keeps its origin. The one exception is a one-time change from
`https://manage.cybex.net` to `https://manage.tiaris.com`, owner decision of
13 November 2026, recorded in `release/production-origin-transition.json`. The
record names the exact last former-name release (v0.2.99 and the SHA-256 of its
two signed descriptors). Release signing and the successor check before
publication admit the change only when the predecessor is exactly that release.
The pair of origins is fixed in `tools/nest-release.py`, so the record cannot
allow the change back or any other change. After the first `manage.tiaris.com`
release is published, it is the predecessor and the record no longer applies.

Releases before v0.2.122 are reinstall-only for that change: their
binaries require the installed provisioning state to name their own origin, so
an update from a `https://manage.cybex.net` Nest boots and rolls back
(`local_health_failed`).

From v0.2.122 a build for `https://manage.tiaris.com` also accepts installed
state that records `https://manage.cybex.net`, and uses the new origin for it
(`LEGACY_MANAGE_ORIGIN` and `effective_manage_origin` in
`src/provisioning/mod.rs`). Nothing on disk is rewritten: the provisioning
state, install plan and configuration keep the old value, and configuration
loading maps it, so the Manage client, boot grants, contact receipts and the
console all use the new origin. The boot network guard and the update's
candidate contact check ask `tiaris-nest-bootstrap effective-manage-origin`.
The alias is one way and one pair: a build for `https://manage.cybex.net`
accepts nothing new, `https://manage.tiaris.com` is never mapped back, and any
other recorded origin is refused. A build whose origin, or whose optional
`TIARIS_NEST_BUILD_LEGACY_MANAGE_ORIGIN` (proof builds only), is a production
name does not compile with any other pair, and `nixos-appliance/build.py`
checks the compiled `legacy-manage-origin`. Media recovery onto such a disk
stays exact (`src/provisioning/recovery.rs`): reinstall it instead.

### Where the runtime pin lives

`release/workstation-netboot-source.json` and `release/coordinated.json` on `main`
are informational: they hold whichever pin was last merged to `main`. They are
neither the production nor the development pin, and no release builds from them
on `main`. The copy on `main` says so in its `informational` field, and
`tools/coordinated-release.py validate` (the release workflow's first check)
refuses a pin with any field beyond `repository`, `revision` and
`runtime_version`, so a tag that skipped `pin` cannot build. `pin` writes exactly
those three fields.

The file stays on `main` because two readers still use it there:

- builds of `main` itself (`release/workstation-netboot.nix` and the appliance
  closure), whose workstation cache seeds fall back to the built-in Taskbar/Dock
  selection when the pinned development revision predates
  `deploy/nixos/tiaris-workstation-cache-seeds.nix`;
- the production coordinator, which reads its `runtime_version` as the
  anti-regression baseline before it re-pins.

- **Production.** The Tiaris release controller clones `main`, runs
  `tools/coordinated-release.py pin`, commits the result and pushes only the
  `vX.Y.Z` tag. The pin of a production release is the one committed at its tag
  (`git show vX.Y.Z:release/workstation-netboot-source.json`); tag commits are not
  merged back to `main`.
- **Development.** Development-signed candidates for `https://dev.tiaris.com` use
  `X.Y.Z-dev.N` versions, so they never collide with a production tag and order
  below the production `X.Y.Z` they precede. `tools/coordinated-release.py pin`
  accepts that form; the pin is committed on a `release/dev-nest-X.Y.Z-dev.N`
  branch (which runs ordinary `fast` CI) and is never tagged or merged. The
  development repository's `deploy/dev/build-nest-dev-release.sh` builds it; see
  its development deployment runbook.
- **Any release.** The signed manifest carries the same facts as
  `workstation_netboot.runtime_version` and `workstation_netboot.manage_source_revision`.
  Use those, or the file at the release's tag or branch, never the copy on `main`.

### Reusing an unchanged workstation runtime

A Nest release does not need a new runtime version when its runtime is unchanged.
The runtime bundle is built only from the pinned Tiaris revision and the nixpkgs
pin: three development builds of one Tiaris revision with different Nest revisions
gave byte-identical bundles. What used to differ was the signed descriptor, whose
URL names the release that carries the bundle.

When the release pins the published runtime's version, Tiaris revision and nixpkgs
pin, it carries that runtime's signed descriptor verbatim
(`tools/nest-release.py manifest --reuse-workstation-netboot PUBLISHED_MANIFEST`):
same URL (still the release that first published it), bytes and signature. Nothing
is rebuilt, and computers on that runtime see no update. `workstation-runtime-plan`
answers `reuse=true` or `reuse=false` for a build; `release.yml` uses it, downloads
the published bytes instead of building them and attaches the same bytes to the
new release as well. A different revision, nixpkgs pin or packaged source at the
published version is refused with the changed input named: advance
`deploy/nixos/workstation-netboot-version`, or pin the published runtime's inputs.

### Minimum source release

A Nest update runs the update code of the release the Nest runs, not the new
one's. When a release needs newer update code (NixOS 26.11 renames every boot
entry: only releases with tiaris-nest fabe5ce survive that), name the first
release that has it in `release/minimum-source-release`: one stable `X.Y.Z`,
nothing else. `tools/nest-release.py manifest` then signs it into the descriptor
as `minimum_source_release` and embeds the stepping stone: the newest published
release (`--previous-manifest`, which `release.yml` and Tiaris's development
signer pass), or, while that release carries the same requirement, the stepping
stone it names. Without a published release of `X.Y.Z` or later the manifest is
refused. Manage offers a Nest older than `X.Y.Z` the stepping stone first, so a
Nest that was offline for weeks goes old, stepping stone, new by itself, and the
Nest refuses such a release itself as well. The release in the setting must
already read the field (this change, 2026-12): older Nests cannot read a
descriptor that has it. Development releases count by their number, so give
development's first such release the same `X.Y.Z` (`0.2.205-dev.1` meets
`0.2.205`). Keep the setting for every later release while a Nest may still run
an older one: the stepping stone's files stay on its GitHub release.

### Repository names

`CybexHQ/james` was renamed `CybexHQ/tiaris-nest`, and `CybexHQ/development`
`CybexHQ/tiaris` (2026-11-15). GitHub redirects the old names, but its API and
`GITHUB_REPOSITORY` give the new name, while signed releases keep the URLs they
were published with. Every check of a repository name or GitHub URL treats both
names as the same repository: `release/github-repositories.json` lists them, and
`tools/github_repositories.py` (Python and workflow shell) and
`release/workstation-netboot.nix` read it. Never remove a name from that file. Its
`current` names are the new ones; new records, URLs and pins spell them. Signed
records and old-release fixtures keep the old names. `main`'s copy of
`release/workstation-netboot-source.json` keeps `CybexHQ/development` until the
next `tools/coordinated-release.py pin` rewrites it.

Never create a new repository under an old name. GitHub then stops redirecting
it, so the old-name URLs in signed releases stop working on installed Nests, and
these checks would trust the new repository as this one.

## Release policy fast-v1 (owner, 2026-11-02)

Production Nest releases must take roughly 10–30 minutes from tag to promotion.
The required path (`release.yml`) is:

| Job | Typical duration |
| --- | --- |
| Build and sign release candidate once: the gates (installer and release contracts, Rust production release gate, pinned workstation netboot expressions) run beside the reproducible build and must all pass before signing, self-verification and the sealed receipt | about 10–12 min |
| Attest and stage immutable candidate (exact-byte verification, attestation, immutable publication, per-asset `gh release verify-asset`, predecessor recheck) | about 4–5 min |
| Verify published closure through the candidate downloader (no VM) | about 2–3 min |
| Promote (automatic for non-coordinated tags; `approve-coordinated-release.yml` for coordinated tags) | under 1 min |

The workflow has one self-hosted runner, so separate jobs can only run one after
another. The gates therefore run inside the build job, from a clean checkout of the
exact tag (`release/beast/release-gates.sh`), and every attempt joins them before it
signs anything. Its `expiry` gate (the audit exceptions' review dates) needs
nothing but `date`: the Tiaris release controller runs it in its clone before it tags,
so an exception past its review date costs no version number. Inside the build container the workstation runtime, the Nest system
closure and the setup media build side by side; Nix's store locks build the Tiaris
agent and kiosk they share once. The runtime archive uses `zstd -3`: its squashfs is
already zstd-compressed, so a higher level saved under 1% and cost minutes.

Under the previous policy the warm VM job ("Boot, install, adopt, and reboot exact
candidate", 44–50 min measured) sat between build and publication, and the cold VM
job ("Verify published NixOS release in an isolated fixture", 25–80 min) between
publication and promotion; v0.2.73 took 89 min end to end, v0.2.78 failed after
2 h 34 min on a harness deadlock.

Warm and cold VM qualification are **not** on the release path. A release is
published and promoted without VM proof by policy, and says so: its notes carry
`Tiaris-VM-Qualification: on-demand` (releases staged before 21 November 2026 say
`nightly`; promotion accepts both, and nothing ever ran it on a schedule). Publication adds `Tiaris-Public-Closure: required`;
promotion replaces only that line with `Tiaris-Public-Closure: passed` and the exact
public-closure artifact ID and SHA-256. No release claims VM evidence it does not
have; published assets no longer include VM qualification receipts.

The VM harness is unchanged and runs on demand from
`.github/workflows/nest-vm-qualification.yml` (`workflow_dispatch` and
`workflow_call`, inputs `tag`, `warm`, `cold`). It must run at the release tag,
because the protected `production-release-qualification` environment admits only
`v*` tag refs and GitHub checks the run's own ref:

```sh
tag=$(gh release view --repo CybexHQ/tiaris-nest --json tagName --jq .tagName)   # GitHub Latest
gh workflow run nest-vm-qualification.yml --repo CybexHQ/tiaris-nest --ref "$tag" -f tag="$tag"
```

Any other ref fails in the first job with that command. A `workflow_call` caller must
itself run at the tag ref. The workflow exists only in tags cut after it merged; v0.2.78
and earlier cannot be VM-qualified through it. `tools/vm-qualification-target.py` binds the run to one immutable release,
its exact `release.yml` push run and its build-once candidate receipt; both VM jobs
download the published bytes and verify them against that receipt before booting.
Warm qualification resolves the release's published predecessor, so it applies to
the newest release (an older tag fails closed once a later release is published).
It runs only when someone starts it; nothing schedules it. Its result is evidence
only; it never publishes, promotes or edits a release.

Signatures, attestation, immutability, published-byte verification, production-origin
admission, predecessor lineage rechecks and the protected environments are unchanged.

## Qualification and publication

The sections below describe the VM qualification harness. Under release policy
fast-v1 it runs only through `nest-vm-qualification.yml`.

Published ancestry and the upgrade fixture are separate identities. Keep
`tiaris-nest-build-predecessor.json` as published ancestry. A historical old-key
publication requires an exact current-key signed authorization; no general trust
in that old key or historical recovery URL is introduced.

Warm VM qualification exercises real fresh installation, a strictly lower-version
signed NixOS predecessor, real update, and automatic rollback. Supply both `TIARIS_NEST_NIXOS_QUALIFICATION_PREDECESSOR_DIR` and
`TIARIS_NEST_NIXOS_QUALIFICATION_PREDECESSOR_MANIFEST_SHA256` when the latest
publication is Ubuntu. Never relabel Ubuntu or fake a same-version update.
The qualified predecessor receipt binds the separately retained predecessor
manifest by `manifest_sha256`.

Warm predecessor transport may use `release/beast/release_speed.py cache` when
published ancestry, an explicit signed NixOS predecessor pair and a private
cache root are all configured. The wrapper re-resolves published ancestry,
compares it with `tiaris-nest-build-predecessor.json`, authenticates the signed
metadata, and runs the existing complete predecessor verifier on every hit and
miss. It caches immutable transport bytes only. It never caches a successful
installation, VM disk, database, session, acceptance receipt
or cold-download result. Cache outputs are independent read-only copies; the
publication gate still resolves ancestry again.

When any cache prerequisite is absent, the workflow retains the existing
authenticated predecessor resolver. Cold qualification never consults this
cache: it independently downloads the published assets and checks them against
the sealed candidate receipt before booting. The separate `cache` command
supports only the network-enabled `--mode github-warm`; `cache --mode
candidate-only` remains unsupported. There is no supported offline/no-fetch
cache execution mode.

The `nixos-appliance/qualification/` harness installs only against the isolated
Manage fixture (`--isolated-manage-config`, see
`nixos-appliance/qualification/PRODUCTION.md`): the guest boots the generic
ISO and the fixture claims it with the code from its own database, so an
external development Manage, its token file and device-admission helper can no
longer install a candidate. It creates its own bridge, TAPs and disposable QEMU
disks; it refuses existing lab adoption. Despite its retained workflow
filename, `run-production-qualification.py` does not contact production or copy
a production database. It captures fresh inventory before disk approval and
admits only the newly reserved fixture ID.

Acceptance binds closure, toplevel, generation, source, permanent identity and
observed reboot. Rollback must be appliance-initiated; a host reset never counts.
UEFI uses Secure Boot off. Real recovery SSH login and
root/password rejection, source-free Standard/Dock/Dock-fixture preparation, real PXE
installation and managed workstation reboot/compliance remain required. Private
serial logs and secrets are never publication evidence.

The release workflow keeps its build, publish, public-closure and promote stages;
warm and cold VM stages moved to `nest-vm-qualification.yml`. It attests the
immutable artifacts. Coordinated tags remain unpromoted until separate explicit
approval. `promote-production-release.py
--verify-only` performs no publication change. Feature-branch engineering does not
authorize tagging, publication, production promotion or reinstalling a live appliance.
Production-origin qualification remains blocked until a separately reviewed
isolated deployment supports the exact signed production origin. The current
runner accepts development origins only, and publish/promotion reject development
artifacts. Representative physical hardware checks remain separately required;
development receipts cannot be reused as production acceptance.

The current release-speed wrapper can conservatively admit and time a complete
serial warm or cold runner invocation, but its `run` command requires separately
approved root-private candidate, predecessor, profile, lease, disk, evidence and
timing storage. The protected runner does not yet provide that staging adapter,
so the workflow intentionally continues to invoke the existing lifecycle runner
directly. It does not enable phase concurrency, predecessor-fixture reuse or
neutral cold preparation. Cache timing, when available, is uploaded separately
as the allowlisted `timing.json`, named by workflow run and attempt; private child
logs are never uploaded. The five warm and two cold acceptance members remain
separate success-gated artifacts.

For a warm phase, `run --candidate-only` means prepublication execution without
a tag, publication or promotion. It remains subject to the normal exact-source,
private-path, signed-media and resource admission and may fetch through the
existing authenticated transport. `run --offline-artifacts` remains refused,
including in candidate-only mode. Cold candidate-only is also refused because it
cannot establish independently downloaded published proof.

The wrapper removes only `SUDO_UID` and `SUDO_GID` from the qualification child
environment. All other inherited entries, including existing authentication
transport, are preserved; the exception prevents the child from transferring
the evidence tree away from root before mandatory acceptance completes. A future
workflow adapter must stage private inputs and explicitly export only accepted
mandatory receipts plus the allowlisted timing sidecar. It must not export raw
diagnostic globs or weaken private ancestor checks.

Disk headroom is measured on the actual `--state-root` filesystem, including the
reservation and 100 GiB safety headroom used for fixture allocation. The profile's
private `disk_root` remains a required compatibility field, but it is not the
free-space authority. Resource-profile admission does not itself authorize a VM,
network, session or device allocation.

Warm execution still performs two independent predecessor installations: one
for update and one for rollback, followed by a fresh candidate installation.
The 18 GiB appliance guest default preserves the 16 GiB usable-memory admission.
Acceptance requires positive Nix generation identities, a whole sparse-disk
fingerprint before approval, runtime absence for prepublication candidate and
predecessor installs, and a real short-lived recovery SSH login with root and
password rejection. The current cold runner uses the selected shared development
service; it is not evidence of a new private empty database. A future migration
owner facade must preserve these distinctions.

The historical measured successful workflows remain exactly 9,911 and 11,500
seconds. The release-speed target of 3,600 seconds or less remains unverified.
There is no current-NixOS live baseline; protected environment, operator, media,
network and resource prerequisites and the N1-N7 owner work remain unverified.
Helper unit-test duration is not release timing.
