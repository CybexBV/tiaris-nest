# NixOS appliance protocol V3

Protocol 4 and workstation runtime epoch 1 remain unchanged. Additive capability
`appliance_update_v3` admits current NixOS updates; `appliance_update_v1` retains
signed networking and recovery SSH. Ubuntu V1/V2 records remain readable but
new installation, update and qualification require V3 and state schema 3.

The release descriptor domain is `TIARIS-NEST-APPLIANCE-RELEASE-V3\n` followed by
canonical sorted compact unsigned JSON. The exclusive `installer_iso_template_v3`
uses `TIARIS-NEST-INSTALLER-ISO-TEMPLATE-V3\n` and the same canonical JSON rule.
The retained outer `appliance_release_v1` member contains the inner V3 schema;
the compatibility identity retains the historical `appliance_package_snapshot`
name. These names do not imply Ubuntu delivery.

The shared signed [golden fixture](fixtures/nest-appliance-v3.json) is consumed
independently by the producer and Tiaris. `tools/appliance_v3.py` and
`src/appliance/release_v3.rs` enforce exact fields, canonical URLs/base64, bounded
integers, store paths, source revisions and distinct signature domains. No
unknown fields, duplicate JSON keys or mixed V2/V3 descriptors are accepted.

Closure signatures use the independently trusted named Nix key
`tiaris-nest-appliance-1:<release-public-key>`. A key or manifest inside an archive
never establishes trust. Both readers validate the entire bounded archive and
NAR reference graph before disk destruction/import. The embedded Tiaris source
is a plain-file store root whose content hash, size and Git revision are verified.

Appliance reports bind `base_os=nixos`, NixOS/nixpkgs identities, system toplevel,
positive generation, closure and migration hashes, systemd-boot version, hardware
and informational firmware Secure Boot state. Update receipts bind the exact
attempt, source/candidate generations and closure. Qualification additionally
binds device incarnation and prior installed state.

Schedules keep their signature domain. A Nest installs an update once it is
idle, and inside the policy's schedule (every night, from Manage) at the latest.
Schema `tiaris.nest.update-schedule.v2` carries a signed `mode`, which Manage
always sets to `when_idle`; v2 requires the field and v1 forbids it. The Nest
still verifies a policy signed earlier with `window`, but no longer acts on the
value.

A release names the NixOS it brings (`base_os_version`, `nixpkgs_revision`). A
Nest accepts a signed release on any NixOS version and nixpkgs revision, not
only the ones it was built from. A V3 `run_now` binding contains `attempt_id`, `release_id` and
`system_closure_sha256`; it contains no legacy snapshot field. Signed network changes/acknowledgements retain their existing
schemas. A protected committed network receipt preserves their exact signatures
and hashes across reboot; only its derived runtime files may be repaired.

A release may require newer update code than some Nests run: the optional signed
`minimum_source_release` (stable `X.Y.Z`, below the release's own number) is the
oldest release that may install it; a development release counts by its number.
Its manifest then names the `stepping_stone`: the complete published manifest of
an earlier release of the same key and Management origin that is `X.Y.Z` or
later (it may carry its own requirement and stepping stone, at most four deep).
Manage offers a Nest below the requirement the stepping stone instead, and a Nest
refuses such a release itself before it downloads anything (`source_release_too_old`).
Readers older than the field refuse a descriptor that carries it: the requirement
must name a release that reads it. Releases without the field keep their signed
bytes.

See [release operations](../RELEASES.md) and
[appliance implementation](../nixos-appliance/README.md).
