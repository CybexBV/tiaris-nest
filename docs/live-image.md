# Preparing a Tiaris Live image

A Live image is optional. It has its own signature and directory. It does
not replace the installer, change its release manifest or add the exam
desktop to ordinary network installs. Use synthetic work for qualification.

## Build

Use an exact Tiaris source export matching the revision in the release's
`release/workstation-netboot-source.json`. Release tooling sets that pin.
The copy in a development checkout can predate Live. Use the same reviewed
nixpkgs pin as the Nest appliance. Build without access to signing keys.
Only the public issuing CA certificate of the designated Nest goes in the
image. Use a dedicated Live CA. Verify its fingerprint with the school
administrator separately from any delivered boot context.

```sh
nix-build release/live-image.nix --no-out-link \
  --argstr manageRepo "$TIARIS_SOURCE" \
  --argstr liveTrustCertificate "$LIVE_CA_CERTIFICATE" \
  --arg sourceDateEpoch "$SOURCE_DATE_EPOCH"
```

Set `IMAGE` to the returned store path. Inspect the build record and run
the Tiaris runtime image checks. The sizes in the build output determine
the LAN budget. Transferring 2 GB each to 31 seats at 800 Mbps of usable
throughput takes 620 seconds before boot overhead.

## Authenticate and stage

Use a separate signing host. Derive `TIARIS_REVISION` from the exact source
used to build the files and `NIXPKGS_REVISION` from the reviewed pin.
Use a protected Ed25519 key file. The signed record binds both revisions,
the kernel, initrd, compressed system, and the complete build record,
including its boot command and trust anchors. It is never a certificate
of a machine's firmware or disk configuration.

```sh
python3 tools/live_image.py sign --source "$IMAGE" --manifest "$MANIFEST" \
  --manage-revision "$TIARIS_REVISION" --nixpkgs-revision "$NIXPKGS_REVISION" \
  --private-key "$LIVE_KEY_FILE"
```

Use a new output file. Transfer the manifest and image to the staging
host. Obtain the expected public key from the release operator via a
separate trusted channel. `LIVE_PUBLIC_KEY` is canonical standard base64
of the 32-byte public key. `TARGET` is a new directory within an existing
operator-owned directory. Do not select or replace the active directory
while an exam is pending, running or awaiting collection.

```sh
python3 tools/live_image.py stage --source "$IMAGE" --manifest "$MANIFEST" \
  --trusted-public-key "$LIVE_PUBLIC_KEY" --target "$TARGET"
python3 tools/live_image.py verify --source "$TARGET" \
  --manifest "$TARGET/live-manifest.json" --trusted-public-key "$LIVE_PUBLIC_KEY"
```

The staging tool verifies each file as it copies to a private sibling
directory and publishes the directory in one rename. A mismatch leaves
the previous installation alone. The manifest uses Ed25519 over
`TIARIS-LIVE-IMAGE-V1`, LF, then the sorted compact JSON without
`signature` and one LF. The installed files are public. Keep credentials,
student data and per-boot context out of that directory.

## Qualify the UEFI chain separately

For school-managed UEFI signing, enter `nix-shell release/live-tools.nix`
on the authorized signing host. The helper uses the pinned systemd stub,
the verified kernel and initrd, and the signed command template. Supply
the public HTTP origin for image downloads and the HTTPS origin of the
Nest's seat service. Each must contain only the scheme, host and optional
port. The digest of the filesystem is part of the public URL. It remains
stable when the newly signed EFI file changes the outer manifest digest.
The helper checks the result against the expected signing certificate
before creating the output file. No key is enrolled and no firmware
settings change.

Use the preliminary manifest from above. Create a fresh private output
directory outside the source tree. Its contents become the school image.
Have the approved signing operator verify the origin names, EFI certificate
and input revisions before authorizing the final signature.

```sh
python3 tools/live_image.py stage --source "$IMAGE" --manifest "$MANIFEST" \
  --trusted-public-key "$LIVE_PUBLIC_KEY" --target "$SCHOOL_IMAGE"
python3 tools/live_efi.py --source "$SCHOOL_IMAGE" \
  --manifest "$SCHOOL_IMAGE/live-manifest.json" --trusted-public-key "$LIVE_PUBLIC_KEY" \
  --live-origin "$LIVE_ORIGIN" --image-origin "$IMAGE_ORIGIN" \
  --efi-key "$EFI_KEY_FILE" --efi-certificate "$EFI_CERT_FILE" \
  --output "$SCHOOL_IMAGE/live.efi"
python3 tools/live_image.py sign --source "$SCHOOL_IMAGE" --manifest "$FINAL_MANIFEST" \
  --manage-revision "$TIARIS_REVISION" --nixpkgs-revision "$NIXPKGS_REVISION" \
  --private-key "$LIVE_KEY_FILE"
python3 tools/live_image.py verify --source "$SCHOOL_IMAGE" --manifest "$FINAL_MANIFEST" \
  --trusted-public-key "$LIVE_PUBLIC_KEY"
```

The separate final manifest covers all five components, including the EFI
file. Only this manifest is valid for this directory. The preliminary
manifest stored inside the directory is excluded from the component list.
Do not place a private seat context in a shared EFI file. On the EFI path
the seat requests a one-use context from the signed HTTPS origin. The
public filesystem download is verified by the signed initrd.

A school must qualify the complete loader path, signature verification,
hardware and Windows return with its existing Secure Boot and encryption
policies intact. A signed file alone cannot establish that the firmware
trusts the first network bootloader. If any link fails, the room cannot
qualify. Do not turn off protections to pass the check.

## Select the image on an idle Nest

Transfer the five files and the **final** manifest to the administrator
through the school's approved channel. Keep both signing keys off the
appliance. Use a trusted copy of the release tooling with Python and
OpenSSL available. Set the Nest's Live public signing key and provision its
TLS certificate, key and dedicated CA first. Confirm the CA matches the
fingerprint in the build record. Check that the service certificate names
the exact host in the signed HTTPS origin and is trusted by staff browsers.

Run as root, with the cache directory on the Nest's data disk. Use only a
trusted, root-owned parent directory. Do this between sittings, after
checking every previous submission reached Manage.

```sh
python3 tools/live_image.py install --source "$SCHOOL_IMAGE" --manifest "$FINAL_MANIFEST" \
  --trusted-public-key "$LIVE_PUBLIC_KEY" --target /var/cache/tiaris-nest/live
```

The printed ID is the SHA-256 of the final manifest's exact bytes. The
command publishes a verified directory under `images/<ID>` and atomically
selects it in `current`. Retrying verifies the existing directory. Selecting
a different image retains the previous directory. To roll back, run the
same command with the previous approved image and manifest while idle.
Never remove a directory referenced by a held sitting. Await a fresh
signed readiness report and rehearse the room after changing the image.

## Prepare local operation

In the appliance configuration, set `[live] trusted_public_keys` to an array
of authorized Ed25519 public keys. An empty array uses the appliance update
key. Set `public_host` to the LAN name or IP used in the signed origin.
The default is the host from the server's public base URL. Use the appliance's
standard port 8443. When the image is selected the appliance permits this port from private
IPv4 ranges (RFC 1918) and IPv6 unique local addresses. Use a private school
LAN and keep the port off public networks.

Provision these files in `/var/lib/tiaris-nest/state/agent/live/tls/` on
the persistent state disk.

| File | Contents |
| --- | --- |
| `server.pem` | Server certificate, then intermediate certificates in PEM |
| `server.key` | Matching private key, readable only by the operator and Nest service |
| `ca.pem` | Public trust anchor matching the certificate built into the image |

The service user needs to own the enclosing `live` state directory with
mode 0700. Keep the TLS files under operator control. This directory also
holds the private journal and encrypted work. Losing the state disk can lose
work that Manage has not received. A missing journal or mismatched key after
initialization requires recovery of the original state. Never initialize over
an existing sitting. The Nest also stores a separate list of the room's
network addresses. If the journal fails, those computers fall back to local
boot and unrelated installations can continue. If the list is unavailable
too, all computers fall back to local boot until the records are restored.

Use an authorized local console as root or as the Nest service user. Issue
one code per staff browser and give it directly to the named invigilator.

```sh
tiaris-live-staff-code --name "$INVIGILATOR" --hours 1
```

Open the staff link from Manage on the school LAN. Enter the code, check
the room and image, and wait for the maintenance hold. Confirm the PCs in
the room before admission. Only a session admitted by staff can access an
assigned attempt. Bulk admission skips a PC with multiple waiting boots.
Check its address and boot time in person before selecting the right request.
If you cannot distinguish them, stop and involve IT. Test the page with the internet disconnected, keeping the
local switch, DHCP and Nest available. Avoid closing the staff session until
the room is released.

After a move, the spare waits until 75 seconds after the previous writer's
last contact. If that time is unknown it waits a full 75 seconds. Only skip
the wait after physically confirming the old PC is off. To reuse that PC
as a spare, restart it and admit the new boot. At the deadline the
editor stops. The Nest allows two minutes for a checkpoint in transit, then
accepts only final submissions and retries of confirmed saves. Explicitly
review missing work before choosing a recovered or empty final.

A sitting first received after its end is returned as cancelled. A sitting
already held when the WAN failed stays with this Nest until all work is
accounted for. Keep it online after release until central collection has
succeeded. A refused report pauses all uploads. Check clock synchronization
and the selected image on the Nest before retrying. If the Nest is permanently
lost, isolate it before a Manager closes the sitting as lost in Manage. This
permanently stops acceptance of further files from that sitting. A returning
Nest archives its local work for the normal retention period only on a matching
permanent closure from Manage. The staff page lists PCs without a confirmed
receipt. A missing plan or a generic failure never triggers this.
After archiving, the Windows boot preference lasts 15 minutes. Late polling
clients still receive release answers throughout the retention period.
Use the local retry action for parked uploads after investigating
the reported cause. If the collection window has closed, a Manager can
authorize another 24 hours for the original finals in Manage.
