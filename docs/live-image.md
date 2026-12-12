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
the public URL of this image's compressed filesystem. The helper checks
the result against the expected signing certificate before creating the
output file. No key is enrolled and no firmware settings change.

```sh
python3 tools/live_efi.py --source "$IMAGE" --manifest "$MANIFEST" \
  --trusted-public-key "$LIVE_PUBLIC_KEY" --live-url "$LIVE_SQUASHFS_URL" \
  --efi-key "$EFI_KEY_FILE" --efi-certificate "$EFI_CERT_FILE" --output live.efi
```

This step produces a signed unified kernel image for boot-chain
qualification. A signed file alone does not make the ordinary iPXE path
trusted. A site must qualify its complete loader path, delivery of the
one-time seat context, signature verification, hardware and Windows
return with its existing Secure Boot and encryption policies intact.
Do not place a private seat context in a shared EFI file. If the loader
cannot deliver the separate context under those policies, the room
cannot qualify. Do not turn off protections to pass the check.
