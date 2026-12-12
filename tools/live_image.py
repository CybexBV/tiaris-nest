#!/usr/bin/env python3
"""Sign, verify and stage one immutable Tiaris Live image outside the installer.

The trust anchor is supplied by the operator. The transport never supplies a
verification key. This signature covers the Live files, not UEFI firmware trust.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import sys
import tempfile

release = runpy.run_path(str(Path(__file__).with_name("nest-release.py")))
DOMAIN = b"TIARIS-LIVE-IMAGE-V1\n"
SCHEMA = "tiaris.live.image.v1"
MIB = 1024 * 1024
LIMITS = {"bzImage": 64 * MIB, "initrd": 256 * MIB, "live.squashfs": 8 * 1024 * MIB,
          "manifest.json": 65536}
MANIFEST = "live-manifest.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return release["_canonical_json_body"](value)


def component(path, limit, destination=None):
    """Hash the exact stream staged, including if the source changes during copy."""
    digest = hashlib.sha256()
    size = 0
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit,
                "invalid Live component size or type")
        while chunk := os.read(fd, MIB):
            size += len(chunk)
            require(size <= info.st_size, "Live component grew while reading")
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        require(size == info.st_size, "short Live component")
    finally:
        os.close(fd)
    return {"size_bytes": size, "sha256": digest.hexdigest()}


def check_revisions(revision, pin):
    for value in (revision, pin):
        require(isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value),
                "expected full lowercase Git revisions")


def components_for(source):
    if os.path.lexists(source / "live.efi"):
        return {**LIMITS, "live.efi": 512 * MIB}
    return LIMITS


def identity(source, revision, pin):
    check_revisions(revision, pin)
    return {
        "schema": SCHEMA, "architecture": "x86_64-linux",
        "manage_revision": revision, "nixpkgs_revision": pin,
        "components": {name: component(source / name, limit) for name, limit in components_for(source).items()},
    }


def build_details(source, record):
    """The build record controls the boot command and the allowed Nest roots."""
    with os.fdopen(release["_open_regular"](source / "manifest.json", "build record"), "rb") as f:
        data = f.read(65537)
    expected = record["components"]
    require(hashlib.sha256(data).hexdigest() == expected["manifest.json"]["sha256"],
            "Live build record changed")
    build = json.loads(data)
    require(isinstance(build, dict) and build.get("schema") == "tiaris.live.image-manifest.v1"
            and build.get("architecture") == record["architecture"]
            and build.get("live_protocol") == 1 and build.get("format") == "live-squashfs-v1"
            and build.get("manage_source_revision") == record["manage_revision"]
            and build.get("nixpkgs_revision") == record["nixpkgs_revision"],
            "Live build has incompatible provenance")
    require(build.get("components") == {k: v for k, v in expected.items() if k in ("bzImage", "initrd", "live.squashfs")},
            "Live components differ from build record")
    template = build.get("kernel_cmdline_template")
    require(isinstance(template, str) and template.isascii() and template.isprintable()
            and len(template) <= 2048 and "tiaris.live_origin=" not in template
            and template.count("tiaris.live_url=") == 1
            and template.rstrip().endswith("tiaris.live_url={live_url}")
            and template.split()[-1] == "tiaris.live_url={live_url}"
            and not set("$\"'\\`;|&#{}").intersection(template.split("tiaris.live_url=")[0]),
            "Invalid Live command template")
    uki = template.replace("tiaris.live_url=", "tiaris.live_origin={live_origin} tiaris.live_url=")
    require(build.get("uki_cmdline_template") == uki, "Live EFI and kernel parameters differ")
    if "context" in build:
        context = build["context"]
        require(isinstance(context, dict) and context.get("cpio_path") == "etc/tiaris-live/context.json",
                "unexpected Live boot context path")
    trust = build.get("trust")
    anchors = trust.get("anchors_sha256") if isinstance(trust, dict) else None
    require(isinstance(anchors, list) and 1 <= len(anchors) <= 16
            and all(isinstance(a, str) and re.fullmatch("[0-9a-f]{64}", a) for a in anchors),
            "No valid Live trust anchors in the build")
    return build


def sign(source, revision, pin, private_key):
    record = identity(source, revision, pin)
    build_details(source, record)
    fd = release["_open_regular"](private_key, "signing key", private=True)
    try:
        before = release["_private_key_identity"](fd)
        public = release["_public_der"](fd)
        message = DOMAIN + encode(record)
        signature = release["_sign"](fd, message)
        release["_require_stable_private_key"](fd, before)
        release["_self_verify"](public, signature, message)
    finally:
        os.close(fd)
    return encode({**record, "signature": base64.b64encode(signature).decode("ascii")})


def authenticated_record(manifest, trusted_key):
    with os.fdopen(release["_open_regular"](manifest, "Live manifest"), "rb") as stream:
        raw = stream.read(16385)
    require(len(raw) <= 16384, "oversized Live manifest")
    record = json.loads(raw)
    require(isinstance(record, dict) and encode(record) == raw, "expected canonical Live manifest")
    signature = release["_canonical_base64"](
        record.pop("signature", None), "Live signature", expected_bytes=64)
    public = release["ED25519_PUBLIC_DER_PREFIX"] + release["_trusted_public_key"](trusted_key)
    release["_self_verify"](public, signature, DOMAIN + encode(record))
    require(record.keys() == {"schema", "architecture", "manage_revision", "nixpkgs_revision",
                              "components"} and record["schema"] == SCHEMA
            and record["architecture"] == "x86_64-linux", "unexpected Live schema")
    check_revisions(record["manage_revision"], record["nixpkgs_revision"])
    return record, raw


def verify(source, manifest, trusted_key, target=None):
    record, raw = authenticated_record(manifest, trusted_key)
    if target is None:
        actual = identity(source, record["manage_revision"], record["nixpkgs_revision"])
        build_details(source, record)
        require(encode(actual) == encode(record), "Live image differs from signed identity")
        return
    require(not os.path.lexists(target), "use a new Live image directory")
    # Only a complete, verified directory can become visible to the boot service.
    temporary = Path(tempfile.mkdtemp(prefix=".live-", dir=target.parent))
    try:
        components = {}
        for name, limit in components_for(source).items():
            with (temporary / name).open("xb") as out:
                components[name] = component(source / name, limit, out)
                os.fchmod(out.fileno(), 0o444)
                sync(out)
        require(encode(components) == encode(record["components"]),
                "Live image differs from signed identity")
        build_details(temporary, record)
        with (temporary / MANIFEST).open("xb") as out:
            out.write(raw)
            os.fchmod(out.fileno(), 0o444)
            sync(out)
        temporary.chmod(0o755)
        sync_directory(temporary)
        temporary.rename(target)
        sync_directory(target.parent)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def install(source, manifest, trusted_key, root):
    """Select a complete, authenticated image. Never modify a pinned image."""
    _, raw = authenticated_record(manifest, trusted_key)
    image_id = hashlib.sha256(raw).hexdigest()
    for path in (root, root / "images"):
        if not os.path.lexists(path):
            path.mkdir(mode=0o755)
            path.chmod(0o755)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022, "unsafe Live store directory")
    target = root / "images" / image_id
    if not os.path.lexists(target):
        verify(source, manifest, trusted_key, target)
    else:
        info = target.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o022, "unsafe Live image directory")
        verify(target, target / MANIFEST, trusted_key)
    require(component(target / MANIFEST, 16384)["sha256"] == image_id,
            "Live manifest changed during installation")
    fd, filename = tempfile.mkstemp(prefix=".current-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write((image_id + "\n").encode())
            os.fchmod(stream.fileno(), 0o444)
            sync(stream)
        os.replace(filename, root / "current")
        sync_directory(root)
    finally:
        Path(filename).unlink(missing_ok=True)
    return image_id


def sync(out):
    out.flush()
    os.fsync(out.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("sign", "verify", "stage", "install"):
        cmd = commands.add_parser(action)
        cmd.add_argument("--source", type=Path, required=True)
        cmd.add_argument("--manifest", type=Path, required=True)
        if action == "sign":
            cmd.add_argument("--manage-revision", required=True)
            cmd.add_argument("--nixpkgs-revision", required=True)
            cmd.add_argument("--private-key", type=Path, required=True)
        else:
            cmd.add_argument("--trusted-public-key", required=True)
        if action in ("stage", "install"):
            cmd.add_argument("--target", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "sign":
        raw = sign(args.source, args.manage_revision, args.nixpkgs_revision, args.private_key)
        with args.manifest.open("xb") as output:
            output.write(raw)
            sync(output)
    elif args.action == "install":
        print(install(args.source, args.manifest, args.trusted_public_key, args.target))
    else:
        verify(args.source, args.manifest, args.trusted_public_key, getattr(args, "target", None))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, release["ReleaseError"]) as exc:
        # Filesystem and decoder errors can include user-supplied paths or contents.
        reason = str(exc) if type(exc) in (ValueError, release["ReleaseError"]) else type(exc).__name__
        print("Live image operation failed:", reason, file=sys.stderr)
        sys.exit(1)
