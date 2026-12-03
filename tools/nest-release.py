#!/usr/bin/env python3
"""Build deterministic, signed Tiaris Nest release manifests.

The private Ed25519 key is opened without following symlinks and is passed to
OpenSSL through an inherited file descriptor. Its bytes and path are never
written to output or included in errors.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
from typing import Any, NoReturn, Sequence
from urllib.parse import urlsplit

_v3_spec = importlib.util.spec_from_file_location(
    "tiaris_appliance_v3", Path(__file__).with_name("appliance_v3.py")
)
assert _v3_spec is not None and _v3_spec.loader is not None
appliance_v3 = importlib.util.module_from_spec(_v3_spec)
_v3_spec.loader.exec_module(appliance_v3)

_closure_spec = importlib.util.spec_from_file_location(
    "tiaris_system_closure", Path(__file__).with_name("system_closure.py")
)
assert _closure_spec is not None and _closure_spec.loader is not None
system_closure = importlib.util.module_from_spec(_closure_spec)
_closure_spec.loader.exec_module(system_closure)

_origins_spec = importlib.util.spec_from_file_location(
    "tiaris_production_origins", Path(__file__).with_name("production_origins.py")
)
assert _origins_spec is not None and _origins_spec.loader is not None
production_origins = importlib.util.module_from_spec(_origins_spec)
_origins_spec.loader.exec_module(production_origins)

_repositories_spec = importlib.util.spec_from_file_location(
    "tiaris_github_repositories", Path(__file__).with_name("github_repositories.py")
)
assert _repositories_spec is not None and _repositories_spec.loader is not None
github_repositories = importlib.util.module_from_spec(_repositories_spec)
_repositories_spec.loader.exec_module(github_repositories)

PRODUCTION_ORIGIN_TRANSITION_SCHEMA = "tiaris.nest.production-origin-transition.v1"
PRODUCTION_ORIGIN_TRANSITION_FIELDS = {
    "schema", "repository", "operation", "from_manage_origin", "to_manage_origin",
    "predecessor", "authorized_by", "authorized_on", "reason",
}
PRODUCTION_ORIGIN_TRANSITION_PREDECESSOR_FIELDS = {
    "nest_release_version", "tag_name", "compatibility_sha256", "manifest_sha256",
}


SCHEMA = "tiaris.nest.release.v1"
RELEASE_COMPATIBILITY_SCHEMA = "tiaris.nest.release-compatibility.v1"
RELEASE_COMPATIBILITY_SIGNATURE_DOMAIN = (
    "TIARIS-NEST-RELEASE-COMPATIBILITY-V1"
)
COMPONENT_COMPATIBILITY_SCHEMA = "tiaris.component-compatibility.v1"
# Manage evolves the contract first. v2 adds capability floors and the signed
# artifact inventory; its v1 fields are unchanged, so its projection (and every
# signed tuple derived from it) is exactly the v1 one.
COMPONENT_COMPATIBILITY_SCHEMA_V2 = "tiaris.component-compatibility.v2"
COMPONENT_COMPATIBILITY_V1_FIELDS = frozenset(
    {"schema", "protocol_version", "manage", "nest", "workstation_runtime"}
)
COMPONENT_COMPATIBILITY_V2_FIELDS = COMPONENT_COMPATIBILITY_V1_FIELDS | {
    "component_floors",
    "signed_artifacts",
}
RELEASE_MANIFEST_FILENAME = "tiaris-nest-release.json"
RELEASE_COMPATIBILITY_FILENAME = "tiaris-nest-release-compatibility.json"
INSTALLER_ISO_ARCHITECTURE = "x86_64-linux"
INSTALLER_ISO_MAX_BYTES = 16 * 1024 * 1024 * 1024
INSTALLER_ISO_TEMPLATE_SIGNATURE_DOMAIN = (
    "TIARIS-NEST-INSTALLER-ISO-TEMPLATE-V2"
)
INSTALLER_ISO_TEMPLATE_BASE_OS = "ubuntu"
INSTALLER_ISO_TEMPLATE_BASE_OS_VERSION = "26.04"
INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE = 8192
INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY = "network-snapshot-v1"
INSTALLER_ISO_TEMPLATE_BUILD_SCHEMA = "tiaris.nest.installer-template-build.v1"
APPLIANCE_PACKAGE_SNAPSHOT_MAX_BYTES = 4 * 1024 * 1024 * 1024
MANAGE_SOURCE_METADATA_SCHEMA = "tiaris.nest.manage-source.v1"
MANAGE_SOURCE_METADATA_MAX_BYTES = 16 * 1024
MANAGE_SOURCE_ARCHIVE_MAX_BYTES = 256 * 1024 * 1024
MANAGE_SOURCE_CATALOG_MAX_BYTES = 512 * 1024 * 1024
MANAGE_SOURCE_CATALOG_MAX_REVISIONS = 32
MANAGE_SOURCE_INSTALLER_REQUIRED_PATHS = frozenset(
    {
        "agent/tiaris-agent/Cargo.toml",
        "agent/tiaris-agent/Cargo.lock",
        "agent/tiaris-agent/src/hardware_inventory.rs",
        "agent/tiaris-agent/src/installer_boot.rs",
        "agent/tiaris-agent/src/lib.rs",
        "agent/tiaris-agent/src/main.rs",
        "agent/tiaris-agent/src/managed_wifi.rs",
        "deploy/nixos/tiaris-agent-module.nix",
        "deploy/nixos/tiaris-apply-blueprint.sh",
        "deploy/nixos/tiaris-authd-packages.nix",
        "deploy/nixos/tiaris-authd.nix",
        "deploy/nixos/tiaris-blueprints.nix",
        "deploy/nixos/tiaris-himmelblau-packages.nix",
        "deploy/nixos/tiaris-himmelblau.nix",
        "deploy/nixos/tiaris-ldap.nix",
    }
)
NEST_DEBIAN_PACKAGE_MAX_BYTES = 512 * 1024 * 1024
APPLIANCE_RELEASE_SIGNATURE_DOMAIN_V1 = "TIARIS-NEST-APPLIANCE-RELEASE-V1"
APPLIANCE_RELEASE_SIGNATURE_DOMAIN_V2 = "TIARIS-NEST-APPLIANCE-RELEASE-V2"
APPLIANCE_RELEASE_SCHEMA_V1 = "tiaris.nest.appliance-release.v1"
APPLIANCE_RELEASE_SCHEMA_V2 = "tiaris.nest.appliance-release.v2"
WORKSTATION_NETBOOT_SIGNATURE_DOMAIN = "TIARIS-NEST-WORKSTATION-NETBOOT-V1"
WORKSTATION_NETBOOT_SCHEMA = "tiaris.nest.workstation-netboot.v1"
WORKSTATION_NETBOOT_MANIFEST_SCHEMA = "tiaris.nest.workstation-netboot-manifest.v1"
WORKSTATION_NETBOOT_ARCHITECTURE = "x86_64-linux"
WORKSTATION_NETBOOT_FORMAT = "split-squashfs-v1"
WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL = 4
WORKSTATION_NETBOOT_MAX_BYTES = 8 * 1024 * 1024 * 1024
WORKSTATION_NETBOOT_COMPONENTS = (
    "bzImage",
    "initrd",
    "nix-store.squashfs",
)
# The USB installer stick: a release asset beside the template ISO, named in
# the manifest by its own signed descriptor (docs: RELEASES.md).
USB_INSTALLER_IMAGE_KEY = "usb_installer_image_v1"
USB_INSTALLER_IMAGE_SIGNATURE_DOMAIN = "TIARIS-NEST-USB-INSTALLER-IMAGE-V1"
USB_INSTALLER_IMAGE_FIELDS = frozenset(
    {"version", "url", "size_bytes", "sha256", "manage_source_revision", "signature"}
)
USB_INSTALLER_IMAGE_BUILD_SCHEMA = "tiaris.usb-installer.image.v1"
USB_INSTALLER_IMAGE_BUILD_NAME = "tiaris-usb-installer.img"
# Every published release file stays under GitHub's 2 GiB asset limit.
USB_INSTALLER_IMAGE_MAX_BYTES = 2 * 1024 * 1024 * 1024 - 1
# The Nest refuses sticks older than this (`410 usb_installer_outdated`).
USB_INSTALLER_NEST_SOURCE = Path(__file__).resolve().parents[1] / "src" / "usb_installer.rs"
ED25519_PUBLIC_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
PUBLISHED_AT_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
URL_MAX_BYTES = 2048
WEAK_PUBLIC_KEYS_PATH = (
    Path(__file__).resolve().parents[1]
    / "trust"
    / "ed25519-weak-public-keys.txt"
)


class ReleaseError(Exception):
    """A safe, operator-facing release-tool failure."""


def _fail(message: str) -> NoReturn:
    raise ReleaseError(message)


def _open_regular(path: Path, label: str, *, private: bool = False) -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError:
        if private:
            _fail("could not securely open the supplied private key")
        _fail(f"could not securely open {label}")
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            _fail(f"{label} must be a regular file")
        if private:
            if metadata.st_uid != os.geteuid():
                _fail("private key must be owned by the effective user")
            if metadata.st_nlink != 1:
                _fail("private key must have exactly one hard link")
            if metadata.st_mode & 0o077:
                _fail("private key permissions must not grant group or other access")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _private_key_identity(fd: int) -> tuple[int, ...]:
    metadata = os.fstat(fd)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o077
    ):
        _fail("private key metadata is unsafe")
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _require_stable_private_key(fd: int, expected: tuple[int, ...]) -> None:
    if _private_key_identity(fd) != expected:
        _fail("private key changed while OpenSSL was using it")


def _openssl(
    arguments: Sequence[str],
    *,
    input_bytes: bytes | None = None,
    pass_fds: Sequence[int] = (),
    action: str,
) -> bytes:
    try:
        result = subprocess.run(
            ["openssl", *arguments],
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            pass_fds=tuple(pass_fds),
        )
    except FileNotFoundError:
        _fail("OpenSSL is required")
    if result.returncode != 0:
        _fail(f"OpenSSL could not {action}")
    return result.stdout


def _private_fd_path(fd: int) -> str:
    return f"/proc/self/fd/{fd}"


def _public_der(private_fd: int) -> bytes:
    os.lseek(private_fd, 0, os.SEEK_SET)
    public_der = _openssl(
        [
            "pkey",
            "-in",
            _private_fd_path(private_fd),
            "-pubout",
            "-outform",
            "DER",
        ],
        pass_fds=[private_fd],
        action="derive an Ed25519 public key from the supplied private key",
    )
    if (
        len(public_der) != len(ED25519_PUBLIC_DER_PREFIX) + 32
        or not public_der.startswith(ED25519_PUBLIC_DER_PREFIX)
    ):
        _fail("the supplied private key is not Ed25519")
    return public_der


def _sign(private_fd: int, message: bytes) -> bytes:
    os.lseek(private_fd, 0, os.SEEK_SET)
    with tempfile.TemporaryFile(prefix="tiaris-nest-release-message-") as message_file:
        message_file.write(message)
        message_file.flush()
        message_file.seek(0)
        signature = _openssl(
            [
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                _private_fd_path(private_fd),
                "-in",
                _private_fd_path(message_file.fileno()),
            ],
            pass_fds=[private_fd, message_file.fileno()],
            action="sign the Nest release manifest",
        )
    if len(signature) != 64:
        _fail("OpenSSL returned an invalid Ed25519 signature")
    return signature


def _self_verify(public_der: bytes, signature: bytes, message: bytes) -> None:
    with tempfile.TemporaryDirectory(prefix="tiaris-nest-release-verify-") as directory:
        directory_path = Path(directory)
        public_path = directory_path / "public.der"
        signature_path = directory_path / "signature.bin"
        message_path = directory_path / "message.bin"
        public_path.write_bytes(public_der)
        signature_path.write_bytes(signature)
        message_path.write_bytes(message)
        public_path.chmod(0o600)
        signature_path.chmod(0o600)
        message_path.chmod(0o600)
        _openssl(
            [
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(public_path),
                "-rawin",
                "-sigfile",
                str(signature_path),
                "-in",
                str(message_path),
            ],
            action="self-verify the Nest release signature",
        )


def _canonical_base64(value: object, label: str, *, expected_bytes: int) -> bytes:
    if not isinstance(value, str) or not value or value != value.strip():
        _fail(f"{label} must be canonical standard Base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        _fail(f"{label} must be canonical standard Base64")
    if (
        len(decoded) != expected_bytes
        or base64.b64encode(decoded).decode("ascii") != value
    ):
        _fail(f"{label} must decode to exactly {expected_bytes} bytes")
    return decoded


def _weak_public_keys() -> frozenset[bytes]:
    try:
        lines = WEAK_PUBLIC_KEYS_PATH.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        _fail("could not load the Ed25519 weak-key deny set")
    if len(lines) != 14 or len(set(lines)) != 14:
        _fail("Ed25519 weak-key deny set must contain exactly fourteen unique encodings")
    keys: set[bytes] = set()
    for value in lines:
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            _fail("Ed25519 weak-key deny set is malformed")
        if (
            len(decoded) != 32
            or base64.b64encode(decoded).decode("ascii") != value
        ):
            _fail("Ed25519 weak-key deny set is malformed")
        keys.add(decoded)
    if len(keys) != 14:
        _fail("Ed25519 weak-key deny set must contain fourteen distinct encodings")
    return frozenset(keys)


def _trusted_public_key(value: object, label: str = "trusted public key") -> bytes:
    decoded = _canonical_base64(value, label, expected_bytes=32)
    if decoded in _weak_public_keys():
        _fail(f"{label} must not be a weak Ed25519 key")
    return decoded


def _validate_version(value: str) -> str:
    if len(value) > 128 or not SEMVER_RE.fullmatch(value):
        _fail("version must be canonical SemVer without a leading 'v'")
    return value


def _compare_semver(left_value: str, right_value: str) -> int:
    """Return SemVer precedence for left versus right, ignoring build metadata."""

    def parts(value: str) -> tuple[tuple[int, int, int], list[str] | None]:
        value = _validate_version(value).split("+", 1)[0]
        core, separator, prerelease = value.partition("-")
        major, minor, patch = (int(component) for component in core.split("."))
        return (major, minor, patch), prerelease.split(".") if separator else None

    left_core, left_prerelease = parts(left_value)
    right_core, right_prerelease = parts(right_value)
    if left_core != right_core:
        return 1 if left_core > right_core else -1
    if left_prerelease is None or right_prerelease is None:
        if left_prerelease is right_prerelease:
            return 0
        return 1 if left_prerelease is None else -1
    for left_identifier, right_identifier in zip(
        left_prerelease, right_prerelease, strict=False
    ):
        if left_identifier == right_identifier:
            continue
        left_numeric = left_identifier.isdigit()
        right_numeric = right_identifier.isdigit()
        if left_numeric and right_numeric:
            return 1 if int(left_identifier) > int(right_identifier) else -1
        if left_numeric != right_numeric:
            return -1 if left_numeric else 1
        return 1 if left_identifier > right_identifier else -1
    if len(left_prerelease) == len(right_prerelease):
        return 0
    return 1 if len(left_prerelease) > len(right_prerelease) else -1


def _validate_url(value: str, label: str) -> str:
    if (
        not value
        or len(value.encode("utf-8")) > URL_MAX_BYTES
        or value != value.strip()
        or any(character.isspace() or ord(character) < 0x20 for character in value)
    ):
        _fail(f"{label} must be a bounded absolute HTTP(S) URL")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        _fail(f"{label} must be a valid absolute HTTP(S) URL")
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port is not None and not 1 <= port <= 65535
    ):
        _fail(f"{label} must be an absolute HTTP(S) URL without credentials or a fragment")
    return value


def _validate_manage_origin(value: object, label: str = "expected manage origin") -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > URL_MAX_BYTES
        or value != value.strip()
        or any(character.isspace() or ord(character) < 0x20 for character in value)
    ):
        _fail(f"{label} must be a canonical HTTPS origin")
    try:
        value.encode("ascii")
        parsed = urlsplit(value)
        port = parsed.port
    except (UnicodeEncodeError, ValueError):
        _fail(f"{label} must be a canonical HTTPS origin")
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or port is not None
        and not 1 <= port <= 65535
    ):
        _fail(
            f"{label} must use canonical https://host[:port] form without "
            "credentials, path, query, or fragment"
        )
    hostname = parsed.hostname
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        canonical_host = hostname.lower()
        if not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
            r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
            canonical_host,
        ):
            _fail(f"{label} host is not canonical")
    else:
        canonical_host = address.compressed
        if address.version == 6:
            canonical_host = f"[{canonical_host}]"
    canonical_port = "" if port in (None, 443) else f":{port}"
    canonical = f"https://{canonical_host}{canonical_port}"
    if value != canonical:
        _fail(f"{label} must equal its canonical lowercase HTTPS origin")
    return value


def _validate_published_at(value: str) -> str:
    if not PUBLISHED_AT_RE.fullmatch(value):
        _fail("published-at must use UTC RFC3339 seconds, for example 2026-07-23T12:00:00Z")
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail("published-at is not a valid UTC timestamp")
    return value


def _inspect_artifact(
    path: Path, label: str, *, maximum_bytes: int | None = None
) -> tuple[str, int]:
    fd = _open_regular(path, label)
    try:
        before = os.fstat(fd)
        if before.st_size <= 0:
            _fail("artifact must not be empty")
        if maximum_bytes is not None and before.st_size > maximum_bytes:
            _fail(f"{label} exceeds the {maximum_bytes}-byte size limit")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(fd)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            _fail("artifact changed while it was being hashed")
        return digest.hexdigest(), before.st_size
    finally:
        os.close(fd)


def _load_manifest(path: Path) -> dict[str, object]:
    fd = _open_regular(path, "release manifest")
    try:
        before = os.fstat(fd)
        if before.st_size <= 0 or before.st_size > 512 * 1024:
            _fail("release manifest size is outside its bound")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(64 * 1024, remaining))
            if not chunk:
                _fail("release manifest was truncated while it was read")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            _fail("release manifest changed while it was being read")
    finally:
        os.close(fd)
    try:
        value = json.loads(b"".join(chunks).decode("utf-8"), object_pairs_hook=appliance_v3.unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("release manifest is not valid UTF-8 JSON")
    if not isinstance(value, dict):
        _fail("release manifest must be a JSON object")
    return value


def _load_bounded_json(
    path: Path, label: str, *, maximum_bytes: int
) -> tuple[dict[str, Any], bytes]:
    fd = _open_regular(path, label)
    try:
        before = os.fstat(fd)
        if before.st_size <= 0 or before.st_size > maximum_bytes:
            _fail(f"{label} size is outside its bound")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(64 * 1024, remaining))
            if not chunk:
                _fail(f"{label} was truncated while it was read")
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            _fail(f"{label} changed while it was being read")
    finally:
        os.close(fd)
    body = b"".join(chunks)
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=appliance_v3.unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail(f"{label} is not valid UTF-8 JSON")
    if not isinstance(value, dict):
        _fail(f"{label} must be a JSON object")
    return value, body


def _validate_output(
    output: Path, protected_inputs: Sequence[tuple[Path, str]]
) -> None:
    if not output.name or output.name in {".", ".."}:
        _fail("output must name a manifest file")
    try:
        output_parent = output.parent.resolve(strict=True)
    except OSError:
        _fail("output directory does not exist")
    if not output_parent.is_dir():
        _fail("output parent must be a directory")
    resolved_output = output_parent / output.name
    for protected, label in protected_inputs:
        try:
            if resolved_output == protected.resolve(strict=True):
                _fail(f"output must not overwrite the {label}")
        except OSError:
            pass
    if output.is_symlink() or (output.exists() and not output.is_file()):
        _fail("existing output must be a regular file and not a symlink")


def _atomic_write(path: Path, body: bytes) -> None:
    parent = path.parent.resolve(strict=True)
    temporary_fd = -1
    temporary_name = ""
    try:
        temporary_fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=parent
        )
        os.fchmod(temporary_fd, 0o644)
        offset = 0
        while offset < len(body):
            offset += os.write(temporary_fd, body[offset:])
        os.fsync(temporary_fd)
        os.close(temporary_fd)
        temporary_fd = -1
        os.replace(temporary_name, path)
        temporary_name = ""
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary_fd >= 0:
            os.close(temporary_fd)
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


def _canonical_message(version: str, sha256: str, artifact_url: str) -> bytes:
    return f"{version}\n{sha256.lower()}\n{artifact_url}\n".encode("utf-8")


def _installer_iso_template_message(descriptor: dict[str, Any]) -> bytes:
    if descriptor.get("package_delivery") == appliance_v3.DELIVERY:
        return appliance_v3.template_message(descriptor)
    message = (
        f"{INSTALLER_ISO_TEMPLATE_SIGNATURE_DOMAIN}\n"
        f"{descriptor['version']}\n"
        f"{descriptor['architecture']}\n"
        f"{descriptor['base_os']}\n"
        f"{descriptor['base_os_version']}\n"
        f"{descriptor['url']}\n"
        f"{descriptor['size_bytes']}\n"
        f"{descriptor['template_sha256']}\n"
        f"{descriptor['personalization_offset']}\n"
        f"{descriptor['personalization_size']}\n"
        f"{descriptor['placeholder_sha256']}\n"
        f"{','.join(descriptor['provisioning_public_keys'])}\n"
    )
    package_delivery = descriptor.get("package_delivery")
    # Legacy embedded-package V2 descriptors omit this field; do not append an
    # empty line because that would change their signed canonical bytes.
    if package_delivery is not None:
        message += f"{package_delivery}\n"
    manage_origin = descriptor.get("manage_origin")
    # Published predecessor descriptors predate the origin contract. Preserve
    # their canonical signed bytes, while every descriptor generated by the
    # current tool appends its required origin as the final line.
    if manage_origin is not None:
        message += f"{manage_origin}\n"
    return message.encode("utf-8")


def _installer_iso_template_inputs(
    arguments: argparse.Namespace,
    version: str,
    *,
    require_build_metadata: bool,
) -> tuple[Path, str, int, list[str], str | None, str, Path | None] | None:
    path_value = arguments.installer_iso_template
    url_value = arguments.installer_iso_template_url
    offset_value = arguments.installer_iso_template_personalization_offset
    keys = arguments.provisioning_public_key or []
    package_delivery = arguments.installer_iso_template_package_delivery
    expected_manage_origin_value = arguments.expected_manage_origin
    metadata_value = getattr(arguments, "installer_iso_template_metadata", None)
    supplied = bool(
        path_value
        or url_value
        or offset_value is not None
        or keys
        or package_delivery is not None
        or expected_manage_origin_value
        or metadata_value
    )
    if not supplied:
        return None
    if (
        not path_value
        or not url_value
        or offset_value is None
        or not keys
        or not expected_manage_origin_value
        or require_build_metadata
        and not metadata_value
    ):
        _fail(
            "installer ISO template, URL, personalization offset, explicit expected "
            "manage origin, and at least one provisioning public key must be supplied "
            "together; manifest generation also requires template build metadata"
        )
    expected_name = (
        f"tiaris-nest-appliance-template-{version}-{INSTALLER_ISO_ARCHITECTURE}.iso"
    )
    path = Path(path_value)
    if path.name != expected_name:
        _fail(f"installer ISO template must be named {expected_name}")
    url = _validate_url(url_value, "installer-iso-template-url")
    if urlsplit(url).path.rsplit("/", 1)[-1] != expected_name:
        _fail(f"installer-iso-template-url path must end in /{expected_name}")
    if offset_value < 0:
        _fail("installer ISO template personalization offset must be non-negative")
    normalized_keys: list[str] = []
    for key in keys:
        _trusted_public_key(key)
        normalized_keys.append(key)
    if len(normalized_keys) > 8 or len(set(normalized_keys)) != len(normalized_keys):
        _fail("provisioning public keys must contain between one and eight unique keys")
    if normalized_keys != sorted(normalized_keys):
        _fail("provisioning public keys must be supplied in sorted order")
    if package_delivery not in (None, INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY, appliance_v3.DELIVERY):
        _fail("installer ISO template package delivery is invalid")
    expected_manage_origin = _validate_manage_origin(expected_manage_origin_value)
    metadata_path = Path(metadata_value) if metadata_value else None
    return (
        path,
        url,
        offset_value,
        normalized_keys,
        package_delivery,
        expected_manage_origin,
        metadata_path,
    )


def _validate_installer_iso_template_metadata(
    metadata_path: Path,
    descriptor: dict[str, Any],
) -> None:
    metadata, _body = _load_bounded_json(
        metadata_path,
        "installer ISO template build metadata",
        maximum_bytes=64 * 1024,
    )
    required_fields = {
        "schema",
        "version",
        "architecture",
        "base_os",
        "base_os_version",
        "manage_origin",
        "size_bytes",
        "template_sha256",
        "personalization_offset",
        "personalization_size",
        "placeholder_sha256",
        "provisioning_public_keys",
    }
    optional_fields = {
        "package_delivery",
        "ubuntu_snapshot_id",
        "nixpkgs_revision",
        appliance_v3.TEMPLATE_ENVELOPE_VALIDITY,
        appliance_v3.TEMPLATE_SETUP_CLAIM,
    }
    if not required_fields <= set(metadata) or not set(metadata) <= (
        required_fields | optional_fields
    ):
        _fail("installer ISO template build metadata fields are not the exact supported set")
    expected_schema = ("tiaris.nest.installer-template-build.v3"
                       if descriptor.get("package_delivery") == appliance_v3.DELIVERY
                       else INSTALLER_ISO_TEMPLATE_BUILD_SCHEMA)
    if metadata["schema"] != expected_schema:
        _fail(
            "installer ISO template build metadata schema must be "
            f"{expected_schema}"
        )
    metadata_origin = _validate_manage_origin(
        metadata["manage_origin"], "installer ISO template metadata manage origin"
    )
    if metadata_origin != descriptor["manage_origin"]:
        _fail("installer ISO template metadata does not match the expected manage origin")
    comparable_fields = {
        "version",
        "architecture",
        "base_os",
        "base_os_version",
        "manage_origin",
        "size_bytes",
        "template_sha256",
        "personalization_offset",
        "personalization_size",
        "placeholder_sha256",
        "provisioning_public_keys",
    }
    if any(metadata[field] != descriptor[field] for field in comparable_fields):
        _fail("installer ISO template build metadata does not match the supplied ISO")
    validity_field = appliance_v3.TEMPLATE_ENVELOPE_VALIDITY
    if metadata.get(validity_field) != descriptor.get(validity_field):
        _fail("installer ISO template build metadata envelope validity does not match")
    claim_field = appliance_v3.TEMPLATE_SETUP_CLAIM
    if metadata.get(claim_field) != descriptor.get(claim_field):
        _fail("installer ISO template build metadata setup claim protocol does not match")
    metadata_delivery = metadata.get("package_delivery")
    if metadata_delivery != descriptor.get("package_delivery"):
        _fail("installer ISO template build metadata package delivery does not match")
    snapshot_id = metadata.get("ubuntu_snapshot_id")
    if metadata_delivery == appliance_v3.DELIVERY:
        if snapshot_id is not None:
            _fail("NixOS ISO metadata must not contain an Ubuntu snapshot")
        _validate_revision(metadata.get("nixpkgs_revision", ""), "ISO nixpkgs revision")
    elif metadata_delivery == INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY:
        if not isinstance(snapshot_id, str) or not re.fullmatch(
            r"[0-9]{8}T[0-9]{6}Z", snapshot_id
        ):
            _fail("network installer ISO template metadata requires an Ubuntu snapshot ID")
    elif snapshot_id is not None:
        _fail("embedded installer ISO template metadata must not name an Ubuntu snapshot")


def _inspect_installer_iso_template(
    inputs: tuple[Path, str, int, list[str], str | None, str, Path | None],
    version: str,
    *, base_os_version: str | None = None,
    envelope_max_validity_hours: int | None = None,
    setup_claim_protocol: int | None = None,
) -> dict[str, Any]:
    (
        path,
        url,
        offset,
        provisioning_public_keys,
        package_delivery,
        expected_manage_origin,
        metadata_path,
    ) = inputs
    template_sha256, size_bytes = _inspect_artifact(
        path,
        "installer ISO template",
        maximum_bytes=INSTALLER_ISO_MAX_BYTES,
    )
    end = offset + INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE
    if end > size_bytes:
        _fail("installer ISO template personalization slot is outside the artifact")
    fd = _open_regular(path, "installer ISO template")
    try:
        os.lseek(fd, offset, os.SEEK_SET)
        placeholder = os.read(fd, INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE)
    finally:
        os.close(fd)
    if placeholder != bytes(INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE):
        _fail("installer ISO template personalization slot must contain exactly zero bytes")
    nixos = package_delivery == appliance_v3.DELIVERY
    if nixos and metadata_path is not None:
        metadata, _ = _load_bounded_json(metadata_path, "NixOS ISO metadata", maximum_bytes=64 * 1024)
        os_version = metadata.get("base_os_version")
        envelope_validity = metadata.get(appliance_v3.TEMPLATE_ENVELOPE_VALIDITY)
        setup_claim = metadata.get(appliance_v3.TEMPLATE_SETUP_CLAIM)
    elif nixos:
        # The signed descriptor or the current shared pin supplies this
        # identity; verification below also binds the signed descriptor and
        # companion system closure release.
        os_version = base_os_version or _pinned_nixos_release()
        # Verification has no build metadata: the signed descriptor supplies
        # this bounded, signature-covered value, as it does the OS version.
        envelope_validity = envelope_max_validity_hours
        setup_claim = setup_claim_protocol
    else:
        os_version = INSTALLER_ISO_TEMPLATE_BASE_OS_VERSION
    descriptor = {
        "version": version,
        "architecture": INSTALLER_ISO_ARCHITECTURE,
        "base_os": "nixos" if nixos else INSTALLER_ISO_TEMPLATE_BASE_OS,
        "base_os_version": os_version,
        "url": url,
        "size_bytes": size_bytes,
        "template_sha256": template_sha256,
        "personalization_offset": offset,
        "personalization_size": INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE,
        "placeholder_sha256": hashlib.sha256(placeholder).hexdigest(),
        "provisioning_public_keys": provisioning_public_keys,
        "manage_origin": expected_manage_origin,
    }
    if package_delivery is not None:
        descriptor["package_delivery"] = package_delivery
    if nixos and envelope_validity is not None:
        descriptor[appliance_v3.TEMPLATE_ENVELOPE_VALIDITY] = envelope_validity
    if nixos and setup_claim is not None:
        descriptor[appliance_v3.TEMPLATE_SETUP_CLAIM] = setup_claim
    if metadata_path is not None:
        _validate_installer_iso_template_metadata(metadata_path, descriptor)
    if nixos:
        appliance_v3.validate_template(descriptor, version, signed=False)
    return descriptor


def _appliance_release_message(descriptor: dict[str, Any]) -> bytes:
    if descriptor.get("schema") == appliance_v3.SCHEMA:
        return appliance_v3.descriptor_message(descriptor)
    canonical = json.dumps(
        descriptor, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    schema = descriptor.get("schema")
    if schema == APPLIANCE_RELEASE_SCHEMA_V1:
        domain = APPLIANCE_RELEASE_SIGNATURE_DOMAIN_V1
    elif schema == APPLIANCE_RELEASE_SCHEMA_V2:
        domain = APPLIANCE_RELEASE_SIGNATURE_DOMAIN_V2
    else:
        _fail("appliance release schema is unsupported")
    return domain.encode() + b"\n" + canonical


def _appliance_release_inputs(
    arguments: argparse.Namespace,
    version: str,
    notes_url: str,
) -> tuple[dict[str, Any], list[tuple[Path, str]]] | None:
    values = (
        arguments.appliance_package_snapshot,
        arguments.appliance_package_snapshot_metadata,
        arguments.appliance_package_snapshot_url,
    )
    if any(values) and not all(values):
        _fail(
            "appliance package snapshot, metadata, and URL must be supplied together"
        )
    if not any(values):
        return None
    if getattr(arguments, "installer_iso_template_package_delivery", None) == appliance_v3.DELIVERY:
        return _nixos_appliance_release_inputs(arguments, version, notes_url)
    bundle = Path(arguments.appliance_package_snapshot)
    metadata_path = Path(arguments.appliance_package_snapshot_metadata)
    expected_name = f"tiaris-nest-appliance-packages-{version}-x86_64-linux.tar.zst"
    if bundle.name != expected_name:
        _fail(f"appliance package snapshot must be named {expected_name}")
    url = _validate_url(
        arguments.appliance_package_snapshot_url,
        "appliance-package-snapshot-url",
    )
    if urlsplit(url).path.rsplit("/", 1)[-1] != expected_name:
        _fail(f"appliance-package-snapshot-url path must end in /{expected_name}")
    metadata, _body = _load_bounded_json(
        metadata_path,
        "appliance package snapshot metadata",
        maximum_bytes=256 * 1024,
    )
    _require_exact_object_keys(
        metadata,
        {
            "schema",
            "release_id",
            "ubuntu_snapshot_id",
            "manage_origin",
            "manage_source_revision",
            "manage_source_sha256",
            "manage_source_size_bytes",
            "filename",
            "sha256",
            "size_bytes",
            "required_package_versions",
            "expected_kernel",
            "minimum_protocol",
            "minimum_state_schema",
            "rollback_compatible",
        },
        "appliance package snapshot metadata",
    )
    if (
        metadata["schema"] != "tiaris.nest.appliance-package-snapshot.v1"
        or metadata["release_id"] != version
        or metadata["filename"] != expected_name
        or not isinstance(metadata["ubuntu_snapshot_id"], str)
        or not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", metadata["ubuntu_snapshot_id"])
        or metadata["minimum_protocol"] != 4
        or metadata["minimum_state_schema"] != 2
        or metadata["rollback_compatible"] is not True
    ):
        _fail("appliance package snapshot metadata is incompatible")
    metadata_manage_origin = _validate_manage_origin(
        metadata["manage_origin"], "appliance package snapshot metadata manage origin"
    )
    expected_manage_origin = _validate_manage_origin(arguments.expected_manage_origin)
    if metadata_manage_origin != expected_manage_origin:
        _fail(
            "appliance package snapshot metadata does not match the explicit "
            "expected manage origin"
        )
    manage_source_revision = _validate_revision(
        metadata["manage_source_revision"],
        "appliance package Tiaris source revision",
    )
    _require_sha256(
        metadata["manage_source_sha256"],
        "appliance package Tiaris source SHA-256",
    )
    _require_positive_int(
        metadata["manage_source_size_bytes"],
        "appliance package Tiaris source size",
        maximum=MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
    )
    workstation_manage_revision = getattr(
        arguments, "workstation_netboot_manage_revision", None
    )
    if workstation_manage_revision is not None:
        workstation_manage_revision = _validate_revision(
            workstation_manage_revision,
            "workstation netboot Tiaris revision",
        )
        if manage_source_revision != workstation_manage_revision:
            _fail(
                "appliance package Tiaris source revision does not match the "
                "workstation netboot Tiaris revision"
            )
        for field in ("manage_source_sha256", "manage_source_size_bytes"):
            supplied = getattr(arguments, "workstation_netboot_" + field, None)
            if supplied is None or supplied != metadata[field]:
                _fail(
                    "workstation netboot Tiaris source digest and size are required "
                    "and must match the appliance package metadata"
                )
    actual_sha, actual_size = _inspect_artifact(
        bundle,
        "appliance package snapshot",
        maximum_bytes=APPLIANCE_PACKAGE_SNAPSHOT_MAX_BYTES,
    )
    if metadata["sha256"] != actual_sha or metadata["size_bytes"] != actual_size:
        _fail("appliance package snapshot metadata does not match the bundle")
    versions = metadata["required_package_versions"]
    required_names = {
        "tiaris-nest",
        "tiaris-nest-bootstrap",
        "tiaris-nest-appliance",
        "linux-generic",
        "linux-firmware",
        "nix-bin",
        "python3",
    }
    if (
        not isinstance(versions, dict)
        or set(versions) != required_names
        or any(
            not isinstance(name, str)
            or not isinstance(package_version, str)
            or not package_version
            or len(package_version) > 256
            for name, package_version in versions.items()
        )
        or metadata["expected_kernel"] != versions["linux-generic"]
    ):
        _fail("appliance required package versions are invalid")
    source_revision = getattr(arguments, "appliance_source_revision", None)
    if source_revision is not None:
        source_revision = _validate_revision(
            source_revision, "appliance source revision"
        )
    descriptor = {
        "schema": (
            APPLIANCE_RELEASE_SCHEMA_V2
            if source_revision is not None
            else APPLIANCE_RELEASE_SCHEMA_V1
        ),
        "release_id": version,
        "ubuntu_snapshot_id": metadata["ubuntu_snapshot_id"],
        "tiaris_repository_snapshot": {
            "url": url,
            "sha256": actual_sha,
            "size_bytes": actual_size,
        },
        # This is a frozen wire contract consumed by installed Nest binaries.
        # Additional Debian dependencies belong to the authenticated archive,
        # not this exact-key map.
        "required_package_versions": versions,
        "expected_kernel": metadata["expected_kernel"],
        "minimum_protocol": 4,
        "minimum_state_schema": 2,
        "rollback_compatible": True,
        "release_notes": notes_url,
    }
    if source_revision is not None:
        descriptor["source_revision"] = source_revision
    return descriptor, [
        (bundle, "appliance package snapshot"),
        (metadata_path, "appliance package snapshot metadata"),
    ]


SQLITE_MIGRATIONS_PIN = Path(__file__).resolve().parent.parent / "release" / "sqlite-migrations.sha256"
NIXPKGS_PIN = Path(__file__).resolve().parent.parent / "release" / "nixpkgs.nix"


def _pinned_nixos_release(path: Path = NIXPKGS_PIN) -> str:
    """The NixOS release `release/nixpkgs.nix` declares, such as 26.05."""
    found = re.findall(r'^  release = "([0-9]{2}\.(?:05|11))";$', path.read_text(encoding="utf-8"), re.M)
    if len(found) != 1:
        _fail("release/nixpkgs.nix must declare exactly one NixOS release")
    return found[0]


MINIMUM_SOURCE_RELEASE_SETTING = Path(__file__).resolve().parent.parent / "release" / "minimum-source-release"
STEPPING_STONE_KEY = "stepping_stone"
# A stepping stone may carry its own: a Nest that missed several moves goes
# through each of them. More than this is a mistake, not a chain.
STEPPING_STONE_MAX_DEPTH = 4


def _minimum_source_release(path: Path = MINIMUM_SOURCE_RELEASE_SETTING) -> str | None:
    """The oldest Nest release whose update code may install the releases
    built from this checkout (`release/minimum-source-release`), or None."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None
    except OSError:
        _fail(f"cannot read {path}")
    values = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    if not values:
        return None
    if len(values) != 1 or appliance_v3.STABLE_VERSION.fullmatch(values[0]) is None:
        _fail(f"{path} must hold one stable release X.Y.Z, or nothing")
    return values[0]


def _pinned_sqlite_migrations_sha256(path: Path = SQLITE_MIGRATIONS_PIN) -> str:
    """The inventory digest of the releases appliances update from."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        _fail(f"cannot read the pinned SQLite migration inventory {path}")
    values = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    if len(values) != 1 or not re.fullmatch(r"[0-9a-f]{64}", values[0]):
        _fail(f"{path} must hold exactly one lowercase SHA-256")
    return values[0]


SQLITE_SCHEMA_EVOLUTION = Path(__file__).resolve().parent.parent / "release" / "sqlite-schema-evolution.json"
SQLITE_MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"
SCHEMA_DECLARATION = re.compile(r"-- tiaris-nest-schema: (?:expand|contract reader-floor=\S+)\s*")


def _sqlite_inventory_sha256(rows: list) -> str:
    """As `nixos-appliance/metadata.py migrations` writes the inventory."""
    body = json.dumps({"schema": "tiaris.nest.sqlite-migrations.v1", "migrations": rows},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return hashlib.sha256(body.encode()).hexdigest()


def _declared_schema_change(candidate: object, predecessor: str,
                            evolution: Path = SQLITE_SCHEMA_EVOLUTION,
                            migrations: Path = SQLITE_MIGRATIONS) -> bool:
    """Whether `candidate` is exactly this checkout's migrations: the
    predecessor's inventory plus declared expand/contract migrations, which
    the releases appliances update from run alongside (see
    docs/sqlite-schema-evolution.md). The Rust tests lint each migration; the
    appliance rehearses the candidate's migration before it installs."""
    try:
        policy = json.loads(evolution.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        _fail(f"cannot read the SQLite schema evolution policy {evolution}")
    if (not isinstance(policy, dict) or set(policy) != {
            "schema", "baseline_last_version", "predecessor_last_version",
            "predecessor_runs_declared_changes"}
            or policy["schema"] != "tiaris.nest.sqlite-schema-evolution.v1"
            or not isinstance(policy["predecessor_last_version"], int)
            or not isinstance(policy["predecessor_runs_declared_changes"], bool)):
        _fail(f"{evolution} is not a SQLite schema evolution policy")
    if not policy["predecessor_runs_declared_changes"]:
        return False
    last = policy["predecessor_last_version"]
    rows = []
    for path in sorted(migrations.glob("*.sql")):
        body = path.read_bytes()
        rows.append({"filename": path.name, "version": int(path.name.split("_", 1)[0]),
                     "sha256": hashlib.sha256(body).hexdigest(),
                     "sqlx_checksum": hashlib.sha384(body).hexdigest(), "body": body})
    def digest(selected):
        return _sqlite_inventory_sha256([{k: v for k, v in row.items() if k != "body"} for row in selected])
    added = [row for row in rows if row["version"] > last]
    if not added or digest(rows) != candidate or digest([r for r in rows if r["version"] <= last]) != predecessor:
        return False
    return all(SCHEMA_DECLARATION.fullmatch(row["body"].split(b"\n", 1)[0].decode("utf-8", "replace"))
               for row in added)


def _require_update_compatible_migrations(candidate: object, predecessor: str, label: str) -> None:
    """The NixOS appliance updater refuses a release whose SQLite migrations
    its installed release cannot run on after a rollback; never sign or ship
    one. Another inventory passes only as declared schema changes."""
    if candidate != predecessor and not _declared_schema_change(candidate, predecessor):
        _fail(
            f"rollback_database_incompatible: the candidate's SQLite migration inventory "
            f"{candidate} differs from {label} {predecessor} by more than declared schema "
            "changes the predecessor runs alongside. NixOS appliances refuse this update. "
            "See docs/sqlite-schema-evolution.md and release/sqlite-schema-evolution.json."
        )


def _nixos_appliance_release_inputs(arguments, version, notes_url):
    bundle = Path(arguments.appliance_package_snapshot)
    metadata_path = Path(arguments.appliance_package_snapshot_metadata)
    metadata, _ = _load_bounded_json(metadata_path, "NixOS closure build metadata", maximum_bytes=256 * 1024)
    metadata_fields = {
        "schema", "release_id", "base_os", "base_os_version", "source_revision",
        "manage_source_revision", "nixpkgs_revision", "system_toplevel",
        "required_system_versions", "sqlite_migrations_sha256", "nix_signing_public_key",
        "manage_origin", "manage_source", "microcode_versions", "filename", "sha256", "size_bytes",
    }
    _require_exact_object_keys(metadata, metadata_fields, "NixOS closure build metadata")
    if metadata["schema"] != "tiaris.nest.appliance-closure-build.v1":
        _fail("NixOS closure build metadata schema is incompatible")
    _require_update_compatible_migrations(
        metadata["sqlite_migrations_sha256"],
        _pinned_sqlite_migrations_sha256(),
        "the pinned inventory in release/sqlite-migrations.sha256",
    )
    if metadata["manage_origin"] != _validate_manage_origin(arguments.expected_manage_origin):
        _fail("NixOS closure metadata differs from the explicit Management origin")
    name = appliance_v3.archive_name(version)
    if bundle.name != name or metadata["filename"] != name:
        _fail("NixOS closure archive does not have its release-bound filename")
    sha, size = _inspect_artifact(bundle, "NixOS closure", maximum_bytes=appliance_v3.MAX_ARCHIVE_BYTES)
    if metadata["sha256"] != sha or metadata["size_bytes"] != size:
        _fail("NixOS closure metadata does not match archive bytes")
    descriptor = {name: metadata[name] for name in (
        "release_id", "base_os", "base_os_version", "source_revision", "manage_source_revision",
        "nixpkgs_revision", "system_toplevel", "required_system_versions", "sqlite_migrations_sha256",
    )}
    descriptor.update({
        "schema": appliance_v3.SCHEMA,
        "system_closure": {"url": arguments.appliance_package_snapshot_url, "sha256": sha, "size_bytes": size},
        "minimum_protocol": 4, "minimum_state_schema": 3, "rollback_compatible": True,
        "release_notes": notes_url,
    })
    minimum_source_release = _minimum_source_release()
    if minimum_source_release is not None:
        descriptor[appliance_v3.MINIMUM_SOURCE_RELEASE] = minimum_source_release
    appliance_v3.validate_descriptor(descriptor, version, signed=False)
    if metadata["source_revision"] != getattr(arguments, "appliance_source_revision", None):
        _fail("NixOS closure Nest source revision differs from the explicit release input")
    if metadata["manage_source_revision"] != getattr(arguments, "workstation_netboot_manage_revision", None):
        _fail("NixOS closure and workstation runtime must use the same exact Tiaris source")
    if metadata["nixpkgs_revision"] != getattr(arguments, "workstation_netboot_nixpkgs_revision", None):
        _fail("NixOS closure and workstation runtime must use the same nixpkgs pin")
    source = _require_exact_object_keys(metadata["manage_source"],
        {"revision", "sha256", "size_bytes", "store_path"}, "NixOS embedded Tiaris source")
    if source["revision"] != metadata["manage_source_revision"]:
        _fail("NixOS embedded Tiaris source revision differs from its closure")
    for field in ("sha256", "size_bytes"):
        if source[field] != getattr(arguments, "workstation_netboot_manage_source_" + field, None):
            _fail("NixOS embedded Tiaris source identity differs from the workstation runtime")
    return descriptor, [(bundle, "NixOS system closure"), (metadata_path, "NixOS closure build metadata")]


def _normalized_tar_name(name: str, label: str) -> str:
    normalized = name[2:] if name.startswith("./") else name
    components = normalized.split("/")
    if (
        not normalized
        or normalized.startswith("/")
        or any(component in ("", ".", "..") for component in components)
        or any(ord(character) < 32 or ord(character) == 127 for character in normalized)
    ):
        _fail(f"{label} contains an unsafe member name")
    return normalized


def _copy_tar_member(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    destination: Path,
    label: str,
    maximum_bytes: int,
) -> tuple[str, int]:
    if member.size <= 0 or member.size > maximum_bytes:
        _fail(f"{label} size is outside its bound")
    extracted = archive.extractfile(member)
    if extracted is None:
        _fail(f"{label} could not be read")
    digest = hashlib.sha256()
    consumed = 0
    try:
        with destination.open("xb") as output:
            while True:
                chunk = extracted.read(1024 * 1024)
                if not chunk:
                    break
                consumed += len(chunk)
                if consumed > member.size:
                    _fail(f"{label} exceeded its declared size")
                digest.update(chunk)
                output.write(chunk)
    except OSError:
        _fail(f"could not materialize {label} for verification")
    if consumed != member.size:
        _fail(f"{label} is truncated")
    return digest.hexdigest(), consumed


def _verify_manage_source_git_archive(path: Path, revision: str) -> None:
    try:
        size_bytes = path.stat().st_size
    except OSError:
        _fail("could not inspect the packaged Tiaris source archive")
    if (
        size_bytes <= 0
        or size_bytes > MANAGE_SOURCE_ARCHIVE_MAX_BYTES
        or size_bytes % (20 * 512) != 0
    ):
        _fail("packaged Tiaris source archive framing is not deterministic")
    try:
        with path.open("rb") as archive_file:
            identity = subprocess.run(
                ["git", "get-tar-commit-id"],
                stdin=archive_file,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        _fail("git is required to verify the packaged Tiaris source archive")
    if identity.returncode != 0 or identity.stdout != f"{revision}\n".encode("ascii"):
        _fail("packaged Tiaris source archive does not bind its declared revision")

    observed: set[str] = set()
    regular_files: set[str] = set()
    regular_bytes = 0
    source_mtime: int | None = None
    logical_end = 0
    try:
        with tarfile.open(path, mode="r:") as source_archive:
            for member in source_archive:
                name = _normalized_tar_name(member.name, "packaged Tiaris source archive")
                if name in observed:
                    _fail("packaged Tiaris source archive contains a duplicate entry")
                observed.add(name)
                if len(observed) > 100_000:
                    _fail("packaged Tiaris source archive contains too many entries")
                if not (member.isdir() or member.isreg()) or member.islnk() or member.issym():
                    _fail(
                        "packaged Tiaris source archive contains a symlink, hardlink, "
                        "or nonregular entry"
                    )
                expected_mode = 0o755 if member.isdir() else None
                if member.isreg() and member.mode not in (0o644, 0o755):
                    _fail("packaged Tiaris source archive file mode is not deterministic")
                if (
                    member.uid != 0
                    or member.gid != 0
                    or member.uname != "root"
                    or member.gname != "root"
                    or (expected_mode is not None and member.mode != expected_mode)
                ):
                    _fail("packaged Tiaris source archive ownership is not deterministic")
                pax_headers = dict(member.pax_headers)
                if pax_headers.pop("comment", None) != revision:
                    _fail("packaged Tiaris source archive lost its revision marker")
                if pax_headers and pax_headers != {"path": member.name}:
                    _fail("packaged Tiaris source archive has unsupported extended metadata")
                if source_mtime is None:
                    if not isinstance(member.mtime, int) or member.mtime < 0:
                        _fail("packaged Tiaris source archive timestamp is invalid")
                    source_mtime = member.mtime
                elif member.mtime != source_mtime:
                    _fail("packaged Tiaris source archive timestamps are not deterministic")
                if member.isreg():
                    regular_files.add(name)
                    if member.size < 0:
                        _fail("packaged Tiaris source archive contains an invalid size")
                    regular_bytes += member.size
                    if regular_bytes > MANAGE_SOURCE_ARCHIVE_MAX_BYTES:
                        _fail("packaged Tiaris source archive contents exceed their bound")
                    extracted = source_archive.extractfile(member)
                    if extracted is None:
                        _fail("packaged Tiaris source archive entry could not be read")
                    consumed = 0
                    while chunk := extracted.read(1024 * 1024):
                        consumed += len(chunk)
                        if consumed > member.size:
                            _fail(
                                "packaged Tiaris source archive entry exceeded its declared size"
                            )
                    if consumed != member.size:
                        _fail("packaged Tiaris source archive entry is truncated")
            logical_end = source_archive.offset
    except ReleaseError:
        raise
    except (tarfile.TarError, OSError, EOFError):
        _fail("packaged Tiaris source archive is malformed or truncated")
    if not MANAGE_SOURCE_INSTALLER_REQUIRED_PATHS <= regular_files:
        _fail("packaged Tiaris source archive omits a required installer source path")
    try:
        with path.open("rb") as archive_file:
            archive_file.seek(logical_end)
            trailing = archive_file.read()
    except OSError:
        _fail("could not inspect packaged Tiaris source archive framing")
    # Git pads two EOF blocks to a complete 20-block record. When only one
    # block remains in the last record it must emit another record, making the
    # canonical trailer 21 blocks long. Require that exact framing, not merely
    # a loose upper bound that rejects a valid Git archive at this boundary.
    record_bytes = 20 * 512
    expected_size = ((logical_end + 1024 + record_bytes - 1) // record_bytes) * record_bytes
    if size_bytes != expected_size or any(trailing):
        _fail("packaged Tiaris source archive has noncanonical trailing bytes")


def _inspect_packaged_manage_source(
    snapshot: Path,
    version: str,
    expected_revision: str | None = None,
    *,
    retain_to: Path | None = None,
) -> dict[str, object]:
    if expected_revision is not None:
        _validate_revision(expected_revision, "selected packaged Tiaris source")
    expected_package_name = f"tiaris-nest_{version}-1_amd64.deb"
    with tempfile.TemporaryDirectory(prefix="tiaris-nest-manage-source-") as directory:
        directory_path = Path(directory)
        package_path = directory_path / expected_package_name
        try:
            decompressor = subprocess.Popen(
                ["zstd", "--decompress", "--stdout", "--quiet", str(snapshot)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except (FileNotFoundError, OSError):
            _fail("zstd is required to inspect the appliance package snapshot")
        assert decompressor.stdout is not None
        package_count = 0
        archive_error: str | None = None
        try:
            with tarfile.open(fileobj=decompressor.stdout, mode="r|") as archive:
                for member in archive:
                    name = member.name[2:] if member.name.startswith("./") else member.name
                    if name != expected_package_name:
                        continue
                    package_count += 1
                    if package_count != 1:
                        _fail("appliance package snapshot contains duplicate tiaris-nest packages")
                    if (
                        not member.isreg()
                        or member.islnk()
                        or member.issym()
                        or member.uid != 0
                        or member.gid != 0
                        or member.mode != 0o644
                        or member.mtime != 0
                        or member.pax_headers
                    ):
                        _fail("packaged tiaris-nest Debian metadata is not deterministic")
                    _copy_tar_member(
                        archive,
                        member,
                        package_path,
                        "packaged tiaris-nest Debian",
                        NEST_DEBIAN_PACKAGE_MAX_BYTES,
                    )
        except ReleaseError:
            raise
        except (tarfile.TarError, OSError, EOFError):
            archive_error = "appliance package snapshot is malformed or truncated"
        finally:
            decompressor.stdout.close()
            stderr = decompressor.stderr.read() if decompressor.stderr is not None else b""
            if decompressor.stderr is not None:
                decompressor.stderr.close()
            return_code = decompressor.wait()
        if archive_error is not None:
            _fail(archive_error)
        if return_code != 0:
            del stderr
            _fail("appliance package snapshot decompression failed")
        if package_count != 1:
            _fail("appliance package snapshot omits its exact tiaris-nest package")

        control = subprocess.run(
            ["dpkg-deb", "--show", "--showformat=${Package}\n${Version}\n${Architecture}\n",
             str(package_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False,
        )
        if control.returncode != 0 or control.stdout != f"tiaris-nest\n{version}-1\namd64\n".encode():
            _fail("packaged Tiaris source Debian control identity differs from its release")

        try:
            data_tar = subprocess.Popen(
                ["dpkg-deb", "--fsys-tarfile", str(package_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except (FileNotFoundError, OSError):
            _fail("dpkg-deb is required to inspect the packaged Tiaris source")
        assert data_tar.stdout is not None
        source_directory = "usr/share/tiaris-nest/manage-source"
        source_prefix = source_directory + "/"
        source_directory_seen = False
        archives: dict[str, tuple[Path, str, int]] = {}
        metadata_bodies: dict[str, bytes] = {}
        entries: set[tuple[str, str]] = set()
        catalog_bytes = 0
        data_error: str | None = None
        try:
            with tarfile.open(fileobj=data_tar.stdout, mode="r|") as package_archive:
                for member in package_archive:
                    name = member.name[2:] if member.name.startswith("./") else member.name
                    if name == source_directory:
                        if source_directory_seen:
                            _fail("tiaris-nest package contains a duplicate Tiaris source directory")
                        source_directory_seen = True
                        if (
                            not member.isdir()
                            or member.uid != 0
                            or member.gid != 0
                            or member.mode != 0o755
                            or member.pax_headers
                        ):
                            _fail("packaged Tiaris source directory metadata is unsafe")
                        continue
                    if not name.startswith(source_prefix):
                        continue
                    relative_name = name[len(source_prefix) :]
                    match = re.fullmatch(r"([0-9a-f]{40})\.(json|tar)", relative_name)
                    if match is None or "/" in relative_name:
                        _fail("tiaris-nest package contains an unexpected Tiaris source entry")
                    revision, kind = match.groups()
                    if (revision, kind) in entries:
                        _fail("tiaris-nest package contains duplicate Tiaris source entries")
                    entries.add((revision, kind))
                    if len({entry[0] for entry in entries}) > MANAGE_SOURCE_CATALOG_MAX_REVISIONS:
                        _fail("packaged Tiaris source catalog exceeds its revision bound")
                    if (
                        not member.isreg()
                        or member.islnk()
                        or member.issym()
                        or member.uid != 0
                        or member.gid != 0
                        or member.mode != 0o444
                        or member.pax_headers
                    ):
                        _fail(
                            "packaged Tiaris source is a symlink, hardlink, nonregular, "
                            "or has unsafe metadata"
                        )
                    if kind == "tar":
                        catalog_bytes += member.size
                        if catalog_bytes > MANAGE_SOURCE_CATALOG_MAX_BYTES:
                            _fail("packaged Tiaris source catalog exceeds its total byte bound")
                        archive_path = directory_path / f"{revision}.tar"
                        archive_sha256, archive_size = _copy_tar_member(
                            package_archive,
                            member,
                            archive_path,
                            "packaged Tiaris source archive",
                            MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
                        )
                        archives[revision] = (archive_path, archive_sha256, archive_size)
                    else:
                        if member.size <= 0 or member.size > MANAGE_SOURCE_METADATA_MAX_BYTES:
                            _fail("packaged Tiaris source metadata size is outside its bound")
                        extracted = package_archive.extractfile(member)
                        if extracted is None:
                            _fail("packaged Tiaris source metadata could not be read")
                        metadata_body = extracted.read(MANAGE_SOURCE_METADATA_MAX_BYTES + 1)
                        if len(metadata_body) != member.size:
                            _fail("packaged Tiaris source metadata is truncated")
                        metadata_bodies[revision] = metadata_body
        except ReleaseError:
            raise
        except (tarfile.TarError, OSError, EOFError):
            data_error = "tiaris-nest Debian data archive is malformed or truncated"
        finally:
            data_tar.stdout.close()
            data_stderr = data_tar.stderr.read() if data_tar.stderr is not None else b""
            if data_tar.stderr is not None:
                data_tar.stderr.close()
            data_return_code = data_tar.wait()
        if data_error is not None:
            _fail(data_error)
        if data_return_code != 0:
            del data_stderr
            _fail("dpkg-deb could not inspect the packaged Tiaris source")
        if (
            not source_directory_seen
            or not archives
            or set(metadata_bodies) != set(archives)
        ):
            _fail("tiaris-nest package omits its exact Tiaris source archive contract")
        if expected_revision is None:
            if len(archives) != 1:
                _fail("multiple packaged Tiaris sources require an exact selected revision")
            expected_revision = next(iter(archives))
        if expected_revision not in archives:
            _fail("tiaris-nest package omits the selected Tiaris source revision")
        for revision, (archive_path, archive_sha256, archive_size) in archives.items():
            _verify_manage_source_pair(
                archive_path, metadata_bodies[revision], revision,
                archive_sha256, archive_size,
            )
        if retain_to is not None:
            if retain_to.exists() or retain_to.is_symlink():
                _fail("retained Tiaris source output must not already exist")
            retain_to.mkdir(mode=0o755, parents=True)
            retain_to.chmod(0o755)
            for revision, (archive_path, _, _) in archives.items():
                target = retain_to / f"{revision}.tar"
                shutil.copyfile(archive_path, target)
                target.chmod(0o444)
                metadata_path = retain_to / f"{revision}.json"
                metadata_path.write_bytes(metadata_bodies[revision])
                metadata_path.chmod(0o444)
        _, archive_sha256, archive_size = archives[expected_revision]
        return {
            "revision": expected_revision,
            "sha256": archive_sha256,
            "size_bytes": archive_size,
        }


def _verify_manage_source_pair(
    archive_path: Path, metadata_body: bytes, revision: str,
    archive_sha256: str, archive_size: int,
) -> None:
    try:
        metadata = json.loads(metadata_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("packaged Tiaris source metadata is invalid JSON")
    metadata = _require_exact_object_keys(
        metadata,
        {"filename", "revision", "schema", "sha256", "size_bytes"},
        "packaged Tiaris source metadata",
    )
    canonical_metadata = (
        json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")
    if metadata_body != canonical_metadata:
        _fail("packaged Tiaris source metadata is not canonical compact sorted JSON")
    if (
        metadata["schema"] != MANAGE_SOURCE_METADATA_SCHEMA
        or metadata["revision"] != revision
        or metadata["filename"] != f"{revision}.tar"
        or _require_sha256(
            metadata["sha256"], "packaged Tiaris source metadata SHA-256"
        )
        != archive_sha256
        or _require_positive_int(
            metadata["size_bytes"],
            "packaged Tiaris source metadata size",
            maximum=MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
        )
        != archive_size
    ):
        _fail("packaged Tiaris source metadata does not match its archive")
    _verify_manage_source_git_archive(archive_path, revision)


def _validate_revision(value: str, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        _fail(f"{label} must be an exact lowercase 40-hex revision")
    return value


def _workstation_netboot_message(descriptor: dict[str, Any]) -> bytes:
    components = descriptor["components"]
    source_identity = ""
    if "manage_source_sha256" in descriptor or "manage_source_size_bytes" in descriptor:
        if not {
            "manage_source_sha256",
            "manage_source_size_bytes",
        } <= descriptor.keys():
            _fail("workstation netboot Tiaris source identity is incomplete")
        source_identity = (
            f"{descriptor['manage_source_size_bytes']}\n"
            f"{descriptor['manage_source_sha256']}\n"
        )
    return (
        f"{WORKSTATION_NETBOOT_SIGNATURE_DOMAIN}\n"
        f"{descriptor['runtime_version']}\n"
        f"{descriptor['manage_source_revision']}\n"
        f"{descriptor['nixpkgs_revision']}\n"
        f"{source_identity}"
        f"{descriptor['architecture']}\n"
        f"{descriptor['format']}\n"
        f"{descriptor['required_nest_protocol']}\n"
        f"{components['bzImage']['size_bytes']}\n"
        f"{components['bzImage']['sha256']}\n"
        f"{components['initrd']['size_bytes']}\n"
        f"{components['initrd']['sha256']}\n"
        f"{components['nix-store.squashfs']['size_bytes']}\n"
        f"{components['nix-store.squashfs']['sha256']}\n"
        f"{descriptor['manifest_sha256']}\n"
        f"{descriptor['size_bytes']}\n"
        f"{descriptor['sha256']}\n"
        f"{descriptor['url']}\n"
    ).encode("utf-8")


# The inputs that determine a published workstation runtime. The bundle is
# built from the pinned Tiaris revision and nixpkgs pin only (byte-identical
# across Nest revisions), so equal inputs at an equal version reuse the
# published signed descriptor verbatim: its URL, bytes and signature.
WORKSTATION_RUNTIME_REUSE_INPUTS = (
    ("manage_source_revision", "Tiaris source revision"),
    ("nixpkgs_revision", "nixpkgs revision"),
    ("manage_source_sha256", "packaged Tiaris source SHA-256"),
    ("manage_source_size_bytes", "packaged Tiaris source size"),
)


def _published_workstation_netboot(
    manifest_path: Path, public_der: bytes
) -> dict[str, Any]:
    """The signed runtime descriptor of a published release manifest.

    Every signature of that manifest must verify with the release key, so a
    reused descriptor is always one this authority already published.
    """
    manifest = _load_manifest(manifest_path)
    _version, _identities, signed_messages = _release_manifest_artifact_identities(
        manifest
    )
    _verify_signed_messages(public_der, signed_messages)
    descriptor = manifest.get("workstation_netboot")
    if not isinstance(descriptor, dict):
        _fail("the published release manifest carries no workstation runtime")
    return descriptor


def _workstation_runtime_reuse(
    published: dict[str, Any], requested: dict[str, object]
) -> bool:
    """True when `published` is reused verbatim, False when a newer runtime is built.

    A requested input of None is not compared (it is not known yet); the
    NixOS closure check still binds the packaged source when signing.
    """
    requested_version = _validate_version(str(requested["runtime_version"]))
    published_version = _validate_version(str(published.get("runtime_version")))
    order = _compare_semver(requested_version, published_version)
    if order > 0:
        return False
    if order < 0:
        _fail(
            f"workstation runtime {requested_version} is older than the published "
            f"runtime {published_version}"
        )
    changed = [
        f"{label} {published.get(field)} -> {requested[field]}"
        for field, label in WORKSTATION_RUNTIME_REUSE_INPUTS
        if requested.get(field) is not None and requested[field] != published.get(field)
    ]
    if changed:
        _fail(
            f"workstation runtime {requested_version} was already published from "
            f"different inputs ({'; '.join(changed)}); advance "
            "deploy/nixos/workstation-netboot-version, or pin the published "
            "runtime's inputs to reuse it"
        )
    return True


def _requested_workstation_runtime(arguments: argparse.Namespace) -> dict[str, object]:
    if not arguments.workstation_netboot_runtime_version:
        _fail("a reused workstation runtime needs --workstation-netboot-runtime-version")
    requested: dict[str, object] = {
        "runtime_version": _validate_version(arguments.workstation_netboot_runtime_version),
        "manage_source_revision": _validate_revision(
            arguments.workstation_netboot_manage_revision,
            "workstation netboot Tiaris revision",
        ),
        "nixpkgs_revision": _validate_revision(
            arguments.workstation_netboot_nixpkgs_revision,
            "workstation netboot nixpkgs revision",
        ),
    }
    source_sha256 = getattr(arguments, "workstation_netboot_manage_source_sha256", None)
    source_size = getattr(arguments, "workstation_netboot_manage_source_size_bytes", None)
    if (source_sha256 is None) != (source_size is None):
        _fail("workstation netboot Tiaris source digest and size must be supplied together")
    if source_sha256 is not None:
        requested["manage_source_sha256"] = _require_sha256(
            source_sha256, "workstation netboot Tiaris source SHA-256"
        )
        requested["manage_source_size_bytes"] = _require_positive_int(
            source_size,
            "workstation netboot Tiaris source size",
            maximum=MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
        )
    return requested


def _reused_workstation_netboot(
    arguments: argparse.Namespace, public_der: bytes
) -> tuple[dict[str, Any], bytes]:
    """The unsigned published descriptor and its signature, for verbatim reuse."""
    if (
        arguments.workstation_netboot_bundle
        or arguments.workstation_netboot_tree
        or arguments.workstation_netboot_url
    ):
        _fail(
            "--reuse-workstation-netboot replaces the workstation netboot bundle, "
            "tree and URL; do not supply them"
        )
    published = _published_workstation_netboot(
        Path(arguments.reuse_workstation_netboot), public_der
    )
    if not _workstation_runtime_reuse(published, _requested_workstation_runtime(arguments)):
        _fail(
            "the requested workstation runtime version is newer than the published "
            "one; build and sign the new runtime instead of reusing it"
        )
    unsigned = {key: value for key, value in published.items() if key != "signature"}
    signature = _canonical_base64(
        published.get("signature"), "workstation netboot signature", expected_bytes=64
    )
    return unsigned, signature


def _manifest_public_der(private_key: Path) -> bytes:
    private_fd = _open_regular(private_key, "private key", private=True)
    try:
        private_identity = _private_key_identity(private_fd)
        public_der = _public_der(private_fd)
        _require_stable_private_key(private_fd, private_identity)
    finally:
        os.close(private_fd)
    return public_der


def _workstation_runtime_plan_command(arguments: argparse.Namespace) -> None:
    """Print whether a release reuses the published runtime (key=value lines)."""
    public_der = ED25519_PUBLIC_DER_PREFIX + _trusted_public_key(
        arguments.trusted_public_key
    )
    published = _published_workstation_netboot(
        Path(arguments.previous_manifest), public_der
    )
    if not _workstation_runtime_reuse(published, _requested_workstation_runtime(arguments)):
        print("reuse=false")
        return
    bundle_name = urlsplit(str(published["url"])).path.rsplit("/", 1)[-1]
    print(
        "reuse=true\n"
        f"runtime_version={published['runtime_version']}\n"
        f"url={published['url']}\n"
        f"sha256={published['sha256']}\n"
        f"size_bytes={published['size_bytes']}\n"
        f"bundle_name={bundle_name}"
    )


def _workstation_netboot_inputs(
    arguments: argparse.Namespace,
) -> tuple[Path, Path, str, str, str, str, str | None, int | None] | None:
    values = (
        arguments.workstation_netboot_bundle,
        arguments.workstation_netboot_tree,
        arguments.workstation_netboot_url,
        arguments.workstation_netboot_runtime_version,
        arguments.workstation_netboot_manage_revision,
        arguments.workstation_netboot_nixpkgs_revision,
    )
    if any(values) and not all(values):
        _fail(
            "workstation netboot bundle, tree, URL, runtime version, Tiaris revision, "
            "and nixpkgs revision must be supplied together"
        )
    if not any(values):
        return None

    runtime_version = _validate_version(arguments.workstation_netboot_runtime_version)
    manage_revision = _validate_revision(
        arguments.workstation_netboot_manage_revision,
        "workstation netboot Tiaris revision",
    )
    nixpkgs_revision = _validate_revision(
        arguments.workstation_netboot_nixpkgs_revision,
        "workstation netboot nixpkgs revision",
    )
    manage_source_sha256 = getattr(
        arguments, "workstation_netboot_manage_source_sha256", None
    )
    manage_source_size_bytes = getattr(
        arguments, "workstation_netboot_manage_source_size_bytes", None
    )
    if (manage_source_sha256 is None) != (manage_source_size_bytes is None):
        _fail("workstation netboot Tiaris source digest and size must be supplied together")
    if manage_source_sha256 is not None:
        manage_source_sha256 = _require_sha256(
            manage_source_sha256, "workstation netboot Tiaris source SHA-256"
        )
        manage_source_size_bytes = _require_positive_int(
            manage_source_size_bytes,
            "workstation netboot Tiaris source size",
            maximum=MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
        )
    bundle = Path(arguments.workstation_netboot_bundle)
    expected_name = (
        f"tiaris-workstation-netboot-{runtime_version}-{manage_revision[:12]}-"
        f"{WORKSTATION_NETBOOT_ARCHITECTURE}.tar.zst"
    )
    if bundle.name != expected_name:
        _fail(f"workstation netboot bundle must be named {expected_name}")
    url = _validate_url(
        arguments.workstation_netboot_url,
        "workstation-netboot-url",
    )
    if urlsplit(url).path.rsplit("/", 1)[-1] != expected_name:
        _fail(f"workstation-netboot-url path must end in /{expected_name}")

    tree = Path(arguments.workstation_netboot_tree)
    try:
        entries = {entry.name for entry in tree.iterdir()}
    except OSError:
        _fail("could not inspect the workstation netboot tree")
    expected_entries = {"manifest.json", *WORKSTATION_NETBOOT_COMPONENTS}
    if entries != expected_entries:
        _fail("workstation netboot tree must contain exactly the four release files")
    return (
        bundle,
        tree,
        url,
        runtime_version,
        manage_revision,
        nixpkgs_revision,
        manage_source_sha256,
        manage_source_size_bytes,
    )


def _inspect_workstation_netboot(
    inputs: tuple[Path, Path, str, str, str, str, str | None, int | None],
) -> tuple[dict[str, Any], list[tuple[Path, str]]]:
    (
        bundle,
        tree,
        url,
        runtime_version,
        manage_revision,
        nixpkgs_revision,
        manage_source_sha256,
        manage_source_size_bytes,
    ) = inputs
    bundle_sha256, bundle_size = _inspect_artifact(
        bundle,
        "workstation netboot bundle",
        maximum_bytes=WORKSTATION_NETBOOT_MAX_BYTES,
    )
    manifest_path = tree / "manifest.json"
    manifest, manifest_body = _load_bounded_json(
        manifest_path,
        "workstation netboot manifest",
        maximum_bytes=256 * 1024,
    )
    canonical_manifest_body = (
        json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")
    if manifest_body != canonical_manifest_body:
        _fail("workstation netboot manifest must be canonical compact sorted JSON")
    _require_exact_object_keys(
        manifest,
        {
            "schema",
            "runtime_version",
            "architecture",
            "format",
            "required_nest_protocol",
            "manage_source_revision",
            "nixpkgs_revision",
            "source_date_epoch",
            "toplevel",
            "kernel_cmdline_template",
            "components",
            "provenance",
        },
        "workstation netboot manifest",
    )
    expected_manifest_values = {
        "schema": WORKSTATION_NETBOOT_MANIFEST_SCHEMA,
        "runtime_version": runtime_version,
        "architecture": WORKSTATION_NETBOOT_ARCHITECTURE,
        "format": WORKSTATION_NETBOOT_FORMAT,
        "required_nest_protocol": WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL,
        "manage_source_revision": manage_revision,
        "nixpkgs_revision": nixpkgs_revision,
    }
    for field, expected in expected_manifest_values.items():
        if manifest[field] != expected:
            _fail(f"workstation netboot manifest {field} does not match the release input")
    if not isinstance(manifest["source_date_epoch"], int) or isinstance(
        manifest["source_date_epoch"], bool
    ) or manifest["source_date_epoch"] < 0:
        _fail("workstation netboot manifest source_date_epoch is invalid")
    if not isinstance(manifest["toplevel"], str) or not re.fullmatch(
        r"/nix/store/[0-9a-z]{32}-[^\s/]+", manifest["toplevel"]
    ):
        _fail("workstation netboot manifest toplevel is invalid")
    cmdline = manifest["kernel_cmdline_template"]
    if (
        not isinstance(cmdline, str)
        or len(cmdline.encode("utf-8")) > 8192
        or cmdline.count("{squashfs_url}") != 1
        or "{" in cmdline.replace("{squashfs_url}", "")
        or "}" in cmdline.replace("{squashfs_url}", "")
        or any(character.isspace() and character != " " for character in cmdline)
    ):
        _fail("workstation netboot manifest kernel command line is invalid")
    if not isinstance(manifest["provenance"], dict):
        _fail("workstation netboot manifest provenance must be an object")

    manifest_components = _require_exact_object_keys(
        manifest["components"],
        set(WORKSTATION_NETBOOT_COMPONENTS),
        "workstation netboot manifest components",
    )
    components: dict[str, dict[str, Any]] = {}
    protected: list[tuple[Path, str]] = [
        (bundle, "workstation netboot bundle"),
        (manifest_path, "workstation netboot manifest"),
    ]
    for name in WORKSTATION_NETBOOT_COMPONENTS:
        path = tree / name
        sha256, size_bytes = _inspect_artifact(path, f"workstation netboot {name}")
        declared = _require_exact_object_keys(
            manifest_components[name],
            {"sha256", "size_bytes"},
            f"workstation netboot manifest component {name}",
        )
        if _require_sha256(declared["sha256"], f"components.{name}.sha256") != sha256:
            _fail(f"workstation netboot manifest {name} SHA-256 does not match")
        if (
            not isinstance(declared["size_bytes"], int)
            or isinstance(declared["size_bytes"], bool)
            or declared["size_bytes"] != size_bytes
        ):
            _fail(f"workstation netboot manifest {name} size does not match")
        components[name] = {"sha256": sha256, "size_bytes": size_bytes}
        protected.append((path, f"workstation netboot {name}"))

    _verify_workstation_netboot_archive(
        bundle,
        tree,
        int(manifest["source_date_epoch"]),
    )

    descriptor: dict[str, Any] = {
        "schema": WORKSTATION_NETBOOT_SCHEMA,
        "runtime_version": runtime_version,
        "manage_source_revision": manage_revision,
        "nixpkgs_revision": nixpkgs_revision,
        "architecture": WORKSTATION_NETBOOT_ARCHITECTURE,
        "format": WORKSTATION_NETBOOT_FORMAT,
        "required_nest_protocol": WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL,
        "url": url,
        "sha256": bundle_sha256,
        "size_bytes": bundle_size,
        "manifest_sha256": hashlib.sha256(manifest_body).hexdigest(),
        "components": components,
    }
    if manage_source_sha256 is not None and manage_source_size_bytes is not None:
        descriptor["manage_source_sha256"] = manage_source_sha256
        descriptor["manage_source_size_bytes"] = manage_source_size_bytes
    return descriptor, protected


def _verify_workstation_netboot_archive(
    bundle: Path,
    tree: Path,
    source_date_epoch: int,
) -> None:
    _verify_workstation_netboot_ustar(bundle)
    expected_names = sorted(["manifest.json", *WORKSTATION_NETBOOT_COMPONENTS])
    try:
        decompressor = subprocess.Popen(
            ["zstd", "--decompress", "--stdout", "--quiet", str(bundle)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (FileNotFoundError, OSError):
        _fail("zstd is required to inspect the workstation netboot archive")
    assert decompressor.stdout is not None
    observed_names: list[str] = []
    archive_error: str | None = None
    try:
        with tarfile.open(fileobj=decompressor.stdout, mode="r|") as archive:
            for member in archive:
                name = member.name
                if name in observed_names:
                    _fail("workstation netboot archive contains a duplicate entry")
                observed_names.append(name)
                if name not in expected_names:
                    _fail("workstation netboot archive contains an unexpected entry")
                if not member.isreg() or member.islnk() or member.issym():
                    _fail("workstation netboot archive entries must be regular files")
                if (
                    member.uid != 0
                    or member.gid != 0
                    or member.mode != 0o644
                    or member.mtime != source_date_epoch
                    or member.pax_headers
                ):
                    _fail("workstation netboot archive metadata is not deterministic")
                expected_path = tree / name
                expected_size = expected_path.stat().st_size
                if member.size != expected_size:
                    _fail("workstation netboot archive entry size does not match its tree")
                extracted = archive.extractfile(member)
                if extracted is None:
                    _fail("workstation netboot archive entry could not be read")
                digest = hashlib.sha256()
                consumed = 0
                while True:
                    chunk = extracted.read(1024 * 1024)
                    if not chunk:
                        break
                    consumed += len(chunk)
                    if consumed > expected_size:
                        _fail("workstation netboot archive entry exceeded its declared size")
                    digest.update(chunk)
                if consumed != expected_size:
                    _fail("workstation netboot archive entry was truncated")
                expected_digest, _size = _inspect_artifact(
                    expected_path,
                    f"workstation netboot archive source {name}",
                )
                if digest.hexdigest() != expected_digest:
                    _fail("workstation netboot archive entry does not match its tree")
    except (tarfile.TarError, OSError, EOFError):
        archive_error = "workstation netboot archive is malformed or truncated"
    finally:
        decompressor.stdout.close()
        stderr = decompressor.stderr.read() if decompressor.stderr is not None else b""
        return_code = decompressor.wait()
    if archive_error is not None:
        _fail(archive_error)
    if return_code != 0:
        del stderr
        _fail("workstation netboot archive decompression failed")
    if observed_names != expected_names:
        _fail("workstation netboot archive entries are not the exact sorted allowlist")


def _verify_workstation_netboot_ustar(bundle: Path) -> None:
    try:
        decompressor = subprocess.Popen(
            ["zstd", "--decompress", "--stdout", "--quiet", str(bundle)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (FileNotFoundError, OSError):
        _fail("zstd is required to inspect the workstation netboot archive")
    assert decompressor.stdout is not None

    def read_exact(size: int) -> bytes:
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            chunk = decompressor.stdout.read(remaining)
            if not chunk:
                _fail("workstation netboot archive is malformed or truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    entries = 0
    try:
        while True:
            header = read_exact(512)
            if header == bytes(512):
                if read_exact(512) != bytes(512):
                    _fail("workstation netboot archive has an invalid end marker")
                while trailing := decompressor.stdout.read(64 * 1024):
                    if any(trailing):
                        _fail("workstation netboot archive has nonzero trailing data")
                break
            if header[257:263] != b"ustar\0" or header[263:265] != b"00":
                _fail("workstation netboot archive must use strict ustar headers")
            if header[156:157] not in (b"\0", b"0"):
                _fail("workstation netboot archive extensions are not permitted")
            try:
                size_field = header[124:136].rstrip(b"\0 ") or b"0"
                payload_size = int(size_field, 8)
            except ValueError:
                _fail("workstation netboot archive has an invalid size field")
            if payload_size > WORKSTATION_NETBOOT_MAX_BYTES:
                _fail("workstation netboot archive entry exceeds its size bound")
            read_exact((payload_size + 511) // 512 * 512)
            entries += 1
            if entries > len(WORKSTATION_NETBOOT_COMPONENTS) + 1:
                _fail("workstation netboot archive contains too many entries")
    finally:
        decompressor.stdout.close()
        if decompressor.stderr is not None:
            decompressor.stderr.read()
            decompressor.stderr.close()
        return_code = decompressor.wait()
    if return_code != 0:
        _fail("workstation netboot archive decompression failed")


def _usb_installer_image_name(version: str) -> str:
    return f"tiaris-usb-installer-{version}.img"


def _usb_installer_image_message(descriptor: dict[str, Any]) -> bytes:
    return (
        f"{USB_INSTALLER_IMAGE_SIGNATURE_DOMAIN}\n"
        f"{descriptor['version']}\n"
        f"{descriptor['manage_source_revision']}\n"
        f"{descriptor['size_bytes']}\n"
        f"{descriptor['sha256']}\n"
        f"{descriptor['url']}\n"
    ).encode("utf-8")


def _validate_usb_installer_image(
    value: object, version: str, manage_source_revision: object
) -> tuple[dict[str, Any], bytes]:
    """The stick descriptor of a manifest: its unsigned fields and its signature."""
    descriptor = dict(
        _require_exact_object_keys(
            value, set(USB_INSTALLER_IMAGE_FIELDS), "USB installer image descriptor"
        )
    )
    signature = _canonical_base64(
        descriptor.pop("signature"), "USB installer image signature", expected_bytes=64
    )
    if descriptor["version"] != version:
        _fail("USB installer image belongs to another Nest release")
    if not isinstance(descriptor["url"], str):
        _fail("usb-installer-image-url must be a string")
    url = _validate_url(descriptor["url"], "usb-installer-image-url")
    if urlsplit(url).path.rsplit("/", 1)[-1] != _usb_installer_image_name(version):
        _fail("usb-installer-image-url filename does not bind the USB installer image")
    _require_positive_int(
        descriptor["size_bytes"],
        "USB installer image size",
        maximum=USB_INSTALLER_IMAGE_MAX_BYTES,
    )
    _require_sha256(descriptor["sha256"], "USB installer image SHA-256")
    _validate_revision(
        descriptor["manage_source_revision"], "USB installer image Tiaris revision"
    )
    if descriptor["manage_source_revision"] != manage_source_revision:
        _fail("USB installer image was not built from the release's pinned Tiaris revision")
    return descriptor, signature


def _minimum_stick_protocol(path: Path = USB_INSTALLER_NEST_SOURCE) -> int:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        _fail("the Nest's minimum USB installer protocol is unreadable")
    matches = re.findall(
        r"^pub const MINIMUM_STICK_PROTOCOL: u32 = ([1-9][0-9]{0,5});$", source, re.MULTILINE
    )
    if len(matches) != 1:
        _fail("the Nest's minimum USB installer protocol is unreadable")
    return int(matches[0])


def _usb_installer_image_inputs(
    arguments: argparse.Namespace, version: str
) -> tuple[dict[str, Any], list[tuple[Path, str]]] | None:
    """The unsigned stick descriptor of the image, checked against its build record."""
    values = (
        getattr(arguments, "usb_installer_image", None),
        getattr(arguments, "usb_installer_image_url", None),
        getattr(arguments, "usb_installer_image_record", None),
    )
    if not any(values):
        return None
    if not all(values):
        _fail(
            "usb-installer-image, usb-installer-image-url and "
            "usb-installer-image-record must be supplied together"
        )
    image, record_path = Path(values[0]), Path(values[2])
    if image.name != _usb_installer_image_name(version):
        _fail(f"USB installer image must be named {_usb_installer_image_name(version)}")
    url = _validate_url(values[1], "usb-installer-image-url")
    if urlsplit(url).path.rsplit("/", 1)[-1] != image.name:
        _fail("usb-installer-image-url filename does not bind the USB installer image")
    sha256, size = _inspect_artifact(
        image, "USB installer image", maximum_bytes=USB_INSTALLER_IMAGE_MAX_BYTES
    )
    record, _ = _load_bounded_json(
        record_path, "USB installer image build record", maximum_bytes=64 * 1024
    )
    if (
        record.get("schema") != USB_INSTALLER_IMAGE_BUILD_SCHEMA
        or record.get("image") != USB_INSTALLER_IMAGE_BUILD_NAME
        or record.get("size_bytes") != size
        or record.get("sha256") != sha256
    ):
        _fail("USB installer image differs from its build record")
    revision = _validate_revision(
        record.get("source_revision"), "USB installer image Tiaris revision"
    )
    # A release never ships a stick that its own Nest would turn away.
    protocol, minimum = record.get("protocol"), _minimum_stick_protocol()
    if not isinstance(protocol, int) or isinstance(protocol, bool) or protocol < minimum:
        _fail(
            f"USB installer image speaks stick protocol {protocol}, but this Nest "
            f"accepts {minimum} or newer: pin a Tiaris revision with a current stick"
        )
    return (
        {
            "version": version,
            "url": url,
            "size_bytes": size,
            "sha256": sha256,
            "manage_source_revision": revision,
        },
        [
            (image, "USB installer image"),
            (record_path, "USB installer image build record"),
        ],
    )


def _manifest_command(arguments: argparse.Namespace) -> None:
    artifact = Path(arguments.artifact)
    private_key = Path(arguments.private_key)
    output = Path(arguments.output)
    version = _validate_version(arguments.version)
    artifact_url = _validate_url(arguments.artifact_url, "artifact-url")
    release_url = _validate_url(arguments.release_url, "release-url")
    notes_url = _validate_url(arguments.notes_url or arguments.release_url, "notes-url")
    published_at = _validate_published_at(arguments.published_at)
    installer_iso_template_inputs = _installer_iso_template_inputs(
        arguments, version, require_build_metadata=True
    )
    if installer_iso_template_inputs is None:
        _fail("installer_iso_template_v2 is required for every Nest release")
    installer_iso_template: dict[str, Any] | None = None
    appliance_release_inputs = _appliance_release_inputs(arguments, version, notes_url)
    appliance_release: dict[str, Any] | None = None
    if (
        installer_iso_template_inputs[4]
        in (INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY, appliance_v3.DELIVERY)
        and appliance_release_inputs is None
    ):
        _fail("network installer ISO templates require an appliance package snapshot")
    workstation_netboot: dict[str, Any] | None = None
    reused_workstation_signature: bytes | None = None
    protected_inputs = [(artifact, "artifact"), (private_key, "private key")]
    if getattr(arguments, "reuse_workstation_netboot", None):
        workstation_netboot_inputs = None
        workstation_netboot, reused_workstation_signature = _reused_workstation_netboot(
            arguments, _manifest_public_der(private_key)
        )
        protected_inputs.append(
            (Path(arguments.reuse_workstation_netboot), "reused workstation runtime manifest")
        )
    else:
        workstation_netboot_inputs = _workstation_netboot_inputs(arguments)
    if installer_iso_template_inputs is not None:
        installer_iso_template = _inspect_installer_iso_template(
            installer_iso_template_inputs, version
        )
        protected_inputs.append(
            (installer_iso_template_inputs[0], "installer ISO template")
        )
        assert installer_iso_template_inputs[6] is not None
        protected_inputs.append(
            (
                installer_iso_template_inputs[6],
                "installer ISO template build metadata",
            )
        )
    if appliance_release_inputs is not None:
        appliance_release, appliance_release_protected = appliance_release_inputs
        protected_inputs.extend(appliance_release_protected)
    if workstation_netboot_inputs is not None:
        workstation_netboot, workstation_protected = _inspect_workstation_netboot(
            workstation_netboot_inputs
        )
        protected_inputs.extend(workstation_protected)
    usb_installer_image: dict[str, Any] | None = None
    usb_installer_image_inputs = _usb_installer_image_inputs(arguments, version)
    if usb_installer_image_inputs is not None:
        usb_installer_image, usb_installer_protected = usb_installer_image_inputs
        protected_inputs.extend(usb_installer_protected)
        if (
            appliance_release is None
            or appliance_release.get("schema") != appliance_v3.SCHEMA
            or usb_installer_image["manage_source_revision"]
            != appliance_release["manage_source_revision"]
        ):
            _fail("USB installer image was not built from the release's pinned Tiaris revision")
    if installer_iso_template is not None and installer_iso_template.get("package_delivery") == appliance_v3.DELIVERY:
        if appliance_release is None or appliance_release.get("schema") != appliance_v3.SCHEMA or workstation_netboot is None:
            _fail("NixOS releases require matching signed system closure and workstation runtime")
        if installer_iso_template["base_os_version"] != appliance_release["base_os_version"]:
            _fail("NixOS ISO and installed system release must match")
        template_metadata, _ = _load_bounded_json(installer_iso_template_inputs[6], "ISO metadata", maximum_bytes=64 * 1024)
        if template_metadata["nixpkgs_revision"] != appliance_release["nixpkgs_revision"]:
            _fail("NixOS ISO and installed system must use the same nixpkgs pin")
    _validate_output(output, protected_inputs)
    sha256, _artifact_size = _inspect_artifact(artifact, "artifact")
    private_fd = _open_regular(private_key, "private key", private=True)
    try:
        private_identity = _private_key_identity(private_fd)
        public_der = _public_der(private_fd)
        _require_stable_private_key(private_fd, private_identity)
        if appliance_release is not None and appliance_release["schema"] == appliance_v3.SCHEMA:
            trusted_key = base64.b64encode(public_der[len(ED25519_PUBLIC_DER_PREFIX):]).decode("ascii")
            closure_manifest = system_closure.verify_archive(
                Path(arguments.appliance_package_snapshot), appliance_release, trusted_key,
                SimpleNamespace(**globals()),
            )
            _verify_nixos_source_identity(closure_manifest, workstation_netboot)
        message = _canonical_message(version, sha256, artifact_url)
        signature = _sign(private_fd, message)
        _require_stable_private_key(private_fd, private_identity)
        installer_template_signature = None
        if installer_iso_template is not None:
            installer_template_signature = _sign(
                private_fd,
                _installer_iso_template_message(installer_iso_template),
            )
            _require_stable_private_key(private_fd, private_identity)
        appliance_release_signature = None
        if appliance_release is not None:
            appliance_release_signature = _sign(
                private_fd,
                _appliance_release_message(appliance_release),
            )
            _require_stable_private_key(private_fd, private_identity)
        workstation_netboot_signature = None
        if workstation_netboot is not None:
            workstation_netboot_signature = _sign(
                private_fd,
                _workstation_netboot_message(workstation_netboot),
            )
            _require_stable_private_key(private_fd, private_identity)
            # Ed25519 is deterministic: the same key over the same published
            # descriptor reproduces its signature byte for byte.
            if (
                reused_workstation_signature is not None
                and workstation_netboot_signature != reused_workstation_signature
            ):
                _fail("the reused workstation runtime was not signed by this release key")
        usb_installer_image_signature = None
        if usb_installer_image is not None:
            usb_installer_image_signature = _sign(
                private_fd,
                _usb_installer_image_message(usb_installer_image),
            )
            _require_stable_private_key(private_fd, private_identity)
    finally:
        os.close(private_fd)
    _self_verify(public_der, signature, message)
    if installer_iso_template is not None and installer_template_signature is not None:
        _self_verify(
            public_der,
            installer_template_signature,
            _installer_iso_template_message(installer_iso_template),
        )
    if appliance_release is not None and appliance_release_signature is not None:
        _self_verify(
            public_der,
            appliance_release_signature,
            _appliance_release_message(appliance_release),
        )
    if workstation_netboot is not None and workstation_netboot_signature is not None:
        _self_verify(
            public_der,
            workstation_netboot_signature,
            _workstation_netboot_message(workstation_netboot),
        )
    if usb_installer_image is not None and usb_installer_image_signature is not None:
        _self_verify(
            public_der,
            usb_installer_image_signature,
            _usb_installer_image_message(usb_installer_image),
        )

    manifest = {
        "schema": SCHEMA,
        "version": version,
        "release_url": release_url,
        "notes_url": notes_url,
        "published_at": published_at,
        "artifact": {"url": artifact_url, "sha256": sha256},
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    if installer_iso_template is not None and installer_template_signature is not None:
        installer_iso_template["signature"] = base64.b64encode(
            installer_template_signature
        ).decode("ascii")
        template_key = ("installer_iso_template_v3" if installer_iso_template.get("package_delivery") == appliance_v3.DELIVERY
                        else "installer_iso_template_v2")
        manifest[template_key] = installer_iso_template
    if appliance_release is not None and appliance_release_signature is not None:
        appliance_release["signature"] = base64.b64encode(
            appliance_release_signature
        ).decode("ascii")
        manifest["appliance_release_v1"] = appliance_release
    if workstation_netboot is not None and workstation_netboot_signature is not None:
        workstation_netboot["signature"] = base64.b64encode(
            workstation_netboot_signature
        ).decode("ascii")
        manifest["workstation_netboot"] = workstation_netboot
    if usb_installer_image is not None and usb_installer_image_signature is not None:
        usb_installer_image["signature"] = base64.b64encode(
            usb_installer_image_signature
        ).decode("ascii")
        manifest[USB_INSTALLER_IMAGE_KEY] = usb_installer_image
    minimum = (appliance_release or {}).get(appliance_v3.MINIMUM_SOURCE_RELEASE)
    if minimum is not None:
        previous = getattr(arguments, "previous_manifest", None)
        if not previous:
            _fail(f"release/minimum-source-release names {minimum}: --previous-manifest must name "
                  "the newest published release, which the stepping stone comes from")
        manifest[STEPPING_STONE_KEY] = _stepping_stone_for(_load_manifest(Path(previous)), minimum)
    if appliance_release is not None and appliance_release.get("schema") == appliance_v3.SCHEMA:
        # The stepping stone's own signatures, by this release key (and that
        # a requirement does not go out without one).
        _version, _identities, signed_messages = _release_manifest_artifact_identities(manifest)
        _verify_signed_messages(public_der, signed_messages)
    elif STEPPING_STONE_KEY in manifest:
        _fail("only NixOS releases name a stepping stone")
    body = (json.dumps(manifest, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    _atomic_write(output, body)
    print(f"wrote signed Nest release manifest: {output}")


def _public_key_command(arguments: argparse.Namespace) -> None:
    private_fd = _open_regular(Path(arguments.private_key), "private key", private=True)
    try:
        private_identity = _private_key_identity(private_fd)
        public_der = _public_der(private_fd)
        _require_stable_private_key(private_fd, private_identity)
    finally:
        os.close(private_fd)
    raw_public_key = public_der[len(ED25519_PUBLIC_DER_PREFIX) :]
    if raw_public_key in _weak_public_keys():
        _fail("private key derives a weak Ed25519 public key")
    print(base64.b64encode(raw_public_key).decode("ascii"))


def _validate_public_key_command(arguments: argparse.Namespace) -> None:
    _trusted_public_key(arguments.trusted_public_key)
    print("validated canonical non-weak Ed25519 public key")


def _validate_manage_origin_command(arguments: argparse.Namespace) -> None:
    _validate_manage_origin(arguments.expected_manage_origin)
    print("validated canonical expected Management origin")


def _inspect_workstation_netboot_command(arguments: argparse.Namespace) -> None:
    inputs = _workstation_netboot_inputs(arguments)
    if inputs is None:
        _fail("workstation netboot inspection inputs are missing")
    descriptor, _protected = _inspect_workstation_netboot(inputs)
    print(
        "verified workstation netboot candidate: "
        f"runtime_version={descriptor['runtime_version']} "
        f"sha256={descriptor['sha256']}"
    )


def _require_exact_object_keys(
    value: object, expected: set[str], label: str
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != expected:
        _fail(f"{label} fields are not the exact expected set")
    return value


def _require_sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        _fail(f"{label} must be a lowercase SHA-256 digest")
    return value


def _require_positive_int(value: object, label: str, *, maximum: int) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value <= 0
        or value > maximum
    ):
        _fail(f"{label} must be a positive bounded integer")
    return value


def _canonical_json_body(value: object) -> bytes:
    try:
        return (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError):
        _fail("JSON value cannot be represented canonically")


def _validate_compatibility_vocabulary(value: object, label: str) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or len(value) > 64
        or any(
            not isinstance(entry, str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", entry)
            for entry in value
        )
        or len(set(value)) != len(value)
    ):
        _fail(f"{label} must be a non-empty bounded list of unique identifiers")
    return value


def _compatibility_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value):
        _fail(f"{label} must be a bounded lowercase identifier")
    return value


def _compatibility_scalar(value: object, label: str) -> object:
    if value is None:
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return _require_positive_int(value, label, maximum=2**31 - 1)
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > 128
        or any(
            character.isspace() or ord(character) < 32 or ord(character) == 127
            for character in value
        )
    ):
        _fail(f"{label} must be a bounded token, positive integer or null")
    if "://" in value or re.fullmatch(r"[0-9a-f]{40,}", value):
        _fail(f"{label} must declare capability, not a URL or digest")
    return value


def _validate_component_floors(value: object) -> None:
    # Nest does not interpret Manage's floors; it only requires a bounded,
    # declarative shape so no revision, URL or key material can hide in them.
    if not isinstance(value, dict) or not value or len(value) > 32:
        _fail("component compatibility floors must be a non-empty bounded object")
    for component, floors in value.items():
        _compatibility_identifier(component, "component compatibility floor component")
        if not isinstance(floors, dict) or not floors or len(floors) > 32:
            _fail(f"component compatibility floors for {component} are invalid")
        for name, floor in floors.items():
            _compatibility_identifier(name, f"{component} compatibility floor")
            if isinstance(floor, dict):
                if not floor or len(floor) > 32:
                    _fail(f"{component}.{name} compatibility floors are invalid")
                for key, nested in floor.items():
                    _compatibility_identifier(key, f"{component}.{name} compatibility floor")
                    _compatibility_scalar(nested, f"{component}.{name}.{key} floor")
            else:
                _compatibility_scalar(floor, f"{component}.{name} floor")


def _validate_signed_artifacts(value: object) -> None:
    if not isinstance(value, list) or not value or len(value) > 32:
        _fail("component compatibility signed artifacts must be a non-empty bounded list")
    components = []
    for entry in value:
        if not isinstance(entry, dict) or "component" not in entry or len(entry) > 8:
            _fail("component compatibility signed artifact entries are invalid")
        for key, field in entry.items():
            _compatibility_identifier(key, "signed artifact field")
            _compatibility_scalar(field, f"signed artifact {key}")
        components.append(
            _compatibility_identifier(entry["component"], "signed artifact component")
        )
    if len(set(components)) != len(components):
        _fail("component compatibility signed artifacts must be unique per component")


def _component_compatibility_v1(contract: dict[str, Any]) -> dict[str, Any]:
    """The v1 view of a v1 or v2 contract: the projection-equivalent fields."""
    view = {field: contract[field] for field in COMPONENT_COMPATIBILITY_V1_FIELDS}
    view["schema"] = COMPONENT_COMPATIBILITY_SCHEMA
    return view


def _validate_compatibility_contract(
    value: object, *, require_current_runtime_contract: bool = True
) -> dict[str, Any]:
    schema = value.get("schema") if isinstance(value, dict) else None
    if schema == COMPONENT_COMPATIBILITY_SCHEMA_V2:
        contract = _require_exact_object_keys(
            value, set(COMPONENT_COMPATIBILITY_V2_FIELDS), "component compatibility contract"
        )
        _validate_component_floors(contract["component_floors"])
        _validate_signed_artifacts(contract["signed_artifacts"])
        _validate_compatibility_contract(
            _component_compatibility_v1(contract),
            require_current_runtime_contract=require_current_runtime_contract,
        )
        return contract
    contract = _require_exact_object_keys(
        value,
        set(COMPONENT_COMPATIBILITY_V1_FIELDS),
        "component compatibility contract",
    )
    if contract["schema"] != COMPONENT_COMPATIBILITY_SCHEMA:
        _fail(
            "component compatibility contract schema must be "
            f"{COMPONENT_COMPATIBILITY_SCHEMA} or {COMPONENT_COMPATIBILITY_SCHEMA_V2}"
        )
    _require_positive_int(
        contract["protocol_version"],
        "component compatibility protocol version",
        maximum=2**31 - 1,
    )
    manage = _require_exact_object_keys(
        contract["manage"],
        {"minimum_nest_protocol", "maximum_nest_protocol"},
        "Tiaris compatibility range",
    )
    nest = _require_exact_object_keys(
        contract["nest"],
        {"minimum_manage_protocol", "maximum_manage_protocol"},
        "Nest compatibility range",
    )
    manage_minimum = _require_positive_int(
        manage["minimum_nest_protocol"],
        "Tiaris minimum Nest protocol",
        maximum=2**31 - 1,
    )
    manage_maximum = _require_positive_int(
        manage["maximum_nest_protocol"],
        "Tiaris maximum Nest protocol",
        maximum=2**31 - 1,
    )
    nest_minimum = _require_positive_int(
        nest["minimum_manage_protocol"],
        "Nest minimum Tiaris protocol",
        maximum=2**31 - 1,
    )
    nest_maximum = _require_positive_int(
        nest["maximum_manage_protocol"],
        "Nest maximum Tiaris protocol",
        maximum=2**31 - 1,
    )
    if manage_minimum > manage_maximum or nest_minimum > nest_maximum:
        _fail("component compatibility protocol range is inverted")

    runtime = _require_exact_object_keys(
        contract["workstation_runtime"],
        {
            "compatibility_epoch",
            "descriptor_schema",
            "manifest_schema",
            "architecture",
            "format",
            "required_nest_protocol",
            "import_states",
            "import_error_codes",
            "resolution_states",
            "resolution_error_codes",
            "report_receipt_states",
            "report_receipt_error_codes",
        },
        "workstation runtime compatibility contract",
    )
    _require_positive_int(
        runtime["compatibility_epoch"],
        "workstation runtime compatibility epoch",
        maximum=2**31 - 1,
    )
    _require_positive_int(
        runtime["required_nest_protocol"],
        "workstation runtime required Nest protocol",
        maximum=2**31 - 1,
    )
    if require_current_runtime_contract:
        expected_runtime_scalars = {
            "descriptor_schema": WORKSTATION_NETBOOT_SCHEMA,
            "manifest_schema": WORKSTATION_NETBOOT_MANIFEST_SCHEMA,
            "architecture": WORKSTATION_NETBOOT_ARCHITECTURE,
            "format": WORKSTATION_NETBOOT_FORMAT,
            "required_nest_protocol": WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL,
        }
        for field, expected in expected_runtime_scalars.items():
            if runtime[field] != expected:
                _fail(f"workstation runtime compatibility {field} is unsupported")
    else:
        for field in ("descriptor_schema", "manifest_schema", "architecture", "format"):
            value = runtime[field]
            if (
                not isinstance(value, str)
                or not value
                or len(value.encode("utf-8")) > 128
                or any(
                    character.isspace() or ord(character) < 32 or ord(character) == 127
                    for character in value
                )
            ):
                _fail(f"historical workstation runtime compatibility {field} is invalid")
    for field in (
        "import_states",
        "import_error_codes",
        "resolution_states",
        "resolution_error_codes",
        "report_receipt_states",
        "report_receipt_error_codes",
    ):
        _validate_compatibility_vocabulary(
            runtime[field], f"workstation runtime {field}"
        )
    return contract


def _runtime_compatibility_tuple(contract: dict[str, Any]) -> dict[str, object]:
    runtime = contract["workstation_runtime"]
    return {
        field: runtime[field]
        for field in (
            "compatibility_epoch",
            "descriptor_schema",
            "manifest_schema",
            "architecture",
            "format",
            "required_nest_protocol",
        )
    }


def _verify_component_compatibility_command(arguments: argparse.Namespace) -> None:
    nest_value, _ = _load_bounded_json(
        Path(arguments.nest_compatibility),
        "Nest component compatibility contract",
        maximum_bytes=1024 * 1024,
    )
    manage_value, _ = _load_bounded_json(
        Path(arguments.manage_compatibility),
        "Tiaris component compatibility contract",
        maximum_bytes=1024 * 1024,
    )
    nest = _validate_compatibility_contract(nest_value)
    manage = _validate_compatibility_contract(
        manage_value, require_current_runtime_contract=False
    )
    nest_protocol = nest["protocol_version"]
    manage_protocol = manage["protocol_version"]
    if not (
        manage["manage"]["minimum_nest_protocol"]
        <= nest_protocol
        <= manage["manage"]["maximum_nest_protocol"]
    ):
        _fail(f"Tiaris does not accept selected Nest protocol {nest_protocol}")
    if not (
        nest["nest"]["minimum_manage_protocol"]
        <= manage_protocol
        <= nest["nest"]["maximum_manage_protocol"]
    ):
        _fail(f"selected Nest does not accept Tiaris protocol {manage_protocol}")
    if _runtime_compatibility_tuple(nest) != _runtime_compatibility_tuple(manage):
        _fail("Nest and Tiaris workstation runtime compatibility tuples do not match")
    print(
        "verified semantic Nest/Tiaris compatibility: "
        f"nest_protocol={nest_protocol} manage_protocol={manage_protocol} "
        f"runtime_epoch={nest['workstation_runtime']['compatibility_epoch']}"
    )


def _release_manifest_artifact_identities(
    value: object,
    *,
    _depth: int = 0,
) -> tuple[str, dict[str, object], list[tuple[bytes, bytes]]]:
    if not isinstance(value, dict):
        _fail("release manifest must be a JSON object")
    template_key = "installer_iso_template_v3" if "installer_iso_template_v3" in value else "installer_iso_template_v2"
    nixos = template_key == "installer_iso_template_v3"
    required_fields = {
        "schema",
        "version",
        "release_url",
        "notes_url",
        "published_at",
        "artifact",
        "signature",
        template_key,
    }
    optional_fields = {"appliance_release_v1", "workstation_netboot"}
    if nixos:
        optional_fields.update({USB_INSTALLER_IMAGE_KEY, STEPPING_STONE_KEY})
    if not required_fields <= set(value) or not set(value) <= (
        required_fields | optional_fields
    ):
        _fail("release manifest fields are not the exact supported set")
    if value["schema"] != SCHEMA:
        _fail(f"release manifest schema must be {SCHEMA}")
    if not isinstance(value["version"], str):
        _fail("release manifest version must be a string")
    version = _validate_version(value["version"])
    if not isinstance(value["release_url"], str) or not isinstance(
        value["notes_url"], str
    ):
        _fail("release manifest URLs must be strings")
    _validate_url(value["release_url"], "release-url")
    _validate_url(value["notes_url"], "notes-url")
    if not isinstance(value["published_at"], str):
        _fail("release manifest published-at must be a string")
    _validate_published_at(value["published_at"])

    artifact = _require_exact_object_keys(
        value["artifact"], {"url", "sha256"}, "binary artifact"
    )
    if not isinstance(artifact["url"], str):
        _fail("artifact-url must be a string")
    artifact_url = _validate_url(artifact["url"], "artifact-url")
    if urlsplit(artifact_url).path.rsplit("/", 1)[-1] != "tiaris-nest-x86_64-linux":
        _fail("artifact-url filename does not bind the Nest binary")
    artifact_sha256 = _require_sha256(artifact["sha256"], "artifact.sha256")
    binary_signature = _canonical_base64(
        value["signature"], "binary signature", expected_bytes=64
    )
    signed_messages = [
        (
            binary_signature,
            _canonical_message(version, artifact_sha256, artifact_url),
        )
    ]

    template_fields = {
        "version",
        "architecture",
        "base_os",
        "base_os_version",
        "url",
        "size_bytes",
        "template_sha256",
        "personalization_offset",
        "personalization_size",
        "placeholder_sha256",
        "provisioning_public_keys",
        "manage_origin",
        "signature",
    }
    template_value = value[template_key]
    if isinstance(template_value, dict) and "package_delivery" in template_value:
        template_fields.add("package_delivery")
    if nixos and isinstance(template_value, dict) and (
        appliance_v3.TEMPLATE_ENVELOPE_VALIDITY in template_value
    ):
        template_fields.add(appliance_v3.TEMPLATE_ENVELOPE_VALIDITY)
    if nixos and isinstance(template_value, dict) and (
        appliance_v3.TEMPLATE_SETUP_CLAIM in template_value
    ):
        template_fields.add(appliance_v3.TEMPLATE_SETUP_CLAIM)
    template = _require_exact_object_keys(
        template_value, template_fields, "installer ISO template descriptor"
    )
    if (
        template["version"] != version
        or template["architecture"] != INSTALLER_ISO_ARCHITECTURE
        or template["base_os"] != ("nixos" if nixos else INSTALLER_ISO_TEMPLATE_BASE_OS)
        or (not nixos and template["base_os_version"] != INSTALLER_ISO_TEMPLATE_BASE_OS_VERSION)
        or template["personalization_size"]
        != INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE
    ):
        _fail("installer ISO template descriptor is incompatible")
    if nixos:
        appliance_v3.validate_template(template, version)
    if not isinstance(template["url"], str):
        _fail("installer ISO template URL must be a string")
    template_url = _validate_url(template["url"], "installer-iso-template-url")
    expected_template_name = (
        f"tiaris-nest-appliance-template-{version}-{INSTALLER_ISO_ARCHITECTURE}.iso"
    )
    if urlsplit(template_url).path.rsplit("/", 1)[-1] != expected_template_name:
        _fail("installer ISO template URL does not bind its release filename")
    template_size = _require_positive_int(
        template["size_bytes"],
        "installer ISO template size",
        maximum=INSTALLER_ISO_MAX_BYTES,
    )
    template_sha256 = _require_sha256(
        template["template_sha256"], "installer_iso_template_v2.template_sha256"
    )
    _require_sha256(
        template["placeholder_sha256"],
        "installer_iso_template_v2.placeholder_sha256",
    )
    if (
        not isinstance(template["personalization_offset"], int)
        or isinstance(template["personalization_offset"], bool)
        or template["personalization_offset"] < 0
        or template["personalization_offset"]
        + INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE
        > template_size
    ):
        _fail("installer ISO template personalization offset is invalid")
    keys = template["provisioning_public_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8:
        _fail("installer ISO template provisioning keys are invalid")
    if (
        any(not isinstance(entry, str) for entry in keys)
        or len(set(keys)) != len(keys)
        or keys != sorted(keys)
    ):
        _fail("installer ISO template provisioning keys are invalid")
    for key in keys:
        _trusted_public_key(key, "installer ISO template provisioning public key")
    manage_origin = _validate_manage_origin(
        template["manage_origin"], "installer_iso_template_v2.manage_origin"
    )
    package_delivery = template.get("package_delivery")
    if package_delivery not in (
        None,
        INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY,
        appliance_v3.DELIVERY,
    ):
        _fail("installer ISO template package delivery is invalid")
    if (package_delivery == appliance_v3.DELIVERY) != nixos:
        _fail("ISO template generation and delivery contract disagree")
    template_unsigned = dict(template)
    template_signature = _canonical_base64(
        template_unsigned.pop("signature"),
        "installer ISO template signature",
        expected_bytes=64,
    )
    signed_messages.append(
        (template_signature, _installer_iso_template_message(template_unsigned))
    )

    appliance_identity: dict[str, object] | None = None
    if "appliance_release_v1" in value:
        appliance_value = value["appliance_release_v1"]
        if nixos:
            appliance = appliance_v3.validate_descriptor(appliance_value, version)
            if appliance["release_notes"] != value["notes_url"] or appliance["base_os_version"] != template["base_os_version"]:
                _fail("NixOS closure identity differs from its release or ISO")
            signed_messages.append((
                _canonical_base64(appliance["signature"], "NixOS release signature", expected_bytes=64),
                appliance_v3.descriptor_message(appliance),
            ))
            appliance_identity = {**appliance["system_closure"], "minimum_state_schema": 3}
        else:
            appliance_fields = {
                "schema",
                "release_id",
                "ubuntu_snapshot_id",
                "tiaris_repository_snapshot",
                "required_package_versions",
                "expected_kernel",
                "minimum_protocol",
                "minimum_state_schema",
                "rollback_compatible",
                "release_notes",
                "signature",
            }
            if isinstance(appliance_value, dict) and "source_revision" in appliance_value:
                appliance_fields.add("source_revision")
            appliance = _require_exact_object_keys(
                appliance_value,
                appliance_fields,
                "appliance release descriptor",
            )
            source_revision = appliance.get("source_revision")
            if (
                (
                    appliance["schema"] == APPLIANCE_RELEASE_SCHEMA_V1
                    and source_revision is not None
                )
                or (
                    appliance["schema"] == APPLIANCE_RELEASE_SCHEMA_V2
                    and (
                        not isinstance(source_revision, str)
                        or _validate_revision(
                            source_revision, "appliance source revision"
                        )
                        != source_revision
                    )
                )
                or appliance["schema"]
                not in {APPLIANCE_RELEASE_SCHEMA_V1, APPLIANCE_RELEASE_SCHEMA_V2}
                or appliance["release_id"] != version
                or appliance["minimum_protocol"] != WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL
                or appliance["minimum_state_schema"] != 2
                or appliance["rollback_compatible"] is not True
            ):
                _fail("appliance release descriptor is incompatible")
            snapshot = _require_exact_object_keys(
                appliance["tiaris_repository_snapshot"],
                {"url", "sha256", "size_bytes"},
                "appliance repository snapshot",
            )
            if not isinstance(snapshot["url"], str):
                _fail("appliance package snapshot URL must be a string")
            snapshot_url = _validate_url(
                snapshot["url"], "appliance-package-snapshot-url"
            )
            expected_snapshot_name = (
                f"tiaris-nest-appliance-packages-{version}-x86_64-linux.tar.zst"
            )
            if urlsplit(snapshot_url).path.rsplit("/", 1)[-1] != expected_snapshot_name:
                _fail("appliance package snapshot URL does not bind its release filename")
            snapshot_sha256 = _require_sha256(
                snapshot["sha256"], "appliance package snapshot SHA-256"
            )
            snapshot_size = _require_positive_int(
                snapshot["size_bytes"],
                "appliance package snapshot size",
                maximum=APPLIANCE_PACKAGE_SNAPSHOT_MAX_BYTES,
            )
            appliance_unsigned = dict(appliance)
            appliance_signature = _canonical_base64(
                appliance_unsigned.pop("signature"),
                "appliance release signature",
                expected_bytes=64,
            )
            signed_messages.append(
                (appliance_signature, _appliance_release_message(appliance_unsigned))
            )
            appliance_identity = {
                "url": snapshot_url,
                "sha256": snapshot_sha256,
                "size_bytes": snapshot_size,
                "minimum_state_schema": appliance["minimum_state_schema"],
            }
    if (
        package_delivery in (INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY, appliance_v3.DELIVERY)
        and appliance_identity is None
    ):
        _fail("network installer ISO template is missing its appliance release")

    workstation_identity: dict[str, object] | None = None
    if "workstation_netboot" in value:
        workstation_value = value["workstation_netboot"]
        workstation_fields = {
            "schema",
            "runtime_version",
            "manage_source_revision",
            "nixpkgs_revision",
            "architecture",
            "format",
            "required_nest_protocol",
            "url",
            "sha256",
            "size_bytes",
            "manifest_sha256",
            "components",
            "signature",
        }
        if isinstance(workstation_value, dict) and (
            "manage_source_sha256" in workstation_value
            or "manage_source_size_bytes" in workstation_value
        ):
            workstation_fields.update(
                {"manage_source_sha256", "manage_source_size_bytes"}
            )
        workstation = _require_exact_object_keys(
            workstation_value,
            workstation_fields,
            "workstation netboot descriptor",
        )
        if (
            workstation["schema"] != WORKSTATION_NETBOOT_SCHEMA
            or workstation["architecture"] != WORKSTATION_NETBOOT_ARCHITECTURE
            or workstation["format"] != WORKSTATION_NETBOOT_FORMAT
            or workstation["required_nest_protocol"]
            != WORKSTATION_NETBOOT_REQUIRED_NEST_PROTOCOL
            or not isinstance(workstation["runtime_version"], str)
            or not isinstance(workstation["manage_source_revision"], str)
            or not isinstance(workstation["nixpkgs_revision"], str)
        ):
            _fail("workstation netboot descriptor is incompatible")
        runtime_version = _validate_version(workstation["runtime_version"])
        manage_revision = _validate_revision(
            workstation["manage_source_revision"],
            "workstation netboot Tiaris revision",
        )
        _validate_revision(
            workstation["nixpkgs_revision"],
            "workstation netboot nixpkgs revision",
        )
        if "manage_source_sha256" in workstation:
            _require_sha256(
                workstation["manage_source_sha256"],
                "workstation netboot Tiaris source SHA-256",
            )
            _require_positive_int(
                workstation["manage_source_size_bytes"],
                "workstation netboot Tiaris source size",
                maximum=MANAGE_SOURCE_ARCHIVE_MAX_BYTES,
            )
        if not isinstance(workstation["url"], str):
            _fail("workstation netboot URL must be a string")
        workstation_url = _validate_url(
            workstation["url"], "workstation-netboot-url"
        )
        expected_workstation_name = (
            f"tiaris-workstation-netboot-{runtime_version}-{manage_revision[:12]}-"
            f"{WORKSTATION_NETBOOT_ARCHITECTURE}.tar.zst"
        )
        if (
            urlsplit(workstation_url).path.rsplit("/", 1)[-1]
            != expected_workstation_name
        ):
            _fail("workstation netboot URL does not bind its release filename")
        _require_sha256(workstation["sha256"], "workstation netboot SHA-256")
        _require_sha256(
            workstation["manifest_sha256"],
            "workstation netboot manifest SHA-256",
        )
        _require_positive_int(
            workstation["size_bytes"],
            "workstation netboot size",
            maximum=WORKSTATION_NETBOOT_MAX_BYTES,
        )
        components = _require_exact_object_keys(
            workstation["components"],
            set(WORKSTATION_NETBOOT_COMPONENTS),
            "workstation netboot components",
        )
        for name in WORKSTATION_NETBOOT_COMPONENTS:
            component = _require_exact_object_keys(
                components[name],
                {"sha256", "size_bytes"},
                f"workstation netboot component {name}",
            )
            _require_sha256(component["sha256"], f"workstation component {name}")
            _require_positive_int(
                component["size_bytes"],
                f"workstation component {name} size",
                maximum=WORKSTATION_NETBOOT_MAX_BYTES,
            )
        workstation_unsigned = dict(workstation)
        workstation_signature = _canonical_base64(
            workstation_unsigned.pop("signature"),
            "workstation netboot signature",
            expected_bytes=64,
        )
        signed_messages.append(
            (
                workstation_signature,
                _workstation_netboot_message(workstation_unsigned),
            )
        )
        workstation_identity = workstation_unsigned

    if nixos:
        if appliance_identity is None or workstation_identity is None:
            _fail("NixOS releases require the complete appliance and workstation artifact set")
        for field in ("nixpkgs_revision", "manage_source_revision"):
            if appliance[field] != workstation_identity[field]:
                _fail("NixOS appliance and workstation runtime source pins disagree")
        # The stick is signed in the manifest, which the compatibility asset
        # binds by SHA-256; the asset's own artifact set stays as it was.
        if USB_INSTALLER_IMAGE_KEY in value:
            stick, stick_signature = _validate_usb_installer_image(
                value[USB_INSTALLER_IMAGE_KEY], version, appliance["manage_source_revision"]
            )
            signed_messages.append(
                (stick_signature, _usb_installer_image_message(stick))
            )
        signed_messages.extend(
            _stepping_stone_messages(value, version, appliance, manage_origin, _depth)
        )
    identities: dict[str, object] = {
        "nest_binary": {"url": artifact_url, "sha256": artifact_sha256},
        "appliance_iso_template": {
            "url": template_url,
            "sha256": template_sha256,
            "size_bytes": template_size,
            "manage_origin": manage_origin,
        },
        "appliance_package_snapshot": appliance_identity,
        "workstation_runtime": workstation_identity,
    }
    return version, identities, signed_messages


def _stepping_stone_messages(
    value: dict[str, Any],
    version: str,
    appliance: dict[str, Any],
    manage_origin: object,
    depth: int,
) -> list[tuple[bytes, bytes]]:
    """The signatures of the release a NixOS manifest names as its stepping
    stone: the release Manage offers first to a Nest older than the signed
    `minimum_source_release`. A requirement needs one; the stone is an earlier
    published release of the same deployment that meets it."""
    minimum = appliance.get(appliance_v3.MINIMUM_SOURCE_RELEASE)
    if STEPPING_STONE_KEY not in value:
        if minimum is not None:
            _fail(f"Nest release {version} requires release {minimum} but names no stepping stone")
        return []
    if minimum is None:
        _fail("a stepping stone needs the release's minimum source release")
    if depth + 1 >= STEPPING_STONE_MAX_DEPTH:
        _fail("stepping stones are nested too deeply")
    stone_version, stone, messages = _release_manifest_artifact_identities(
        value[STEPPING_STONE_KEY], _depth=depth + 1
    )
    if _compare_semver(stone_version, version) >= 0:
        _fail(f"stepping stone {stone_version} is not older than Nest release {version}")
    if not appliance_v3.meets_minimum_source(appliance, stone_version):
        _fail(f"stepping stone {stone_version} is older than the required release {minimum}")
    template = stone["appliance_iso_template"]
    if (stone["appliance_package_snapshot"] is None or not isinstance(template, dict)
            or template.get("manage_origin") != manage_origin):
        _fail(f"stepping stone {stone_version} is not a NixOS release of the same Management origin")
    return messages


def _stepping_stone_for(previous: dict[str, Any], minimum: str) -> dict[str, Any]:
    """The newest release a Nest older than `minimum` may install, starting
    from the newest published one: that release, or, while it carries the same
    requirement (or a later one), the stepping stone it names. It must itself
    be `minimum` or later."""
    stone: object = previous
    for _ in range(STEPPING_STONE_MAX_DEPTH):
        if not isinstance(stone, dict) or not isinstance(stone.get("version"), str):
            break
        appliance = stone.get("appliance_release_v1")
        requires = appliance.get(appliance_v3.MINIMUM_SOURCE_RELEASE) if isinstance(appliance, dict) else None
        if requires is not None and _compare_semver(requires, minimum) >= 0:
            stone = stone.get(STEPPING_STONE_KEY)
            continue
        if _compare_semver(stone["version"].partition("-")[0], minimum) < 0:
            _fail(f"the newest published release {stone['version']} is older than the required release "
                  f"{minimum}: publish {minimum} first")
        return stone
    _fail(f"no published release meets the required release {minimum}")


def _release_compatibility_unsigned_payload(
    manifest: dict[str, Any],
    manifest_body: bytes,
    manifest_url_value: object,
    compatibility: dict[str, Any],
    public_key_value: object,
) -> tuple[dict[str, object], list[tuple[bytes, bytes]]]:
    if not isinstance(manifest_url_value, str):
        _fail("release-manifest-url must be a string")
    manifest_url = _validate_url(manifest_url_value, "release-manifest-url")
    if urlsplit(manifest_url).path.rsplit("/", 1)[-1] != RELEASE_MANIFEST_FILENAME:
        _fail(f"release-manifest-url path must end in /{RELEASE_MANIFEST_FILENAME}")
    public_key = base64.b64encode(
        _trusted_public_key(public_key_value, "release compatibility public key")
    ).decode("ascii")
    contract = _validate_compatibility_contract(compatibility)
    version, artifacts, signed_messages = _release_manifest_artifact_identities(
        manifest
    )
    runtime = artifacts["workstation_runtime"]
    if runtime is not None:
        assert isinstance(runtime, dict)
        runtime_contract = contract["workstation_runtime"]
        assert isinstance(runtime_contract, dict)
        expected_runtime_contract = {
            "descriptor_schema": runtime["schema"],
            "architecture": runtime["architecture"],
            "format": runtime["format"],
            "required_nest_protocol": runtime["required_nest_protocol"],
        }
        for field, expected in expected_runtime_contract.items():
            if runtime_contract[field] != expected:
                _fail(
                    f"release workstation runtime does not match compatibility {field}"
                )
    compatibility_body = _canonical_json_body(contract)
    return (
        {
            "schema": RELEASE_COMPATIBILITY_SCHEMA,
            "nest_release_version": version,
            "release_manifest": {
                "url": manifest_url,
                "sha256": hashlib.sha256(manifest_body).hexdigest(),
            },
            "compatibility": contract,
            "compatibility_sha256": hashlib.sha256(compatibility_body).hexdigest(),
            "artifacts": artifacts,
            "public_key": public_key,
        },
        signed_messages,
    )


def _release_compatibility_message(payload: dict[str, object]) -> bytes:
    return (
        RELEASE_COMPATIBILITY_SIGNATURE_DOMAIN.encode("ascii")
        + b"\n"
        + _canonical_json_body(payload)
    )


def _verified_release_compatibility_payload(
    asset: object,
    asset_body: bytes,
    trusted_public_key_value: object,
    *,
    require_current_runtime_contract: bool = True,
    require_current_installer_origin: bool = True,
) -> dict[str, Any]:
    if asset_body != _canonical_json_body(asset):
        _fail("release compatibility asset must be canonical compact sorted JSON")
    expected_asset_fields = {
        "schema",
        "nest_release_version",
        "release_manifest",
        "compatibility",
        "compatibility_sha256",
        "artifacts",
        "public_key",
        "signature",
    }
    asset = _require_exact_object_keys(
        asset, expected_asset_fields, "release compatibility asset"
    )
    if asset["schema"] != RELEASE_COMPATIBILITY_SCHEMA:
        _fail(
            f"release compatibility asset schema must be {RELEASE_COMPATIBILITY_SCHEMA}"
        )
    if not isinstance(asset["nest_release_version"], str):
        _fail("release compatibility Nest version must be a string")
    _validate_version(asset["nest_release_version"])
    release_manifest = _require_exact_object_keys(
        asset["release_manifest"],
        {"url", "sha256"},
        "referenced release manifest",
    )
    if not isinstance(release_manifest["url"], str):
        _fail("referenced release manifest URL must be a string")
    manifest_url = _validate_url(
        release_manifest["url"], "release compatibility manifest URL"
    )
    if urlsplit(manifest_url).path.rsplit("/", 1)[-1] != RELEASE_MANIFEST_FILENAME:
        _fail(
            f"release compatibility manifest URL must end in /{RELEASE_MANIFEST_FILENAME}"
        )
    _require_sha256(
        release_manifest["sha256"], "referenced release manifest SHA-256"
    )
    artifacts = _require_exact_object_keys(
        asset["artifacts"],
        {
            "nest_binary",
            "appliance_iso_template",
            "appliance_package_snapshot",
            "workstation_runtime",
        },
        "release compatibility artifacts",
    )
    template_identity_value = artifacts["appliance_iso_template"]
    if not isinstance(template_identity_value, dict):
        _fail("release compatibility installer ISO template identity is invalid")
    template_identity_fields = {"url", "sha256", "size_bytes"}
    if "manage_origin" in template_identity_value:
        template_identity_fields.add("manage_origin")
    elif require_current_installer_origin:
        _fail("current release compatibility installer ISO template requires manage_origin")
    template_identity = _require_exact_object_keys(
        template_identity_value,
        template_identity_fields,
        "release compatibility installer ISO template identity",
    )
    if not isinstance(template_identity["url"], str):
        _fail("release compatibility installer ISO template URL must be a string")
    _validate_url(
        template_identity["url"],
        "release compatibility installer ISO template URL",
    )
    _require_sha256(
        template_identity["sha256"],
        "release compatibility installer ISO template SHA-256",
    )
    _require_positive_int(
        template_identity["size_bytes"],
        "release compatibility installer ISO template size",
        maximum=INSTALLER_ISO_MAX_BYTES,
    )
    if "manage_origin" in template_identity:
        _validate_manage_origin(
            template_identity["manage_origin"],
            "release compatibility installer ISO template manage origin",
        )
    contract = _validate_compatibility_contract(
        asset["compatibility"],
        require_current_runtime_contract=require_current_runtime_contract,
    )
    compatibility_sha256 = _require_sha256(
        asset["compatibility_sha256"],
        "release compatibility contract SHA-256",
    )
    if compatibility_sha256 != hashlib.sha256(
        _canonical_json_body(contract)
    ).hexdigest():
        _fail("release compatibility contract SHA-256 does not match its contract")
    signature = _canonical_base64(
        asset["signature"], "release compatibility signature", expected_bytes=64
    )
    embedded_public_key = _trusted_public_key(
        asset["public_key"], "release compatibility public key"
    )
    trusted_public_key = _trusted_public_key(trusted_public_key_value)
    if embedded_public_key != trusted_public_key:
        _fail("release compatibility public key does not match the trusted public key")
    payload = dict(asset)
    payload.pop("signature")
    _self_verify(
        ED25519_PUBLIC_DER_PREFIX + trusted_public_key,
        signature,
        _release_compatibility_message(payload),
    )
    return payload


def _enforce_runtime_identity_transition(
    previous_asset_path: Path,
    current_payload: dict[str, object],
    trusted_public_key: str,
) -> None:
    previous_asset, previous_body = _load_bounded_json(
        previous_asset_path,
        "previous release compatibility asset",
        maximum_bytes=1024 * 1024,
    )
    previous_payload = _verified_release_compatibility_payload(
        previous_asset,
        previous_body,
        trusted_public_key,
        require_current_runtime_contract=False,
        require_current_installer_origin=False,
    )
    previous_epoch = previous_payload["compatibility"]["workstation_runtime"][
        "compatibility_epoch"
    ]
    current_epoch = current_payload["compatibility"]["workstation_runtime"][
        "compatibility_epoch"
    ]
    previous_runtime = previous_payload["artifacts"]["workstation_runtime"]
    current_runtime = current_payload["artifacts"]["workstation_runtime"]
    if current_epoch < previous_epoch:
        _fail("workstation runtime compatibility epoch must not decrease")
    if previous_runtime is None:
        if previous_epoch != current_epoch and not isinstance(current_runtime, dict):
            _fail(
                "a workstation runtime artifact is required when its compatibility "
                "epoch changes"
            )
        return
    if not isinstance(previous_runtime, dict):
        _fail("previous workstation runtime artifact identity is invalid")
    if not isinstance(current_runtime, dict):
        _fail(
            "a published workstation runtime artifact must not be removed from "
            "a successor release"
        )
    previous_version_value = previous_runtime.get("runtime_version")
    current_version_value = current_runtime.get("runtime_version")
    if not isinstance(previous_version_value, str):
        _fail("previous workstation runtime version is invalid")
    if not isinstance(current_version_value, str):
        _fail("current workstation runtime version is invalid")
    previous_version = _validate_version(previous_version_value)
    current_version = _validate_version(current_version_value)
    version_order = _compare_semver(current_version, previous_version)
    if version_order < 0:
        _fail(
            "current workstation runtime version must not be older than the latest "
            "published predecessor"
        )
    if version_order == 0 and (
        current_version != previous_version
        or _canonical_json_body(current_runtime)
        != _canonical_json_body(previous_runtime)
    ):
        changed = sorted(
            field
            for field in set(previous_runtime) | set(current_runtime)
            if previous_runtime.get(field) != current_runtime.get(field)
        )
        _fail(
            "workstation runtime descriptor identity changed at equal SemVer "
            f"precedence (changed: {', '.join(changed) or 'runtime_version'}); "
            "bump the workstation runtime version, or reuse the published "
            "descriptor with manifest --reuse-workstation-netboot"
        )
    previous_sha256 = _require_sha256(
        previous_runtime.get("sha256"),
        "previous workstation runtime SHA-256",
    )
    current_sha256 = _require_sha256(
        current_runtime.get("sha256"),
        "current workstation runtime SHA-256",
    )
    if version_order > 0 and previous_sha256 == current_sha256:
        _fail(
            "workstation runtime bundle SHA-256 must change when its runtime "
            "version advances"
        )
    if previous_epoch != current_epoch and previous_sha256 == current_sha256:
        _fail(
            "workstation runtime bundle SHA-256 must change when its compatibility "
            "epoch changes"
        )


def _enforce_appliance_state_schema_transition(
    previous_payload: dict[str, object], current_payload: dict[str, object]
) -> None:
    previous = previous_payload["artifacts"]["appliance_package_snapshot"]
    current = current_payload["artifacts"]["appliance_package_snapshot"]
    if previous is None:
        return
    if current is None:
        _fail(
            "a published appliance package snapshot must not be removed from "
            "a successor release"
        )
    if not isinstance(previous, dict) or not isinstance(current, dict):
        _fail("appliance package snapshot identity is invalid")
    # Compatibility assets published before state schema v2 did not project
    # the field; their signed appliance descriptors were fixed at schema 1.
    previous_schema = previous.get("minimum_state_schema", 1)
    current_schema = current.get("minimum_state_schema")
    if (
        not isinstance(previous_schema, int)
        or isinstance(previous_schema, bool)
        or not isinstance(current_schema, int)
        or isinstance(current_schema, bool)
        or current_schema < previous_schema
    ):
        _fail("appliance minimum state schema must not decrease")


def _enforce_installer_manage_origin_transition(
    previous_payload: dict[str, object],
    current_payload: dict[str, object],
    previous_body: bytes | None = None,
    transition_path: str | os.PathLike[str] | None = None,
) -> None:
    previous_template = previous_payload["artifacts"]["appliance_iso_template"]
    current_template = current_payload["artifacts"]["appliance_iso_template"]
    if not isinstance(previous_template, dict) or not isinstance(current_template, dict):
        _fail("installer ISO template identity is invalid")
    previous_origin = previous_template.get("manage_origin")
    if previous_origin is None:
        # A signed predecessor from before the origin contract may establish
        # the lineage exactly once. Current parsing already requires the field.
        return
    current_origin = current_template.get("manage_origin")
    if previous_origin == current_origin:
        return
    if (
        previous_origin == production_origins.FORMER_PRODUCTION_MANAGE_ORIGIN
        and current_origin == production_origins.PRODUCTION_MANAGE_ORIGIN
        and transition_path is not None
        and previous_body is not None
    ):
        record = _production_origin_transition(Path(transition_path))
        if _production_origin_transition_binds(record, previous_payload, previous_body):
            print(
                "admitted the one-time production Management origin change "
                f"{previous_origin} -> {current_origin} after "
                f"{previous_payload['nest_release_version']} "
                f"({Path(transition_path).name}); the successor is reinstall-only"
            )
            return
        _fail(
            "the production Management origin change is authorized only after its "
            "exact recorded predecessor"
        )
    _fail("installer Management origin must not change within a release lineage")


def _production_origin_transition(path: Path) -> dict[str, object]:
    """The committed, reviewed record of the one production origin change.

    The pair of origins is fixed in code: the record cannot authorize any other
    change, nor the change back. It names the exact last former-origin release,
    so the change is admitted only directly after that publication.
    """
    record, body = _load_bounded_json(
        path, "production origin transition", maximum_bytes=64 * 1024
    )
    predecessor = record.get("predecessor")
    if (
        body != _canonical_json_body(record)
        or set(record) != PRODUCTION_ORIGIN_TRANSITION_FIELDS
        or record["schema"] != PRODUCTION_ORIGIN_TRANSITION_SCHEMA
        or record["operation"] != "reinstall-only"
        or record["from_manage_origin"] != production_origins.FORMER_PRODUCTION_MANAGE_ORIGIN
        or record["to_manage_origin"] != production_origins.PRODUCTION_MANAGE_ORIGIN
        or not isinstance(record["repository"], str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", record["repository"])
        or not isinstance(predecessor, dict)
        or set(predecessor) != PRODUCTION_ORIGIN_TRANSITION_PREDECESSOR_FIELDS
        or not all(isinstance(value, str) for value in predecessor.values())
        or not all(
            isinstance(record[field], str) and record[field]
            for field in ("authorized_by", "authorized_on", "reason")
        )
    ):
        _fail("production origin transition record is invalid")
    _validate_version(predecessor["nest_release_version"])
    if predecessor["tag_name"] != "v" + predecessor["nest_release_version"]:
        _fail("production origin transition record is invalid")
    _require_sha256(predecessor["compatibility_sha256"], "transition predecessor compatibility")
    _require_sha256(predecessor["manifest_sha256"], "transition predecessor manifest")
    return record


def _production_origin_transition_binds(
    record: dict[str, object], previous_payload: dict[str, object], previous_body: bytes
) -> bool:
    predecessor = record["predecessor"]
    manifest = previous_payload.get("release_manifest")
    expected_url = (
        f"https://github.com/{record['repository']}/releases/download/"
        f"{predecessor['tag_name']}/tiaris-nest-release.json"
    )
    return (
        isinstance(manifest, dict)
        and previous_payload.get("nest_release_version") == predecessor["nest_release_version"]
        and hashlib.sha256(previous_body).hexdigest() == predecessor["compatibility_sha256"]
        and manifest.get("sha256") == predecessor["manifest_sha256"]
        and github_repositories.same_url(manifest.get("url"), expected_url)
    )


def _require_production_manage_origin_command(arguments: argparse.Namespace) -> None:
    origin = _validate_manage_origin(arguments.manage_origin)
    if not production_origins.is_production(origin):
        _fail(
            "a production Nest release must be built for "
            + " or ".join(production_origins.PRODUCTION_MANAGE_ORIGINS)
        )
    print(f"production Management origin: {origin}")


def _verify_signed_messages(
    public_der: bytes, signed_messages: Sequence[tuple[bytes, bytes]]
) -> None:
    for signature, message in signed_messages:
        _self_verify(public_der, signature, message)


def _authorized_previous_key(path, current_key, current_version, authorization_path):
    """A current signature may authorize exactly one historical predecessor.

    This does not authorize its recovery URL, any other old-key artifact, or an
    Ubuntu update. Ancestry is separate from NixOS lifecycle qualification.
    """
    previous, body = _load_bounded_json(path, "previous compatibility", maximum_bytes=1024 * 1024)
    if previous.get("public_key") == current_key:
        return current_key
    if authorization_path is None:
        _fail("historical predecessor authority requires an explicit signed authorization")
    authorization, auth_body = _load_bounded_json(Path(authorization_path), "historical authorization", maximum_bytes=1024 * 1024)
    if (authorization.get("schema") != "tiaris.nest.recovery-adoption.v1"
            or authorization.get("public_key") != current_key
            or authorization.get("successor_version") != current_version
            or auth_body != _canonical_json_body(authorization)):
        _fail("historical predecessor authorization does not bind this successor")
    signature = _canonical_base64(authorization.get("signature"), "historical authorization signature", expected_bytes=64)
    payload = {k: v for k, v in authorization.items() if k != "signature"}
    _self_verify(ED25519_PUBLIC_DER_PREFIX + _trusted_public_key(current_key), signature,
                 b"TIARIS-NEST-RECOVERY-ADOPTION-V1\n" + _canonical_json_body(payload))
    published = authorization.get("published", {})
    expected_url = (f"https://github.com/{authorization.get('repository')}/releases/download/"
                    f"{published.get('tag_name')}/tiaris-nest-release.json")
    if (published.get("public_key") != previous.get("public_key")
            or published.get("compatibility_sha256") != hashlib.sha256(body).hexdigest()
            or published.get("manifest_sha256") != previous.get("release_manifest", {}).get("sha256")
            or not github_repositories.same_url(previous.get("release_manifest", {}).get("url"), expected_url)):
        _fail("historical predecessor differs from its exact authorization")
    return published["public_key"]


def _release_compatibility_command(arguments: argparse.Namespace) -> None:
    manifest_path = Path(arguments.manifest)
    compatibility_path = Path(arguments.compatibility)
    private_key_path = Path(arguments.private_key)
    output = Path(arguments.output)
    previous_compatibility_path = (
        Path(arguments.previous_compatibility)
        if arguments.previous_compatibility
        else None
    )
    manifest, manifest_body = _load_bounded_json(
        manifest_path, "release manifest", maximum_bytes=512 * 1024
    )
    compatibility, _compatibility_source_body = _load_bounded_json(
        compatibility_path,
        "component compatibility contract",
        maximum_bytes=512 * 1024,
    )
    protected_inputs = [
        (manifest_path, "release manifest"),
        (compatibility_path, "component compatibility contract"),
        (private_key_path, "private key"),
    ]
    if previous_compatibility_path is not None:
        protected_inputs.append(
            (previous_compatibility_path, "previous release compatibility asset")
        )
    _validate_output(output, protected_inputs)
    private_fd = _open_regular(private_key_path, "private key", private=True)
    try:
        private_identity = _private_key_identity(private_fd)
        public_der = _public_der(private_fd)
        _require_stable_private_key(private_fd, private_identity)
        raw_public_key = public_der[len(ED25519_PUBLIC_DER_PREFIX) :]
        public_key = base64.b64encode(raw_public_key).decode("ascii")
        payload, manifest_signed_messages = _release_compatibility_unsigned_payload(
            manifest,
            manifest_body,
            arguments.manifest_url,
            compatibility,
            public_key,
        )
        _verify_signed_messages(public_der, manifest_signed_messages)
        if previous_compatibility_path is not None:
            previous_key = _authorized_previous_key(previous_compatibility_path, public_key,
                payload["nest_release_version"], getattr(arguments, "historical_authorization", None))
            _enforce_runtime_identity_transition(
                previous_compatibility_path,
                payload,
                previous_key,
            )
            previous_asset, previous_body = _load_bounded_json(
                previous_compatibility_path,
                "previous release compatibility asset",
                maximum_bytes=1024 * 1024,
            )
            previous_payload = _verified_release_compatibility_payload(
                previous_asset,
                previous_body,
                previous_key,
                require_current_runtime_contract=False,
                require_current_installer_origin=False,
            )
            _enforce_appliance_state_schema_transition(previous_payload, payload)
            _enforce_installer_manage_origin_transition(
                previous_payload, payload, previous_body,
                getattr(arguments, "production_origin_transition", None))
        message = _release_compatibility_message(payload)
        signature = _sign(private_fd, message)
        _require_stable_private_key(private_fd, private_identity)
    finally:
        os.close(private_fd)
    _self_verify(public_der, signature, message)
    asset = {**payload, "signature": base64.b64encode(signature).decode("ascii")}
    _atomic_write(output, _canonical_json_body(asset))
    print(f"wrote signed Nest release compatibility asset: {output}")


def _verify_release_compatibility_command(arguments: argparse.Namespace) -> None:
    asset_path = Path(arguments.asset)
    manifest_path = Path(arguments.manifest)
    compatibility_path = Path(arguments.compatibility)
    asset, asset_body = _load_bounded_json(
        asset_path, "release compatibility asset", maximum_bytes=1024 * 1024
    )
    actual_payload = _verified_release_compatibility_payload(
        asset, asset_body, arguments.trusted_public_key
    )

    manifest, manifest_body = _load_bounded_json(
        manifest_path, "release manifest", maximum_bytes=512 * 1024
    )
    compatibility, _compatibility_source_body = _load_bounded_json(
        compatibility_path,
        "component compatibility contract",
        maximum_bytes=512 * 1024,
    )
    # A release keeps the manifest URL it was signed with. After a repository
    # rename the caller derives the new name; the same repository's signed URL
    # still matches, an unrelated repository does not.
    manifest_url = arguments.manifest_url
    signed_manifest_url = actual_payload["release_manifest"]["url"]
    if github_repositories.same_url(manifest_url, signed_manifest_url):
        manifest_url = signed_manifest_url
    expected_payload, manifest_signed_messages = _release_compatibility_unsigned_payload(
        manifest,
        manifest_body,
        manifest_url,
        compatibility,
        arguments.trusted_public_key,
    )
    if actual_payload != expected_payload:
        _fail(
            "release compatibility asset does not exactly match its manifest and contract"
        )
    public_der = ED25519_PUBLIC_DER_PREFIX + _trusted_public_key(
        arguments.trusted_public_key
    )
    _verify_signed_messages(public_der, manifest_signed_messages)
    print(
        "verified signed Nest release compatibility asset: "
        f"version={actual_payload['nest_release_version']} "
        f"manifest_sha256={actual_payload['release_manifest']['sha256']} "
        f"compatibility_sha256={actual_payload['compatibility_sha256']}"
    )


def _verify_release_successor_command(arguments: argparse.Namespace) -> None:
    current_path = Path(arguments.current_compatibility)
    previous_path = Path(arguments.previous_compatibility)
    current_asset, current_body = _load_bounded_json(
        current_path,
        "current release compatibility asset",
        maximum_bytes=1024 * 1024,
    )
    current_payload = _verified_release_compatibility_payload(
        current_asset,
        current_body,
        arguments.trusted_public_key,
    )
    previous_asset, previous_body = _load_bounded_json(
        previous_path,
        "previous release compatibility asset",
        maximum_bytes=1024 * 1024,
    )
    previous_payload = _verified_release_compatibility_payload(
        previous_asset,
        previous_body,
        _authorized_previous_key(previous_path, arguments.trusted_public_key,
            current_payload["nest_release_version"], getattr(arguments, "historical_authorization", None)),
        require_current_runtime_contract=False,
        require_current_installer_origin=False,
    )
    current_version = current_payload["nest_release_version"]
    previous_version = previous_payload["nest_release_version"]
    if _compare_semver(current_version, previous_version) <= 0:
        _fail(
            "current Nest release version must have greater SemVer precedence "
            "than the latest published predecessor"
        )
    _enforce_runtime_identity_transition(
        previous_path,
        current_payload,
        _authorized_previous_key(previous_path, arguments.trusted_public_key,
            current_version, getattr(arguments, "historical_authorization", None)),
    )
    _enforce_appliance_state_schema_transition(previous_payload, current_payload)
    _enforce_installer_manage_origin_transition(
        previous_payload, current_payload, previous_body,
        getattr(arguments, "production_origin_transition", None))
    previous_release = getattr(arguments, "previous_release", None)
    current_release = getattr(arguments, "current_release", None)
    if (previous_release is None) != (current_release is None):
        _fail("use --previous-release and --current-release together")
    if previous_release is not None:
        previous_inventory = _release_sqlite_migrations(
            Path(previous_release), previous_asset, "previous release manifest")
        current_inventory = _release_sqlite_migrations(
            Path(current_release), current_asset, "current release manifest")
        if previous_inventory is not None:
            _require_update_compatible_migrations(
                current_inventory, previous_inventory, f"the predecessor {previous_version}'s")
    print(
        "verified Nest release successor: "
        f"previous={previous_version} current={current_version}"
    )


def _release_sqlite_migrations(path: Path, asset: dict, label: str) -> str | None:
    """The SQLite migration inventory of a signed release manifest, which must
    be the exact manifest its verified compatibility asset names. `None` for an
    Ubuntu release, which has none."""
    try:
        body = path.read_bytes()
    except OSError:
        _fail(f"cannot read the {label}")
    if len(body) > 4 * 1024 * 1024:
        _fail(f"the {label} is too large")
    if hashlib.sha256(body).hexdigest() != asset["release_manifest"]["sha256"]:
        _fail(f"the {label} is not the manifest its compatibility asset names")
    try:
        manifest = json.loads(body)
    except ValueError:
        _fail(f"the {label} is not JSON")
    appliance = manifest.get("appliance_release_v1") if isinstance(manifest, dict) else None
    if not isinstance(appliance, dict) or "sqlite_migrations_sha256" not in appliance:
        return None
    return _require_sha256(appliance["sqlite_migrations_sha256"], f"{label} sqlite_migrations_sha256")


def _verify_nixos_source_identity(closure, workstation):
    source = closure["manage_source"]
    if (source["revision"] != workstation["manage_source_revision"]
            or source["sha256"] != workstation.get("manage_source_sha256")
            or source["size_bytes"] != workstation.get("manage_source_size_bytes")):
        _fail("closure embedded Tiaris source must exactly match the workstation descriptor")


def _verify_reused_workstation_netboot(
    workstation: dict[str, Any],
    published_manifest: Path,
    public_der: bytes,
    bundle: str | None,
) -> None:
    """A reused runtime is exactly the published descriptor; its bytes were
    verified when it was first published. A supplied bundle is hashed again."""
    published = _published_workstation_netboot(published_manifest, public_der)
    if _canonical_json_body(published) != _canonical_json_body(workstation):
        _fail("the reused workstation runtime differs from its published descriptor")
    if bundle:
        bundle_path = Path(bundle)
        if bundle_path.name != urlsplit(str(workstation["url"])).path.rsplit("/", 1)[-1]:
            _fail("the reused workstation runtime bundle is not named by its descriptor URL")
        digest, size = _inspect_artifact(
            bundle_path, "workstation netboot bundle", maximum_bytes=WORKSTATION_NETBOOT_MAX_BYTES
        )
        if digest != workstation["sha256"] or size != workstation["size_bytes"]:
            _fail("the reused workstation runtime bundle differs from its signed descriptor")


def _verify_usb_installer_image_bytes(manifest, version, path):
    """The image file is required exactly when the (already validated) manifest names a stick."""
    stick = manifest.get(USB_INSTALLER_IMAGE_KEY)
    if (stick is None) != (path is None):
        _fail(
            "NixOS verification requires the USB installer image exactly when "
            "the release manifest names one"
        )
    if stick is None:
        return
    if Path(path).name != _usb_installer_image_name(version):
        _fail("USB installer image filename differs from its signed release")
    sha256, size = _inspect_artifact(
        Path(path), "USB installer image", maximum_bytes=USB_INSTALLER_IMAGE_MAX_BYTES
    )
    if sha256 != stick["sha256"] or size != stick["size_bytes"]:
        _fail("USB installer image bytes differ from their signed descriptor")


def _verify_nixos_command(arguments, manifest):
    version, _identities, messages = _release_manifest_artifact_identities(manifest)
    public_der = ED25519_PUBLIC_DER_PREFIX + _trusted_public_key(arguments.trusted_public_key)
    _verify_signed_messages(public_der, messages)
    reused_from = getattr(arguments, "workstation_netboot_reused_from", None)
    if reused_from and arguments.workstation_netboot_tree:
        _fail("a reused workstation runtime is verified against its published manifest, not a tree")
    if not arguments.appliance_package_snapshot or not (
        reused_from or (arguments.workstation_netboot_bundle and arguments.workstation_netboot_tree)
    ):
        _fail("NixOS verification requires the complete closure, ISO and workstation artifacts")
    artifact = Path(arguments.artifact)
    if artifact.name != "tiaris-nest-x86_64-linux":
        _fail("binary artifact must be named tiaris-nest-x86_64-linux")
    digest, _ = _inspect_artifact(artifact, "Nest binary")
    if digest != manifest["artifact"]["sha256"]:
        _fail("Nest binary differs from its signed identity")
    template = manifest["installer_iso_template_v3"]
    if template["manage_origin"] != _validate_manage_origin(arguments.expected_manage_origin):
        _fail("NixOS ISO Management origin differs from the explicit expected origin")
    iso_args = argparse.Namespace(
        installer_iso_template=arguments.installer_iso_template,
        installer_iso_template_url=template["url"],
        installer_iso_template_personalization_offset=template["personalization_offset"],
        provisioning_public_key=template["provisioning_public_keys"],
        installer_iso_template_package_delivery=appliance_v3.DELIVERY,
        expected_manage_origin=arguments.expected_manage_origin,
        installer_iso_template_metadata=None,
    )
    iso_inputs = _installer_iso_template_inputs(iso_args, version, require_build_metadata=False)
    inspected = _inspect_installer_iso_template(
        iso_inputs, version, base_os_version=template["base_os_version"],
        envelope_max_validity_hours=template.get(appliance_v3.TEMPLATE_ENVELOPE_VALIDITY),
        setup_claim_protocol=template.get(appliance_v3.TEMPLATE_SETUP_CLAIM),
    )
    if inspected != {key: value for key, value in template.items() if key != "signature"}:
        _fail("NixOS ISO bytes differ from their signed descriptor")
    release = manifest["appliance_release_v1"]
    closure_path = Path(arguments.appliance_package_snapshot)
    if closure_path.name != appliance_v3.archive_name(version):
        _fail("NixOS closure filename differs from its signed release")
    closure = system_closure.verify_archive(closure_path, release, arguments.trusted_public_key, SimpleNamespace(**globals()))
    workstation = manifest["workstation_netboot"]
    _verify_nixos_source_identity(closure, workstation)
    if reused_from:
        _verify_reused_workstation_netboot(
            workstation, Path(reused_from), public_der, arguments.workstation_netboot_bundle
        )
    workstation_args = None if reused_from else argparse.Namespace(
        workstation_netboot_bundle=arguments.workstation_netboot_bundle,
        workstation_netboot_tree=arguments.workstation_netboot_tree,
        workstation_netboot_url=workstation["url"],
        workstation_netboot_runtime_version=workstation["runtime_version"],
        workstation_netboot_manage_revision=workstation["manage_source_revision"],
        workstation_netboot_nixpkgs_revision=workstation["nixpkgs_revision"],
        workstation_netboot_manage_source_sha256=workstation["manage_source_sha256"],
        workstation_netboot_manage_source_size_bytes=workstation["manage_source_size_bytes"],
    )
    if workstation_args is not None:
        inspected_workstation, _ = _inspect_workstation_netboot(_workstation_netboot_inputs(workstation_args))
        if inspected_workstation != {key: value for key, value in workstation.items() if key != "signature"}:
            _fail("workstation artifact bytes differ from their signed descriptor")
    _verify_usb_installer_image_bytes(
        manifest, version, getattr(arguments, "usb_installer_image", None)
    )
    if arguments.appliance_package_snapshot_metadata:
        build_args = argparse.Namespace(
            workstation_netboot_bundle=arguments.workstation_netboot_bundle,
            workstation_netboot_tree=arguments.workstation_netboot_tree,
            workstation_netboot_url=workstation["url"],
            workstation_netboot_runtime_version=workstation["runtime_version"],
            workstation_netboot_manage_revision=workstation["manage_source_revision"],
            workstation_netboot_nixpkgs_revision=workstation["nixpkgs_revision"],
            workstation_netboot_manage_source_sha256=workstation["manage_source_sha256"],
            workstation_netboot_manage_source_size_bytes=workstation["manage_source_size_bytes"],
            appliance_package_snapshot=arguments.appliance_package_snapshot,
            appliance_package_snapshot_metadata=arguments.appliance_package_snapshot_metadata,
            appliance_package_snapshot_url=release["system_closure"]["url"],
            appliance_source_revision=release["source_revision"],
            expected_manage_origin=arguments.expected_manage_origin,
        )
        inspected_release, _ = _nixos_appliance_release_inputs(build_args, version, manifest["notes_url"])
        if inspected_release != {key: value for key, value in release.items() if key != "signature"}:
            _fail("NixOS build metadata differs from its signed release")
    print(f"verified signed NixOS Nest release: version={version} system_closure_sha256={release['system_closure']['sha256']}")


def _verify_command(arguments: argparse.Namespace) -> None:
    manifest_path = Path(arguments.manifest)
    parsed_manifest = _load_manifest(manifest_path)
    if "installer_iso_template_v3" in parsed_manifest:
        return _verify_nixos_command(arguments, parsed_manifest)
    artifact_path = Path(arguments.artifact)
    verify_workstation_netboot = bool(
        arguments.workstation_netboot_bundle or arguments.workstation_netboot_tree
    )
    verify_installer_template = True
    verify_appliance_release = bool(arguments.appliance_package_snapshot)
    if arguments.appliance_package_snapshot_metadata and not verify_appliance_release:
        _fail(
            "appliance-package-snapshot-metadata requires "
            "appliance-package-snapshot"
        )
    if bool(arguments.workstation_netboot_bundle) != bool(arguments.workstation_netboot_tree):
        _fail("workstation-netboot-bundle and workstation-netboot-tree must be supplied together")
    expected_manifest_fields = {
        "schema",
        "version",
        "release_url",
        "notes_url",
        "published_at",
        "artifact",
        "signature",
        "installer_iso_template_v2",
    }
    if verify_workstation_netboot:
        expected_manifest_fields.add("workstation_netboot")
    if verify_appliance_release:
        expected_manifest_fields.add("appliance_release_v1")
    manifest = _require_exact_object_keys(
        _load_manifest(manifest_path),
        expected_manifest_fields,
        "release manifest",
    )
    if manifest["schema"] != SCHEMA:
        _fail(f"release manifest schema must be {SCHEMA}")
    if not isinstance(manifest["version"], str):
        _fail("release manifest version must be a string")
    version = _validate_version(manifest["version"])
    if artifact_path.name != "tiaris-nest-x86_64-linux":
        _fail("binary artifact must be named tiaris-nest-x86_64-linux")
    release_url = _validate_url(str(manifest["release_url"]), "release-url")
    notes_url = _validate_url(str(manifest["notes_url"]), "notes-url")
    if not isinstance(manifest["published_at"], str):
        _fail("release manifest published-at must be a string")
    _validate_published_at(manifest["published_at"])
    artifact = _require_exact_object_keys(
        manifest["artifact"], {"url", "sha256"}, "binary artifact"
    )
    artifact_url = _validate_url(str(artifact["url"]), "artifact-url")
    if urlsplit(artifact_url).path.rsplit("/", 1)[-1] != artifact_path.name:
        _fail("artifact-url filename does not bind the binary artifact")
    if release_url == artifact_url or notes_url == artifact_url:
        _fail("release and notes URLs must not alias the binary artifact")

    expected_artifact_sha = _require_sha256(artifact["sha256"], "artifact.sha256")
    actual_artifact_sha, _artifact_size = _inspect_artifact(
        artifact_path, "binary artifact"
    )
    if actual_artifact_sha != expected_artifact_sha:
        _fail("binary artifact SHA-256 does not match the release manifest")
    public_key = _trusted_public_key(arguments.trusted_public_key)
    binary_signature = _canonical_base64(
        manifest["signature"], "binary signature", expected_bytes=64
    )
    public_der = ED25519_PUBLIC_DER_PREFIX + public_key
    _self_verify(
        public_der,
        binary_signature,
        _canonical_message(version, expected_artifact_sha, artifact_url),
    )
    template_sha = None
    if verify_installer_template:
        descriptor_fields = {
            "version",
            "architecture",
            "base_os",
            "base_os_version",
            "url",
            "size_bytes",
            "template_sha256",
            "personalization_offset",
            "personalization_size",
            "placeholder_sha256",
            "provisioning_public_keys",
            "manage_origin",
            "signature",
        }
        descriptor_value = manifest["installer_iso_template_v2"]
        if isinstance(descriptor_value, dict) and "package_delivery" in descriptor_value:
            descriptor_fields.add("package_delivery")
        descriptor = _require_exact_object_keys(
            descriptor_value,
            descriptor_fields,
            "installer ISO template descriptor",
        )
        signature_text = descriptor.pop("signature")
        if descriptor["version"] != version:
            _fail("installer ISO template version does not match the release")
        if descriptor["architecture"] != INSTALLER_ISO_ARCHITECTURE:
            _fail(f"installer ISO template architecture must be {INSTALLER_ISO_ARCHITECTURE}")
        if (
            descriptor["base_os"] != INSTALLER_ISO_TEMPLATE_BASE_OS
            or descriptor["base_os_version"]
            != INSTALLER_ISO_TEMPLATE_BASE_OS_VERSION
        ):
            _fail("installer ISO template must target Ubuntu 26.04")
        if descriptor["personalization_size"] != INSTALLER_ISO_TEMPLATE_PERSONALIZATION_SIZE:
            _fail("installer ISO template personalization size must be 8192")
        if not isinstance(descriptor["personalization_offset"], int) or isinstance(
            descriptor["personalization_offset"], bool
        ):
            _fail("installer ISO template personalization offset is invalid")
        if not isinstance(descriptor["provisioning_public_keys"], list):
            _fail("installer ISO template provisioning keys are invalid")
        manifest_manage_origin = _validate_manage_origin(
            descriptor["manage_origin"], "installer_iso_template_v2.manage_origin"
        )
        expected_manage_origin = _validate_manage_origin(arguments.expected_manage_origin)
        if manifest_manage_origin != expected_manage_origin:
            _fail(
                "installer ISO template manage origin does not match the explicit "
                "expected origin"
            )
        package_delivery = descriptor.get("package_delivery")
        if package_delivery not in (
            None,
            INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY,
        ):
            _fail("installer ISO template package delivery is invalid")
        if (
            package_delivery == INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY
            and "appliance_release_v1" not in manifest
        ):
            _fail("network installer ISO template is missing its appliance release")
        inspection_arguments = argparse.Namespace(
            installer_iso_template=arguments.installer_iso_template,
            installer_iso_template_url=descriptor["url"],
            installer_iso_template_personalization_offset=descriptor[
                "personalization_offset"
            ],
            provisioning_public_key=descriptor["provisioning_public_keys"],
            installer_iso_template_package_delivery=package_delivery,
            expected_manage_origin=arguments.expected_manage_origin,
            installer_iso_template_metadata=None,
        )
        inputs = _installer_iso_template_inputs(
            inspection_arguments, version, require_build_metadata=False
        )
        if inputs is None:
            _fail("installer ISO template verification inputs are missing")
        inspected = _inspect_installer_iso_template(
            inputs,
            version,
            base_os_version=descriptor.get("base_os_version"),
            envelope_max_validity_hours=descriptor.get(appliance_v3.TEMPLATE_ENVELOPE_VALIDITY),
            setup_claim_protocol=descriptor.get(appliance_v3.TEMPLATE_SETUP_CLAIM),
        )
        if descriptor != inspected:
            _fail("installer ISO template descriptor does not match the supplied ISO")
        template_signature = _canonical_base64(
            signature_text,
            "installer ISO template signature",
            expected_bytes=64,
        )
        _self_verify(
            public_der,
            template_signature,
            _installer_iso_template_message(descriptor),
        )
        template_sha = descriptor["template_sha256"]
    appliance_snapshot_sha = None
    packaged_manage_source: dict[str, object] | None = None
    if verify_appliance_release:
        descriptor_value = manifest["appliance_release_v1"]
        appliance_fields = {
            "schema",
            "release_id",
            "ubuntu_snapshot_id",
            "tiaris_repository_snapshot",
            "required_package_versions",
            "expected_kernel",
            "minimum_protocol",
            "minimum_state_schema",
            "rollback_compatible",
            "release_notes",
            "signature",
        }
        if isinstance(descriptor_value, dict) and "source_revision" in descriptor_value:
            appliance_fields.add("source_revision")
        descriptor = _require_exact_object_keys(
            descriptor_value,
            appliance_fields,
            "appliance release descriptor",
        )
        signature_text = descriptor.pop("signature")
        source_revision = descriptor.get("source_revision")
        if (
            (
                descriptor["schema"] == APPLIANCE_RELEASE_SCHEMA_V1
                and source_revision is not None
            )
            or (
                descriptor["schema"] == APPLIANCE_RELEASE_SCHEMA_V2
                and (
                    not isinstance(source_revision, str)
                    or _validate_revision(source_revision, "appliance source revision")
                    != source_revision
                )
            )
            or descriptor["schema"]
            not in {APPLIANCE_RELEASE_SCHEMA_V1, APPLIANCE_RELEASE_SCHEMA_V2}
            or descriptor["release_id"] != version
            or descriptor["minimum_protocol"] != 4
            or descriptor["minimum_state_schema"] != 2
            or descriptor["rollback_compatible"] is not True
        ):
            _fail("appliance release descriptor is incompatible")
        snapshot = _require_exact_object_keys(
            descriptor["tiaris_repository_snapshot"],
            {"url", "sha256", "size_bytes"},
            "appliance repository snapshot",
        )
        snapshot_path = Path(arguments.appliance_package_snapshot)
        expected_snapshot_name = (
            f"tiaris-nest-appliance-packages-{version}-x86_64-linux.tar.zst"
        )
        if snapshot_path.name != expected_snapshot_name:
            _fail(f"appliance package snapshot must be named {expected_snapshot_name}")
        snapshot_url = _validate_url(
            str(snapshot["url"]), "appliance-package-snapshot-url"
        )
        if urlsplit(snapshot_url).path.rsplit("/", 1)[-1] != expected_snapshot_name:
            _fail("appliance package snapshot URL does not bind its filename")
        actual_snapshot_sha, actual_snapshot_size = _inspect_artifact(
            snapshot_path,
            "appliance package snapshot",
            maximum_bytes=APPLIANCE_PACKAGE_SNAPSHOT_MAX_BYTES,
        )
        if (
            snapshot["sha256"] != actual_snapshot_sha
            or snapshot["size_bytes"] != actual_snapshot_size
        ):
            _fail("appliance package snapshot does not match its descriptor")
        if arguments.appliance_package_snapshot_metadata:
            inspection_arguments = argparse.Namespace(
                appliance_package_snapshot=arguments.appliance_package_snapshot,
                appliance_package_snapshot_metadata=(
                    arguments.appliance_package_snapshot_metadata
                ),
                appliance_package_snapshot_url=snapshot_url,
                expected_manage_origin=arguments.expected_manage_origin,
                appliance_source_revision=source_revision,
                workstation_netboot_manage_revision=(
                    manifest.get("workstation_netboot", {}).get(
                        "manage_source_revision"
                    )
                    if isinstance(manifest.get("workstation_netboot"), dict)
                    else None
                ),
            )
            inspected_release = _appliance_release_inputs(
                inspection_arguments, version, descriptor["release_notes"]
            )
            if inspected_release is None or descriptor != inspected_release[0]:
                _fail(
                    "appliance package snapshot metadata does not match its "
                    "signed descriptor"
                )
        signature = _canonical_base64(
            signature_text,
            "appliance release signature",
            expected_bytes=64,
        )
        _self_verify(
            public_der,
            signature,
            _appliance_release_message(descriptor),
        )
        appliance_snapshot_sha = actual_snapshot_sha
    workstation_sha = None
    if verify_workstation_netboot:
        descriptor_value = manifest["workstation_netboot"]
        workstation_fields = {
            "schema",
            "runtime_version",
            "manage_source_revision",
            "nixpkgs_revision",
            "architecture",
            "format",
            "required_nest_protocol",
            "url",
            "sha256",
            "size_bytes",
            "manifest_sha256",
            "components",
            "signature",
        }
        if isinstance(descriptor_value, dict) and (
            "manage_source_sha256" in descriptor_value
            or "manage_source_size_bytes" in descriptor_value
        ):
            workstation_fields.update(
                {"manage_source_sha256", "manage_source_size_bytes"}
            )
        descriptor = _require_exact_object_keys(
            descriptor_value,
            workstation_fields,
            "workstation netboot descriptor",
        )
        signature_text = descriptor.pop("signature")
        inspection_arguments = argparse.Namespace(
            workstation_netboot_bundle=arguments.workstation_netboot_bundle,
            workstation_netboot_tree=arguments.workstation_netboot_tree,
            workstation_netboot_url=descriptor["url"],
            workstation_netboot_runtime_version=descriptor["runtime_version"],
            workstation_netboot_manage_revision=descriptor["manage_source_revision"],
            workstation_netboot_nixpkgs_revision=descriptor["nixpkgs_revision"],
            workstation_netboot_manage_source_sha256=descriptor.get(
                "manage_source_sha256"
            ),
            workstation_netboot_manage_source_size_bytes=descriptor.get(
                "manage_source_size_bytes"
            ),
        )
        inputs = _workstation_netboot_inputs(inspection_arguments)
        if inputs is None:
            _fail("workstation netboot verification inputs are missing")
        inspected, _protected = _inspect_workstation_netboot(inputs)
        if descriptor != inspected:
            _fail("workstation netboot descriptor does not match the supplied bundle tree")
        workstation_signature = _canonical_base64(
            signature_text,
            "workstation netboot signature",
            expected_bytes=64,
        )
        _self_verify(
            public_der,
            workstation_signature,
            _workstation_netboot_message(descriptor),
        )
        if verify_appliance_release:
            packaged_manage_source = _inspect_packaged_manage_source(
                Path(arguments.appliance_package_snapshot), version,
                descriptor["manage_source_revision"],
            )
        if verify_appliance_release and (
            packaged_manage_source is None
            or packaged_manage_source["revision"] != descriptor["manage_source_revision"]
            or ("manage_source_sha256" in descriptor and (
                packaged_manage_source["sha256"] != descriptor["manage_source_sha256"]
                or packaged_manage_source["size_bytes"] != descriptor["manage_source_size_bytes"]
            ))
        ):
            _fail(
                "packaged Tiaris source revision does not match the signed "
                "workstation netboot descriptor"
            )
        workstation_sha = descriptor["sha256"]
    print(
        "verified signed Nest release manifest: "
        f"version={version} binary_sha256={actual_artifact_sha}"
        + (
            f" workstation_netboot_sha256={workstation_sha}"
            if workstation_sha is not None
            else ""
        )
        + (
            f" installer_iso_template_sha256={template_sha}"
            if template_sha is not None
            else ""
        )
        + (
            f" appliance_package_snapshot_sha256={appliance_snapshot_sha}"
            if appliance_snapshot_sha is not None
            else ""
        )
    )



def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build signed Tiaris Nest release manifests without exposing private key bytes."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    manifest = commands.add_parser(
        "manifest",
        allow_abbrev=False,
        help="hash an artifact and atomically write a signed manifest",
    )
    manifest.add_argument("--artifact", required=True, help="regular Nest binary artifact")
    manifest.add_argument("--artifact-url", required=True, help="exact HTTP(S) download URL")
    manifest.add_argument("--version", required=True, help="canonical Cargo SemVer without a leading v")
    manifest.add_argument("--private-key", required=True, help="mode-0600 Ed25519 PEM private key")
    manifest.add_argument("--output", required=True, help="manifest output path in an existing directory")
    manifest.add_argument("--release-url", required=True, help="HTTP(S) release page URL")
    manifest.add_argument("--notes-url", help="HTTP(S) release notes URL; defaults to --release-url")
    manifest.add_argument(
        "--installer-iso-template",
        required=True,
        help="Provisionable ISO template with an all-zero fixed slot",
    )
    manifest.add_argument(
        "--installer-iso-template-url",
        required=True,
        help="exact immutable HTTP(S) URL for --installer-iso-template",
    )
    manifest.add_argument(
        "--installer-iso-template-metadata",
        required=True,
        help="exact bounded build metadata emitted with --installer-iso-template",
    )
    manifest.add_argument(
        "--expected-manage-origin",
        required=True,
        help="explicit canonical HTTPS Management origin compiled into the installer bootstrap",
    )
    manifest.add_argument(
        "--installer-iso-template-personalization-offset",
        required=True,
        type=int,
        help="exact byte offset of the 8192-byte personalization slot",
    )
    manifest.add_argument(
        "--installer-iso-template-package-delivery",
        choices=[INSTALLER_ISO_TEMPLATE_NETWORK_PACKAGE_DELIVERY, appliance_v3.DELIVERY],
        help="package source contract for a network-delivered thin installer",
    )
    manifest.add_argument(
        "--provisioning-public-key",
        action="append",
        help="sorted standard-Base64 online provisioning Ed25519 public key; repeat for rotation overlap",
    )
    manifest.add_argument(
        "--previous-manifest",
        help=(
            "manifest of the newest published release; while release/minimum-source-release "
            "names a release, the stepping stone Manage offers older Nests first comes from it"
        ),
    )
    manifest.add_argument(
        "--appliance-package-snapshot", "--appliance-system-closure",
        help="signed NixOS system closure (or historical Ubuntu snapshot) tar.zst",
    )
    manifest.add_argument(
        "--appliance-package-snapshot-metadata", "--appliance-system-closure-metadata",
        help="bounded build metadata for --appliance-package-snapshot",
    )
    manifest.add_argument(
        "--appliance-package-snapshot-url", "--appliance-system-closure-url",
        help="exact immutable HTTP(S) URL for --appliance-package-snapshot",
    )
    manifest.add_argument(
        "--appliance-source-revision",
        help="exact lowercase 40-hex Nest source revision; selects appliance release V2",
    )
    manifest.add_argument(
        "--workstation-netboot-bundle",
        help="optional deterministic workstation netboot tar.zst; requires all workstation-netboot options",
    )
    manifest.add_argument(
        "--workstation-netboot-tree",
        help="directory containing exactly manifest.json, bzImage, initrd, and nix-store.squashfs",
    )
    manifest.add_argument(
        "--workstation-netboot-url",
        help="exact immutable HTTP(S) URL for --workstation-netboot-bundle",
    )
    manifest.add_argument(
        "--workstation-netboot-runtime-version",
        help="canonical independent workstation runtime SemVer",
    )
    manifest.add_argument(
        "--workstation-netboot-manage-revision",
        help="exact lowercase 40-hex Tiaris source revision",
    )
    manifest.add_argument(
        "--workstation-netboot-nixpkgs-revision",
        help="exact lowercase 40-hex nixpkgs revision",
    )
    manifest.add_argument(
        "--workstation-netboot-manage-source-sha256",
        help="SHA-256 of the exact packaged Tiaris source archive",
    )
    manifest.add_argument(
        "--workstation-netboot-manage-source-size-bytes",
        type=int,
        help="size of the exact packaged Tiaris source archive",
    )
    manifest.add_argument(
        "--reuse-workstation-netboot",
        metavar="PUBLISHED_MANIFEST",
        help=(
            "signed release manifest whose workstation runtime this release reuses "
            "verbatim (same version, Tiaris revision, nixpkgs and source archive); "
            "replaces the workstation netboot bundle, tree and URL"
        ),
    )
    manifest.add_argument(
        "--usb-installer-image",
        help="exact USB installer stick image, named tiaris-usb-installer-VERSION.img",
    )
    manifest.add_argument(
        "--usb-installer-image-url",
        help="immutable public URL of the USB installer stick image",
    )
    manifest.add_argument(
        "--usb-installer-image-record",
        help="the stick's build record (tiaris-usb-installer.json) written beside the template ISO",
    )
    manifest.add_argument(
        "--published-at",
        required=True,
        help="fixed UTC RFC3339 timestamp with second precision",
    )
    manifest.set_defaults(handler=_manifest_command)

    runtime_plan = commands.add_parser(
        "workstation-runtime-plan",
        allow_abbrev=False,
        help=(
            "decide whether a release reuses the published workstation runtime "
            "(reuse=true) or builds a newer one (reuse=false); refuses changed "
            "inputs at the published version"
        ),
    )
    runtime_plan.add_argument(
        "--previous-manifest", required=True, help="the latest published signed release manifest"
    )
    runtime_plan.add_argument("--trusted-public-key", required=True)
    runtime_plan.add_argument("--workstation-netboot-runtime-version", required=True)
    runtime_plan.add_argument("--workstation-netboot-manage-revision", required=True)
    runtime_plan.add_argument("--workstation-netboot-nixpkgs-revision", required=True)
    runtime_plan.add_argument("--workstation-netboot-manage-source-sha256")
    runtime_plan.add_argument("--workstation-netboot-manage-source-size-bytes", type=int)
    runtime_plan.set_defaults(handler=_workstation_runtime_plan_command)

    verify_components = commands.add_parser(
        "verify-component-compatibility",
        allow_abbrev=False,
        help="verify semantic compatibility between selected Nest and Tiaris contracts",
    )
    verify_components.add_argument(
        "--nest-compatibility", required=True, help="Nest component compatibility contract"
    )
    verify_components.add_argument(
        "--manage-compatibility", required=True, help="Tiaris component compatibility contract"
    )
    verify_components.set_defaults(handler=_verify_component_compatibility_command)

    compatibility = commands.add_parser(
        "compatibility",
        allow_abbrev=False,
        help="bind a release manifest and compatibility contract in a signed asset",
    )
    compatibility.add_argument(
        "--manifest", required=True, help="exact signed Nest release manifest"
    )
    compatibility.add_argument(
        "--manifest-url",
        required=True,
        help="exact immutable URL for tiaris-nest-release.json",
    )
    compatibility.add_argument(
        "--compatibility",
        required=True,
        help="exact component compatibility contract",
    )
    compatibility.add_argument(
        "--private-key", required=True, help="mode-0600 Ed25519 PEM private key"
    )
    compatibility.add_argument(
        "--previous-compatibility",
        help=(
            "latest previously published signed release compatibility asset; "
            "required by production aggregation when a prior release exists"
        ),
    )
    compatibility.add_argument("--historical-authorization", help="current-key authorization for one exact historical predecessor")
    compatibility.add_argument("--production-origin-transition", help="committed record of the one-time production Management origin change (release/production-origin-transition.json)")
    compatibility.add_argument(
        "--output",
        required=True,
        help="tiaris-nest-release-compatibility.json output path",
    )
    compatibility.set_defaults(handler=_release_compatibility_command)

    verify_compatibility = commands.add_parser(
        "verify-compatibility",
        allow_abbrev=False,
        help="independently verify a signed release compatibility asset",
    )
    verify_compatibility.add_argument(
        "--asset", required=True, help="signed release compatibility asset"
    )
    verify_compatibility.add_argument(
        "--manifest", required=True, help="exact referenced Nest release manifest"
    )
    verify_compatibility.add_argument(
        "--manifest-url",
        required=True,
        help="exact immutable URL for the referenced release manifest",
    )
    verify_compatibility.add_argument(
        "--compatibility",
        required=True,
        help="exact expected component compatibility contract",
    )
    verify_compatibility.add_argument(
        "--trusted-public-key",
        required=True,
        help="canonical standard-Base64 raw Ed25519 public key",
    )
    verify_compatibility.set_defaults(
        handler=_verify_release_compatibility_command
    )

    verify_successor = commands.add_parser(
        "verify-successor",
        allow_abbrev=False,
        help=(
            "verify that a signed release compatibility asset is a safe SemVer "
            "and runtime-epoch successor to the latest published asset"
        ),
    )
    verify_successor.add_argument(
        "--previous-compatibility",
        required=True,
        help="latest published signed release compatibility asset",
    )
    verify_successor.add_argument("--historical-authorization", help="current-key authorization for one exact historical predecessor")
    verify_successor.add_argument("--production-origin-transition", help="committed record of the one-time production Management origin change (release/production-origin-transition.json)")
    verify_successor.add_argument(
        "--current-compatibility",
        required=True,
        help="signed candidate release compatibility asset",
    )
    verify_successor.add_argument(
        "--trusted-public-key",
        required=True,
        help="canonical standard-Base64 raw Ed25519 public key",
    )
    verify_successor.add_argument(
        "--previous-release",
        help="the predecessor's tiaris-nest-release.json, named by its compatibility asset",
    )
    verify_successor.add_argument(
        "--current-release",
        help="the candidate's tiaris-nest-release.json; its SQLite migration inventory "
        "must equal the predecessor's",
    )
    verify_successor.set_defaults(handler=_verify_release_successor_command)

    public_key = commands.add_parser(
        "public-key", help="derive the canonical standard-Base64 raw Ed25519 public key"
    )
    public_key.add_argument("--private-key", required=True, help="mode-0600 Ed25519 PEM private key")
    public_key.set_defaults(handler=_public_key_command)

    validate_public_key = commands.add_parser(
        "validate-public-key",
        help="validate a canonical non-weak raw Ed25519 public trust key",
    )
    validate_public_key.add_argument(
        "--trusted-public-key",
        required=True,
        help="canonical standard-Base64 raw Ed25519 public key",
    )
    validate_public_key.set_defaults(handler=_validate_public_key_command)

    validate_manage_origin = commands.add_parser(
        "validate-manage-origin",
        allow_abbrev=False,
        help="validate an explicit canonical HTTPS Management origin",
    )
    validate_manage_origin.add_argument(
        "--expected-manage-origin",
        required=True,
        help="canonical https://host[:non-default-port] origin without credentials, path, query, or fragment",
    )
    validate_manage_origin.set_defaults(handler=_validate_manage_origin_command)

    require_production_origin = commands.add_parser(
        "require-production-manage-origin",
        allow_abbrev=False,
        help="require one of the production Management origins (tools/production_origins.py)",
    )
    require_production_origin.add_argument("--manage-origin", required=True)
    require_production_origin.set_defaults(handler=_require_production_manage_origin_command)

    inspect_netboot = commands.add_parser(
        "inspect-workstation-netboot",
        help="validate an unsigned deterministic workstation netboot candidate",
    )
    inspect_netboot.add_argument("--workstation-netboot-bundle", required=True)
    inspect_netboot.add_argument("--workstation-netboot-tree", required=True)
    inspect_netboot.add_argument("--workstation-netboot-url", required=True)
    inspect_netboot.add_argument("--workstation-netboot-runtime-version", required=True)
    inspect_netboot.add_argument("--workstation-netboot-manage-revision", required=True)
    inspect_netboot.add_argument("--workstation-netboot-nixpkgs-revision", required=True)
    inspect_netboot.add_argument("--workstation-netboot-manage-source-sha256")
    inspect_netboot.add_argument(
        "--workstation-netboot-manage-source-size-bytes", type=int
    )
    inspect_netboot.set_defaults(handler=_inspect_workstation_netboot_command)

    verify = commands.add_parser(
        "verify",
        allow_abbrev=False,
        help="independently verify a signed appliance release candidate",
    )
    verify.add_argument("--manifest", required=True, help="signed release manifest")
    verify.add_argument("--artifact", required=True, help="exact binary artifact")
    verify.add_argument(
        "--installer-iso-template",
        required=True,
        help="exact provisionable installer ISO template",
    )
    verify.add_argument(
        "--expected-manage-origin",
        required=True,
        help="explicit canonical HTTPS Management origin expected in the signed template descriptor",
    )
    verify.add_argument(
        "--appliance-package-snapshot", "--appliance-system-closure",
        help="exact signed system closure (or historical Ubuntu snapshot)",
    )
    verify.add_argument(
        "--appliance-package-snapshot-metadata", "--appliance-system-closure-metadata",
        help="exact package-snapshot build metadata binding the installed bootstrap origin",
    )
    verify.add_argument(
        "--workstation-netboot-bundle",
        help="exact signed workstation netboot bundle",
    )
    verify.add_argument(
        "--workstation-netboot-tree",
        help="exact extracted workstation netboot component tree",
    )
    verify.add_argument(
        "--workstation-netboot-reused-from",
        metavar="PUBLISHED_MANIFEST",
        help=(
            "NixOS releases: the signed manifest whose runtime descriptor this "
            "release reuses; replaces --workstation-netboot-tree"
        ),
    )
    verify.add_argument(
        "--usb-installer-image",
        help="NixOS releases: the exact USB installer stick image the manifest names",
    )
    verify.add_argument(
        "--trusted-public-key",
        required=True,
        help="canonical standard-Base64 raw Ed25519 public key",
    )
    verify.set_defaults(handler=_verify_command)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    try:
        arguments.handler(arguments)
    except (ReleaseError, appliance_v3.ContractError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError:
        print("error: the operating system could not complete the release operation", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
