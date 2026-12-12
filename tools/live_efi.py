#!/usr/bin/env python3
"""Bind a verified Live kernel, initrd and command line in a signed EFI image.

Use the school's existing signing environment. No private inputs enter a
derivation and no firmware settings or trust stores are modified here.
"""
import argparse
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import live_image


def command_line(template, digest, live_origin, image_origin):
    for origin, scheme in ((live_origin, "https"), (image_origin, "http")):
        if not re.fullmatch(scheme + r"://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", origin):
            raise ValueError("invalid Live origin")
        parsed = urlsplit(origin)
        if parsed.port == 0 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                   for label in parsed.hostname.split(".")):
            raise ValueError("invalid Live host or port")
    image = f"{image_origin}/live/v1/image/{digest}/live.squashfs"
    command = template.replace("{live_url}", image) + " tiaris.live_origin=" + live_origin
    if not command.isascii() or not command.isprintable() or len(command) > 2047:
        raise ValueError("invalid kernel command line")
    return command


def build(args):
    tool = live_image.release
    # Stage in a private directory so the bytes verified and the bytes signed
    # cannot change between the two operations.
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".live-efi-") as work:
        source = Path(work) / "verified"
        live_image.verify(args.source, args.manifest, args.trusted_public_key, source)
        unsigned = Path(work) / "unsigned.efi"
        signed = Path(work) / "live.efi"
        record, _ = live_image.authenticated_record(source / live_image.MANIFEST,
                                                     args.trusted_public_key)
        template = live_image.build_details(source, record)["kernel_cmdline_template"]
        command = command_line(template, record["components"]["live.squashfs"]["sha256"],
                               args.live_origin, args.image_origin)
        subprocess.run([
            "ukify", "build", "--config=/dev/null", "--no-sign-kernel",
            "--stub", os.environ["UKIFY_STUB"], "--linux", source / "bzImage",
            "--initrd", source / "initrd", "--cmdline=" + command,
            "--os-release=ID=tiaris-live\nNAME=\"Tiaris Live\"\n",
            "--output", unsigned,
        ], check=True, capture_output=True)
        fd = tool["_open_regular"](args.efi_key, "EFI key", private=True)
        try:
            before = tool["_private_key_identity"](fd)
            subprocess.run([
                "sbsign", "--key", f"/proc/self/fd/{fd}", "--cert", args.efi_certificate,
                "--output", signed, unsigned,
            ], check=True, pass_fds=[fd], capture_output=True)
            tool["_require_stable_private_key"](fd, before)
        finally:
            os.close(fd)
        subprocess.run(["sbverify", "--cert", args.efi_certificate, signed],
                       check=True, capture_output=True)
        signed.chmod(0o444)
        with signed.open("rb") as stream:
            os.fsync(stream.fileno())
        os.link(signed, args.output)
        live_image.sync_directory(args.output.parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "manifest", "efi-key", "efi-certificate", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--live-origin", required=True)
    parser.add_argument("--image-origin", required=True)
    parser.add_argument("--trusted-public-key", required=True)
    try:
        build(parser.parse_args())
    except subprocess.CalledProcessError as error:
        sys.exit(f"Live EFI creation failed at {error.cmd[0]} (exit {error.returncode})")
    except (OSError, KeyError, ValueError, live_image.release["ReleaseError"]) as error:
        sys.exit(f"Live EFI creation failed ({type(error).__name__})")


if __name__ == "__main__":
    main()
