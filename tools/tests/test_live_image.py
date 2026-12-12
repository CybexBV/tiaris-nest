"""Verify publication and staging of a Live image using disposable signing keys."""
import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import sys
from unittest.mock import patch
import unittest


tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / "live_image.py"))
release = tool["release"]
with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    efi = runpy.run_path(str(Path(__file__).resolve().parents[1] / "live_efi.py"))


class LiveImageTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / "source"
        self.image.mkdir()
        for name in tool["LIMITS"]:
            (self.image / name).write_bytes(name.encode() * 64)
        metadata = {
            "schema": "tiaris.live.image-manifest.v1", "architecture": "x86_64-linux",
            "format": "live-squashfs-v1", "live_protocol": 1,
            "manage_source_revision": "a" * 40, "nixpkgs_revision": "b" * 40,
            "kernel_cmdline_template": "quiet tiaris.live_url={live_url}",
            "uki_cmdline_template": "quiet tiaris.live_origin={live_origin} tiaris.live_url={live_url}",
            "trust": {"anchors_sha256": ["e" * 64]},
            "components": {name: tool["component"](self.image / name, limit)
                           for name, limit in tool["LIMITS"].items() if name != "manifest.json"},
        }
        (self.image / "manifest.json").write_bytes(tool["encode"](metadata))
        self.key = self.root / "private"
        self.public = self.make_key(self.key)
        self.manifest = self.root / "manifest"
        self.manifest.write_bytes(tool["sign"](self.image, "a" * 40, "b" * 40, self.key))
        self.target = self.root / "staged"

    @staticmethod
    def make_key(path):
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", path],
                       check=True, capture_output=True)
        return base64.b64encode(release["_manifest_public_der"](path)[-32:]).decode()

    def test_stage_exact_bytes_once(self):
        tool["verify"](self.image, self.manifest, self.public, self.target)
        manifest = self.target / tool["MANIFEST"]
        tool["verify"](self.target, manifest, self.public)
        data = json.loads(manifest.read_bytes())
        for name, info in data["components"].items():
            self.assertEqual(hashlib.sha256((self.target / name).read_bytes()).hexdigest(),
                             info["sha256"])
        with self.assertRaises(ValueError):
            tool["verify"](self.image, self.manifest, self.public, self.target)

    def test_install_keeps_prior_pointer_on_corrupt_replacement(self):
        def install():
            return tool["install"](self.image, self.manifest, self.public, self.target)
        original = install()
        self.assertEqual(original, install())
        pointer = self.target / "current"
        self.assertEqual(pointer.read_text(), original + "\n")
        efi = self.image / "live.efi"
        efi.write_bytes(b"approved")
        self.manifest.write_bytes(tool["sign"](self.image, "a" * 40, "b" * 40, self.key))
        efi.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            install()
        self.assertEqual(pointer.read_text(), original + "\n")
        efi.write_bytes(b"approved")
        updated = install()
        self.assertNotEqual(updated, original)
        self.assertEqual(pointer.read_text(), updated + "\n")
        self.assertTrue((self.target / "images" / original / "bzImage").exists())

    def test_changed_stream_leaves_no_partial_image(self):
        for name in tool["LIMITS"]:
            with self.subTest(component=name):
                source = self.image / name
                original = source.read_bytes()
                source.write_bytes(original[::-1])
                with self.assertRaises(ValueError):
                    tool["verify"](self.image, self.manifest, self.public, self.target)
                self.assertFalse(self.target.exists())
                self.assertFalse(list(self.root.glob(".live-*")))
                source.write_bytes(original)

    def test_trust_is_out_of_band_and_revision_is_signed(self):
        other = self.make_key(self.root / "untrusted")
        with self.assertRaises(release["ReleaseError"]):
            tool["verify"](self.image, self.manifest, other)
        record = json.loads(self.manifest.read_bytes())
        record["manage_revision"] = "0" * 40
        self.manifest.write_bytes(tool["encode"](record))
        with self.assertRaises(release["ReleaseError"]):
            tool["verify"](self.image, self.manifest, self.public, self.target)
        self.assertFalse(self.target.exists())

    def test_efi_cannot_be_added_removed_or_replaced_after_signing(self):
        path = self.image / "live.efi"
        path.write_bytes(b"school signed")
        with self.assertRaises(ValueError):
            tool["verify"](self.image, self.manifest, self.public, self.target)
        self.manifest.write_bytes(tool["sign"](self.image, "a" * 40, "b" * 40, self.key))
        tool["verify"](self.image, self.manifest, self.public, self.target)
        installed = self.target / path.name
        self.assertEqual(installed.read_bytes(), path.read_bytes())
        path.write_bytes(b"unapproved")
        with self.assertRaises(ValueError):
            tool["verify"](self.image, self.manifest, self.public)
        path.unlink()
        with self.assertRaises(ValueError):
            tool["verify"](self.image, self.manifest, self.public)

    def test_efi_boot_uses_stable_root_digest_and_private_https_origin(self):
        def command(origin):
            template = "tiaris.live_origin={live_origin} tiaris.live_url={live_url}"
            return efi["command_line"](template, "a" * 64, origin, "http://nest.test")
        valid = command("https://nest.test:8443")
        self.assertIn("/" + "a" * 64 + "/live.squashfs", valid)
        self.assertIn("tiaris.live_origin=https://nest.test:8443 ", valid)
        for origin in ("http://nest.test", "https://guest@nest.test", "https://nest.test?",
                       "https://nest.test:65536", "https://nest.test/extra", "https://nest.test x"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                command(origin)

    def test_build_without_a_trust_anchor_cannot_be_signed(self):
        path = self.image / "manifest.json"
        record = json.loads(path.read_bytes())
        record["trust"]["anchors_sha256"] = []
        path.write_bytes(tool["encode"](record))
        with self.assertRaises(ValueError):
            tool["sign"](self.image, "a" * 40, "b" * 40, self.key)
