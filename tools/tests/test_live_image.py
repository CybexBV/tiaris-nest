"""Verify publication and staging of a Live image using disposable signing keys."""
import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / "live_image.py"))
release = tool["release"]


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


    def test_build_without_a_trust_anchor_cannot_be_signed(self):
        path = self.image / "manifest.json"
        record = json.loads(path.read_bytes())
        record["trust"]["anchors_sha256"] = []
        path.write_bytes(tool["encode"](record))
        with self.assertRaises(ValueError):
            tool["sign"](self.image, "a" * 40, "b" * 40, self.key)
