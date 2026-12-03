"""A release that needs newer update code names a stepping stone (RELEASES.md,
"Minimum source release")."""

import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

REPOSITORY = Path(__file__).resolve().parents[2]
TOOL = REPOSITORY / "tools" / "nest-release.py"
PUBLISHED = REPOSITORY / "tools/tests/fixtures/production-origin/v0.2.99/tiaris-nest-release.json"


def release(version, minimum=None, stone=None):
    """The published 0.2.99 manifest renumbered: structurally a release of
    `version` (its signatures are not checked here)."""
    manifest = json.loads(PUBLISHED.read_text().replace("0.2.99", version))
    if minimum is not None:
        manifest["appliance_release_v1"]["minimum_source_release"] = minimum
    if stone is not None:
        manifest["stepping_stone"] = stone
    return manifest


class SteppingStoneTests(unittest.TestCase):
    def setUp(self):
        self.api = runpy.run_path(str(TOOL))
        self.error = self.api["ReleaseError"]
        self.identities = self.api["_release_manifest_artifact_identities"]

    def test_a_requirement_needs_an_older_stepping_stone_that_meets_it(self):
        stone = json.loads(PUBLISHED.read_text())
        _, own, stone_messages = self.identities(stone)
        version, identities, messages = self.identities(release("0.2.101", "0.2.99", stone))
        self.assertEqual(version, "0.2.101")
        # The stepping stone's signatures are checked with the release's own.
        self.assertEqual(len(messages), 2 * len(stone_messages))
        self.assertEqual(messages[-len(stone_messages):], stone_messages)
        self.assertEqual(set(identities), set(own))
        for manifest, reason in (
            (release("0.2.101", "0.2.99"), "names no stepping stone"),
            (release("0.2.101", None, stone), "needs the release's minimum source release"),
            (release("0.2.101", "0.2.100", stone), "older than the required release"),
            (release("0.2.101", "0.2.99", release("0.2.101")), "not older"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(self.error, reason):
                self.identities(manifest)
        elsewhere = copy.deepcopy(stone)
        elsewhere["installer_iso_template_v3"]["manage_origin"] = "https://beta.tiaris.com"
        with self.assertRaisesRegex(self.error, "same Management origin"):
            self.identities(release("0.2.101", "0.2.99", elsewhere))
        # A requirement is always below the release's own number.
        with self.assertRaisesRegex(self.api["appliance_v3"].ContractError, "earlier release"):
            self.identities(release("0.2.101", "0.2.101", stone))

    def test_stepping_stones_chain_but_not_endlessly(self):
        oldest = json.loads(PUBLISHED.read_text())
        chain = release("0.2.120", "0.2.110", release("0.2.110", "0.2.99", oldest))
        _, _, messages = self.identities(chain)
        self.assertEqual(len(messages), 3 * len(self.identities(oldest)[2]))
        deep = oldest
        for index, version in enumerate(("0.2.100", "0.2.101", "0.2.102", "0.2.103")):
            deep = release(version, ("0.2.99", "0.2.100", "0.2.101", "0.2.102")[index], deep)
        with self.assertRaisesRegex(self.error, "nested too deeply"):
            self.identities(deep)

    def test_the_stepping_stone_is_the_newest_release_an_older_nest_may_install(self):
        choose = self.api["_stepping_stone_for"]
        r1 = json.loads(PUBLISHED.read_text())
        # The first release that needs 0.2.99: the newest published release is the stone.
        self.assertIs(choose(r1, "0.2.99"), r1)
        # Later releases with the same requirement keep the stone of the newest one.
        r2 = release("0.2.101", "0.2.99", r1)
        self.assertIs(choose(r2, "0.2.99"), r1)
        # A newer requirement: Nests in between may install r2 itself.
        self.assertIs(choose(r2, "0.2.101"), r2)
        # A release with an older requirement than the new one is a stone too.
        older_need = release("0.2.101", "0.2.50", r1)
        self.assertIs(choose(older_need, "0.2.99"), older_need)
        # Development releases count by their number.
        dev = release("0.2.99-dev.2")
        self.assertIs(choose(dev, "0.2.99"), dev)
        with self.assertRaisesRegex(self.error, "publish 0.2.100 first"):
            choose(r1, "0.2.100")
        with self.assertRaisesRegex(self.error, "no published release meets"):
            choose(release("0.2.101", "0.2.99"), "0.2.99")

    def test_the_setting_is_one_stable_release_or_nothing(self):
        read = self.api["_minimum_source_release"]
        with tempfile.TemporaryDirectory() as directory:
            setting = Path(directory) / "minimum-source-release"
            self.assertIsNone(read(setting))
            setting.write_text("# comment\n\n")
            self.assertIsNone(read(setting))
            setting.write_text("# comment\n0.2.205\n")
            self.assertEqual(read(setting), "0.2.205")
            for bad in ("0.2.205-dev.1\n", "v0.2.205\n", "0.2.205\n0.2.206\n", "0.2\n"):
                setting.write_text(bad)
                with self.subTest(bad=bad), self.assertRaises(self.error):
                    read(setting)
        # The checkout's own setting reads.
        read()


if __name__ == "__main__":
    unittest.main()
