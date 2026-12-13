import unittest

from release_version import release_version


class ReleaseVersionTests(unittest.TestCase):
    def select(self, message, version="0.1.0"):
        return release_version(message, version, "123", "abcdef0123456789")

    def test_stable_uses_exact_workspace_version(self):
        for version in ("0.0.0", "0.1.0", "10.20.30"):
            with self.subTest(version=version):
                self.assertEqual(
                    self.select(f"release: v{version}\n\nBody", version),
                    ("stable", version),
                )

    def test_only_case_sensitive_head_subject_can_release(self):
        for message in (
            "fix: release: v0.1.0",
            "Release: v0.1.0",
            "docs: example\n\nrelease: v0.1.0",
            "chore: update\nchannel=stable",
        ):
            with self.subTest(message=message):
                self.assertEqual(
                    self.select(message), ("nightly", "0.1.0.r123.gabcdef0")
                )

    def test_nightly_normalizes_prerelease_and_build(self):
        self.assertEqual(
            self.select("feat: change", "1.2.3-rc.1+build"),
            ("nightly", "1.2.3.rc.1.build.r123.gabcdef0"),
        )

    def test_reject_malformed_release(self):
        for subject in (
            "release:",
            "release: 0.1.0",
            "release:v0.1.0",
            "release:  v0.1.0",
            " release: v0.1.0",
            "release: v0.1.0 ",
            "release: V0.1.0",
            "release: v0.1",
            "release: v0.1.0 extra",
            "release: v0.1.0$(id)",
        ):
            with (
                self.subTest(subject=subject),
                self.assertRaisesRegex(ValueError, "exact"),
            ):
                self.select(subject)

    def test_reject_noncanonical_or_unstable_even_when_matching(self):
        for version in (
            "00.1.0",
            "0.01.0",
            "0.1.00",
            "0.1.٠",
            "0.1.0-rc.1",
            "0.1.0+build",
        ):
            with self.subTest(version=version), self.assertRaises(ValueError):
                self.select(f"release: v{version}", version)

    def test_reject_version_mismatch(self):
        with self.assertRaisesRegex(ValueError, "workspace.package.version"):
            self.select("release: v0.1.1")

    def test_reject_multiline_workspace_output(self):
        with self.assertRaises(ValueError):
            self.select("fix: change", "0.1.0\nchannel=stable")
