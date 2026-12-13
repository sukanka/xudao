"""Exercise the release notes CLI against isolated Git histories."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

SCRIPT = Path(__file__).resolve().with_name("release_notes.py")
ZH_CN = Path("docs/i18n/zh-CN")
ZH = json.loads(
    (SCRIPT.parents[2] / ZH_CN / "release-notes.json").read_text(encoding="utf-8")
)


class ReleaseNotesTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": temp.name,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.org")

    def git(self, *args, data=None):
        subprocess.run(
            ["git", *args],
            cwd=self.root,
            env=self.env,
            check=True,
            capture_output=True,
            input=data,
            encoding="utf-8",
        )

    def commit(self, subject):
        self.git("commit", "--allow-empty", "-m", subject)

    def notes(self, tag="v0.1.1", check=True):
        return subprocess.run(
            [sys.executable, SCRIPT, tag],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            encoding="utf-8",
            check=check,
        )

    def sections(self, tag="v0.1.1"):
        text = self.notes(tag).stdout
        self.assertIn(f"# xudao {tag}\n\n## English", text)
        en, zh = text.split(f"## {ZH['language']}\n")
        return en, zh

    def test_first_release_is_bounded_and_localized(self):
        subject = "feat(proxy): [unsafe](https://example.org) @someone"
        commit = (
            "commit refs/heads/main\ncommitter Test <test@example.org> 1234567890 +0000\n"
            f"data {len(subject)}\n{subject}\n\n"
        )
        self.git("fast-import", "--quiet", data=commit * 523)
        self.git("tag", "nightly-20261213")
        self.git("tag", "v0.1.0-rc.1")
        self.git("tag", "v0.1.1")
        en, zh = self.sections()
        self.assertIn("First stable release", en)
        self.assertIn("New features (523)", en)
        self.assertIn("proxy protocols and transports", en)
        self.assertIn(ZH["first"], zh)
        self.assertIn(f"{ZH['feat']} (523)", zh)
        self.assertIn(ZH["proxy"], zh)
        self.assertRegex(zh, r"[\u4e00-\u9fff]")
        self.assertNotIn("New features", zh)
        for section in (en, zh):
            self.assertLess(len(section), 2000)
            self.assertNotIn("unsafe", section)
            self.assertNotIn("@someone", section)
            self.assertIn("https://github.com/sukanka/xudao/commits/v0.1.1", section)
            self.assertIn("/releases/download/v0.1.1/SHA256SUMS", section)
            self.assertIn("sha256sum --ignore-missing -c SHA256SUMS", section)
            for package in (
                "amd64",
                "arm64",
                ".tar.gz",
                ".deb",
                ".rpm",
                ".pkg.tar.zst",
            ):
                self.assertIn(package, section)

    def test_range_uses_highest_reachable_earlier_stable_version(self):
        self.commit("feat(android): old change")
        self.git("tag", "v0.9.0")
        self.commit("fix(dns): old change")
        self.git("tag", "-a", "v0.10.0", "-m", "Previous release")
        self.git("switch", "-c", "unmerged")
        self.commit("feat(cli): unrelated")
        self.git("tag", "v0.10.5")
        self.git("switch", "main")
        self.commit("fix(dns)!: update resolver")
        self.git("tag", "v0.10.3-beta")
        self.git("tag", "v0.10.4+build")
        self.git("tag", "v0.12.0")
        self.git("switch", "-c", "topic")
        self.commit("perf(datapath/ebpf): reduce overhead")
        self.git("switch", "main")
        self.git("merge", "--no-ff", "topic", "-m", "feat(core): merge topic")
        self.commit("feat: add support")
        self.commit("chore(release): publish v0.11.0")
        self.commit("ci(release): prepare packages")
        self.commit("build: bump version to 0.11.0")
        self.commit("docs(release): prepare highlights")
        self.commit("unstructured text")
        self.env.update(
            GITHUB_SERVER_URL="https://git.example.org/",
            GITHUB_REPOSITORY="fork/project",
        )
        en, zh = self.sections("v0.11.0")
        for section in (en, zh):
            self.assertIn(
                "https://git.example.org/fork/project/compare/v0.10.0...v0.11.0",
                section,
            )
            self.assertEqual(section.count("- **"), 3)
        self.assertIn("New features (1)", en)
        self.assertIn("DNS resolution (1)", en)
        self.assertIn("Performance improvements (1)", en)
        self.assertIn(f"{ZH['fix']} (1)", zh)
        self.assertIn(ZH["dns"], zh)
        self.assertIn(ZH["linux"], zh)

    def test_highlights_are_optional_and_per_language_and_version(self):
        self.commit("fix(api): adjust responses")
        english = self.root / "docs/releases"
        translated = self.root / ZH_CN / "releases"
        english.mkdir(parents=True)
        translated.mkdir(parents=True)
        (english / "v0.1.1.md").write_text(
            "- Keep **Markdown**.\nSecond item.\n", encoding="utf-8"
        )
        (translated / "v0.1.0.md").write_text("- Outdated", encoding="utf-8")
        en, zh = self.sections()
        self.assertIn("### Highlights\n\n- Keep **Markdown**.\n- Second item.", en)
        self.assertNotIn(ZH["highlights"], zh)
        self.assertNotIn("Outdated", zh)
        self.assertNotIn("Markdown", zh)
        (translated / "v0.1.1.md").write_text("- Localized item", encoding="utf-8")
        en, zh = self.sections()
        self.assertIn(f"### {ZH['highlights']}\n\n- Localized item", zh)
        self.assertNotIn("Localized item", en)
        self.assertIn(ZH["control"], zh)

    def test_area_list_is_bounded_and_never_echoes_unknown_scopes(self):
        for scope in ("dns", "config", "linux", "android", "proxy", "@someone"):
            self.commit(f"feat({scope}): add support")
        en, zh = self.sections()
        self.assertIn("New features (6)", en)
        self.assertIn("other areas (2)", en)
        self.assertIn(f"{ZH['other']} (2)", zh)
        self.assertNotIn("@someone", en + zh)

    def test_oversized_highlights_fail_before_printing(self):
        self.commit("fix: adjust defaults")
        path = self.root / ZH_CN / "releases/v0.1.1.md"
        path.parent.mkdir(parents=True)
        path.write_text("x" * 8001, encoding="utf-8")
        result = self.notes(check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Highlights exceed", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_housekeeping_only_still_has_release_notes(self):
        self.commit("chore: initial release")
        self.git("tag", "v0.1.0")
        self.commit("chore(release): cut stable release")
        self.commit("release: v0.1.1")
        en, zh = self.sections()
        self.assertIn("No changes matched", en)
        self.assertIn(ZH["empty"], zh)
        self.assertIn("/compare/v0.1.0...v0.1.1", zh)

    def test_rejects_non_stable_tags(self):
        for tag in ("nightly-123", "v0.1.1-rc1", "v0.1.1+build", "v0.1", "../v1.2.3"):
            with self.subTest(tag=tag):
                result = self.notes(tag, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("vX.Y.Z", result.stderr)
