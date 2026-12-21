import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
WORKFLOW = SCRIPTS.parents[1] / ".github" / "workflows" / "android.yml"


def script_blocks(text: str) -> list[str]:
    """Return the literal `script: |` blocks from a workflow."""
    lines = text.splitlines()
    blocks = []
    for index, line in enumerate(lines):
        if line.strip() != "script: |":
            continue
        indent = len(line) - len(line.lstrip())
        block = []
        for follow in lines[index + 1 :]:
            if follow.strip() and len(follow) - len(follow.lstrip()) <= indent:
                break
            block.append(follow)
        blocks.append("\n".join(block))
    return blocks


class WorkflowScriptTests(unittest.TestCase):
    def test_emulator_runner_splits_each_script_line(self):
        # reactivecircus/android-emulator-runner v2.38.0 parses `script` line
        # by line and runs each line in its own `sh -c`, so a trailing
        # backslash cannot join arguments onto the next line.
        blocks = script_blocks(WORKFLOW.read_text(encoding="utf-8"))
        self.assertTrue(blocks)
        for block in blocks:
            for line in block.splitlines():
                with self.subTest(line=line):
                    self.assertFalse(line.rstrip().endswith("\\"))

    def test_instrumentation_arguments_share_one_line(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        marker = "sh .github/scripts/android_instrumentation.sh"
        self.assertEqual(text.count(marker), 1)
        line = next(line for line in text.splitlines() if marker in line)
        self.assertIn("target/android/xudao-debug.apk", line)
        self.assertIn("target/android/xudao-vpn-debug-androidTest.apk", line)
        self.assertIn("io.xudao.android", line)
