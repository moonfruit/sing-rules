import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "clash-merge.sh"


class ClashMergeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def merge(self):
        return subprocess.run(
            [SCRIPT, "--enable-process", "."],
            cwd=self.work,
            env={**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"},
            capture_output=True,
            text=True,
        )

    def test_unmatched_exclusion_keeps_rules_and_continues(self):
        (self.work / "a.list").write_text("DOMAIN,keep.example\n")
        (self.work / "a.exclude").write_text(r'"absent\.example"')
        (self.work / "b.list").write_text("DOMAIN,drop.example\nDOMAIN,keep.example\n")
        (self.work / "b.exclude").write_text(r'"drop\.example"')

        result = self.merge()

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        first = json.loads((self.work / "a.json").read_text())
        second = json.loads((self.work / "b.json").read_text())
        self.assertEqual(first["rules"], [{"domain": "keep.example"}])
        self.assertEqual(second["rules"], [{"domain": ["keep.example"]}])

    def test_invalid_exclusion_still_fails(self):
        (self.work / "a.list").write_text("DOMAIN,keep.example\n")
        (self.work / "a.exclude").write_text("[\n")

        result = self.merge()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("grep", result.stderr)
