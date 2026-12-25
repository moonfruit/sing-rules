import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from common import optimize_domains

SCRIPT = Path(__file__).resolve().parents[1] / "optimize-rule-sets.py"


class OptimizeDomainsTest(unittest.TestCase):
    def test_fold_exact_and_dotted_suffix(self):
        rule = {"domain": "example.com", "domain_suffix": ".example.com"}
        self.assertEqual(optimize_domains(rule), {"domain_suffix": "example.com"})

    def test_prune_descendants_only_at_label_boundaries(self):
        rule = {
            "domain": ["example.com", "a.b.example.com", "notexample.com", "a.cdn.example.org"],
            "domain_suffix": [
                "example.com",
                ".example.com",
                ".b.example.com",
                "a.b.example.com",
                ".example.org",
                "x.example.org",
                ".notexample.org",
            ],
        }
        result = optimize_domains(rule)
        self.assertEqual(
            result,
            {
                "domain": "notexample.com",
                "domain_suffix": [".example.org", ".notexample.org", "example.com"],
            },
        )
        self.assertEqual(optimize_domains(result), result)

    def test_keep_keyword_and_regex_overlaps(self):
        rule = {
            "domain": ["youtube.exact", "youtube.example"],
            "domain_suffix": [".youtube.example", "match.example"],
            "domain_keyword": "youtube",
            "domain_regex": r"match\.example$",
            "ip_cidr": "192.0.2.0/24",
        }
        self.assertEqual(
            optimize_domains(rule),
            {
                **rule,
                "domain": "youtube.exact",
                "domain_suffix": ["match.example", "youtube.example"],
            },
        )

    def test_finalize_each_rule_independently_and_upgrade_all_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first.json"
            second = Path(tmp) / "second.json"
            rules = [
                {"domain": "example.com", "port": 443},
                {"domain_suffix": ".example.com", "port": 80},
                {"domain": "other.com", "domain_suffix": ".other.com"},
            ]
            process = {"process_name": "example"}
            first.write_text(json.dumps({"version": 1, "rules": rules}))
            second.write_text(json.dumps({"version": 1, "rules": [process]}))

            subprocess.run([sys.executable, SCRIPT, first, second], check=True)

            self.assertEqual(
                json.loads(first.read_text()),
                {
                    "version": 2,
                    "rules": [*rules[:2], {"domain_suffix": "other.com"}],
                },
            )
            self.assertEqual(json.loads(second.read_text()), {"version": 2, "rules": [process]})
