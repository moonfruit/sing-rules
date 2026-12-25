import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "clash-download.sh"


class ClashDownloadTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def download(self, sources):
        (self.work / "sources.txt").write_text(sources)
        return subprocess.run(
            [SCRIPT, "sources.txt"],
            cwd=self.work,
            check=False,
            env={**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
            capture_output=True,
            text=True,
            timeout=30,
        )

    def serve(self, failures):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                if len(requests) <= failures:
                    self.send_error(503)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"DOMAIN,b.example\nDOMAIN,a.example# comment\n")

            def log_message(self, *args, **kwargs):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/rules", requests

    def test_transient_503_retries_then_merges_and_deduplicates(self):
        url, requests = self.serve(failures=1)
        other = self.work / "other"
        other.write_text("DOMAIN,b.example\nDOMAIN,c.example\n")
        result = self.download(f"test {url}\ntest.list {other.as_uri()}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(requests), 2)
        self.assertEqual(
            (self.work / "test.list").read_text(),
            "DOMAIN,a.example\nDOMAIN,b.example\nDOMAIN,c.example\n",
        )

    def test_persistent_503_fails_without_replacing_previous_rules(self):
        url, requests = self.serve(failures=100)
        output = self.work / "test.list"
        output.write_text("DOMAIN,previous.example\n")
        result = self.download(f"test {url}\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertGreater(len(requests), 1)
        self.assertEqual(output.read_text(), "DOMAIN,previous.example\n")

    def test_later_success_cannot_hide_a_failed_or_empty_source(self):
        good = self.work / "good"
        good.write_text("DOMAIN,good.example\n")
        for name, content in [("missing", None), ("empty", ""), ("comments", "# no rules\n  \n")]:
            with self.subTest(name=name):
                bad = self.work / name
                if content is not None:
                    bad.write_text(content)
                result = self.download(
                    f"first {good.as_uri()}\ntest {bad.as_uri()}\ntest {good.as_uri()}\n"
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.work / "first.list").exists())
                self.assertFalse((self.work / "test.list").exists())

    def test_output_stays_in_staging_directory_until_all_sources_succeed(self):
        good = self.work / "good"
        good.write_text("DOMAIN,good.example\n")
        result = self.download(f"../escaped {good.as_uri()}\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "escaped.list").exists())

    def test_tracker_failure_is_not_an_unchanged_preflight(self):
        # 模拟 curl 已耗尽重试，不能把失败当成“内容未变”。
        curl = self.work / "curl"
        curl.write_text("#!/usr/bin/env bash\nexit 22\n")
        curl.chmod(0o755)
        dat = self.work / "dat"
        dat.mkdir()
        subprocess.run(["git", "init", "-q", dat], check=True)
        tracker = dat / "bt-trackers.txt"
        tracker.write_text("https://tracker.example/announce\n")
        result = subprocess.run(
            [SCRIPT.parent / "preflight.sh"],
            cwd=self.work,
            env={**os.environ, "PATH": f"{self.work}{os.pathsep}{os.environ['PATH']}"},
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(tracker.read_text(), "https://tracker.example/announce\n")
        self.assertFalse((self.work / "preflight/v2ray-rules-dat.commit").exists())

    def test_comment_only_fakeip_source_cannot_generate_empty_rules(self):
        source = self.work / "fakeip.list"
        source.write_text("#LAN\n# comment\n")
        result = subprocess.run(
            [SCRIPT.parent / "build-fakeip-filter.sh", source.as_uri()],
            cwd=self.work,
            env={**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"},
            check=False,
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "lan.json").exists())
        self.assertFalse((self.work / "fakeip-bypass.json").exists())
