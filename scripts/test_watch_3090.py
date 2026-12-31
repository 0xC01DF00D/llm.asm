#!/usr/bin/env python3
"""Offline tests for scripts/watch_3090.py against a mock HTTP appliance."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
WATCH = os.path.join(HERE, "watch_3090.py")
sys.path.insert(0, HERE)
import watch_3090  # noqa: E402

TOKEN = "0" * 31 + "1"


def good_debug(**over):
    dbg = {
        "model": "qwen4-35b-a3b", "arch": "qwen4exp", "kv_mode": 2, "pos": 128,
        "max_seq": 65536, "layers": 41, "experts": 256, "hdim": 256,
        "nhead": 16, "nkv": 2, "gqa": 3, "attn": 10, "kv_mb": 1014,
        "wts_mb": 19910, "tps": 151.2, "peak_tps": 153.0, "gen": 128,
        "turns": 1, "inf": 0, "mtp": 0, "lookup": 1, "rounds": 32, "acc": 48,
        "logseq": 40, "net": 1, "net_stage": 10,
        "net_id": 0x812510EC, "net_xid": 0x641, "tun": [6, 6, 6, 6],
    }
    dbg.update(over)
    return dbg


class Handler(BaseHTTPRequestHandler):
    state = {"dbg": good_debug(), "log": "Qwen> hello\n" * 4}

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(401)
            self.end_headers()
            return
        if self.path == "/debug":
            body = json.dumps(self.state["dbg"]).encode()
        elif self.path == "/log":
            body = self.state["log"].encode()
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class WatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        cls.url = "http://127.0.0.1:%d" % cls.port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Handler.state = {"dbg": good_debug(), "log": "Qwen> hello\n" * 4}

    def run_watch(self, *args, timeout=20):
        return subprocess.run([sys.executable, WATCH, "--url", self.url,
                               "--token", TOKEN] + list(args),
                              capture_output=True, text=True, timeout=timeout)

    def test_decode(self):
        d = watch_3090.decode(good_debug())
        self.assertEqual(d["net_pci"], "10ec:8125")
        self.assertEqual(d["net_xid_hex"], "0x641")
        self.assertEqual(d["attn_name"], "dec_gqa8")
        self.assertEqual(d["kv_name"], "int8")
        self.assertEqual(d["net_stage_name"], "up")
        self.assertEqual(d["accept_pct"], 150.0)
        self.assertEqual(watch_3090.fmt_pci(0x808615B8), "15b8:8086")

    def test_once_pass(self):
        r = self.run_watch("--once")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS arch", r.stdout)
        self.assertIn("kv_mode", r.stdout)
        self.assertNotIn("kv_mode", [l.split()[1] for l in r.stdout.splitlines()
                                     if l.startswith("PASS") or l.startswith("FAIL")])
        self.assertIn("10ec:8125", r.stdout)
        self.assertIn("checks passed", r.stdout)
        self.assertIn("Qwen> hello", r.stdout)

    def test_once_fail_mtp_expectation(self):
        r = self.run_watch("--once", "--expect-mtp", "1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL mtp", r.stdout)

    def test_once_expect_kv_mode(self):
        r = self.run_watch("--once", "--expect-kv-mode", "1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL kv_mode (fp16 KV)", r.stdout)
        r = self.run_watch("--once", "--expect-kv-mode", "2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS kv_mode (int8 KV)", r.stdout)

    def test_once_fail_kv_and_net(self):
        Handler.state["dbg"] = good_debug(kv_mode=1, net=0, net_stage=2,
                                          net_id=0, net_xid=0)
        r = self.run_watch("--once")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL net (NIC up)", r.stdout)
        self.assertIn("BAR aperture unmapped", r.stdout)

    def test_once_unauthorized(self):
        r = subprocess.run([sys.executable, WATCH, "--url", self.url,
                            "--token", "f" * 32, "--once"],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 2)

    def test_once_log_tail_zero(self):
        r = self.run_watch("--once", "--log-tail", "0")
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("/log (last", r.stdout)

    def test_poll_jsonl_and_log_delta(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "debug.jsonl")
            log = os.path.join(d, "console.log")
            p = subprocess.Popen([sys.executable, WATCH, "--url", self.url,
                                  "--token", TOKEN, "--interval", "0.15",
                                  "--out", out, "--log-out", log, "--quiet"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                time.sleep(0.5)
                Handler.state["log"] += "Qwen> world\n"
                Handler.state["dbg"]["logseq"] += len("Qwen> world\n")
                time.sleep(0.5)
            finally:
                p.terminate()
                p.wait(timeout=10)
            lines = [json.loads(x) for x in open(out).read().splitlines()]
            self.assertGreaterEqual(len(lines), 2)
            self.assertIn("_t", lines[0])
            self.assertEqual(lines[0]["kv_mode"], 2)
            text = open(log).read()
            self.assertEqual(text.count("Qwen> hello"), 4)
            self.assertEqual(text.count("Qwen> world"), 1)


if __name__ == "__main__":
    unittest.main()
