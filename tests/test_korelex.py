"""Optional KorelexOne connection: the result holds facts only and fits the published format; the key is kept for you
only and never taken from the command line; the first send shows what is sent and asks; offers appear only for a
person at a terminal and never break a scan. The server here is a small local stand-in that records what it gets."""
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import jsonschema

from aibom_engine import korelex
from aibom_engine.korelex import commands, connection, send

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "review-app")
SCHEMA = os.path.join(ROOT, "aibom_engine", "korelex", "scan-result.schema.json")
PROJECT = "3f2a9c1e-5b7d-4e8f-9a01-2c3d4e5f6a7b"
KEY = "kxp_" + PROJECT.replace("-", "") + "_" + "Ab3_-" * 8 + "Ab3"


class Ask:
    """Answers questions from a list, and records them."""

    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def select(self, message, choices):
        self.asked.append(message)
        return self.answers.pop(0)

    def secret(self, message):
        self.asked.append(message)
        return self.answers.pop(0)


class Recorder(http.server.BaseHTTPRequestHandler):
    got = []
    status = 201
    answer = {"result_id": "r1", "sha256": "0" * 64, "project_id": PROJECT, "trust_label": "member-computer"}

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Recorder.got.append((self.path, self.headers.get("Authorization"), json.loads(body)))
        payload = json.dumps(Recorder.answer).encode()
        self.send_response(Recorder.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class KorelexTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="aibom-korelex-")
        cls.run_dir = os.path.join(cls.tmp, "run")
        env = dict(os.environ, AIBOM_NO_KORELEX_PROMPT="1", PYTHONPATH=ROOT)
        done = subprocess.run([sys.executable, "-m", "aibom_engine", "--plain", "scan", FIXTURE, "--out", cls.run_dir, "--quiet"],
                              cwd=cls.tmp, env=env, capture_output=True, text=True, timeout=600)
        assert done.returncode in (0, 3), done.stdout + done.stderr
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="aibom-settings-")
        self.env = mock.patch.dict(os.environ, {"APPDATA": self.home, "XDG_CONFIG_HOME": self.home,
                                                "AIBOM_KORELEX_URL": "http://127.0.0.1:%d" % self.server.server_port})
        self.env.start()
        Recorder.got, Recorder.status = [], 201
        self.said = []

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def say(self, text):
        self.said.append(text)

    # -- the result ------------------------------------------------------------------------------------------------------
    def test_the_result_fits_the_format_and_holds_no_line_of_code(self):
        doc, path = commands.build(self.run_dir, PROJECT)
        with open(SCHEMA, encoding="utf-8") as f:
            jsonschema.validate(doc, json.load(f))
        self.assertEqual(doc["source"]["project_id"], PROJECT)
        self.assertTrue(doc["models"] and doc["findings"])
        text = json.dumps(doc)
        lines = set()
        for folder, _, files in os.walk(FIXTURE):
            for name in files:
                with open(os.path.join(folder, name), encoding="utf-8", errors="ignore") as f:
                    lines |= {line.strip() for line in f if len(line.strip()) >= 12 and (
                        "(" in line or "=" in line or line.strip().startswith(("import ", "from ", "def ", "#", "//")))}  # code, not a bare name
        self.assertTrue(lines)
        for line in lines:  # no line of the scanned project's code, comments or config, in any field
            self.assertNotIn(line, text)
            self.assertNotIn(json.dumps(line)[1:-1], text)
        self.assertNotIn(os.path.abspath(FIXTURE).replace("\\", "/"), text.replace("\\\\", "/"))
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f), doc)  # the file you can read is exactly what is sent

    def test_this_aibom_has_an_id_for_korelexone(self):
        self.assertRegex(korelex.engine_id(), r"^[0-9a-f]{40}$")

    # -- the key ---------------------------------------------------------------------------------------------------------
    def test_a_key_is_kept_for_you_only_and_names_its_project(self):
        self.assertEqual(connection.save(" %s \n" % KEY), PROJECT)
        self.assertEqual(connection.load()["project_id"], PROJECT)
        if os.name != "nt":
            self.assertEqual(os.stat(connection.settings_file()).st_mode & 0o777, 0o600)
        self.assertTrue(connection.forget())
        self.assertIsNone(connection.load())

    def test_anything_that_is_not_a_key_is_refused(self):
        for bad in ("", "sk-abc", "kxp_123", KEY + "x", KEY.replace("kxp_", "kxk_")):
            with self.assertRaises(ValueError):
                connection.save(bad)
        self.assertIsNone(connection.load())

    def test_only_https_or_this_computer(self):
        for url, ok in (("https://one.korelex.ai", True), ("http://127.0.0.1:8765", True), ("http://localhost", True),
                        ("http://one.korelex.ai", False), ("http://10.0.0.5:8000", False), ("ftp://x", False), ("https://x/a?b", False)):
            with mock.patch.dict(os.environ, {"AIBOM_KORELEX_URL": url}):
                if ok:
                    self.assertEqual(connection.server(), url)
                else:
                    self.assertRaises(ValueError, connection.server)

    def test_the_key_is_never_an_argument_on_the_command_line(self):
        done = subprocess.run([sys.executable, "-m", "aibom_engine", "korelex", "connect", KEY], cwd=self.tmp,
                              env=dict(os.environ, PYTHONPATH=ROOT), capture_output=True, text=True, timeout=120)
        self.assertNotEqual(done.returncode, 0)
        self.assertIsNone(connection.load())

    # -- sending ---------------------------------------------------------------------------------------------------------
    def test_the_first_send_shows_what_is_sent_and_needs_a_yes(self):
        connection.save(KEY)
        with self.assertRaises(commands.Problem):
            commands.send_run(self.run_dir, say=self.say)  # no person to ask
        self.assertEqual(Recorder.got, [])
        self.assertTrue(any(line.startswith("What is sent:") for line in self.said))
        self.assertIsNone(commands.send_run(self.run_dir, ask=Ask("no"), say=self.say))
        self.assertEqual(Recorder.got, [])
        commands.send_run(self.run_dir, ask=Ask("send"), say=self.say)
        [(path, auth, body)] = Recorder.got
        self.assertEqual((path, auth), ("/api/scan/v1/results", "Bearer " + KEY))
        self.assertEqual(body["source"]["project_id"], PROJECT)
        commands.send_run(self.run_dir, say=self.say)  # after the first yes, no question
        self.assertEqual(len(Recorder.got), 2)

    def test_korelexones_own_words_are_shown_when_it_refuses(self):
        connection.save(KEY)
        Recorder.status = 401
        Recorder.answer = {"code": "key.unknown", "message": "The key is not one KorelexOne knows, or it was cancelled.",
                           "fix": "Create a new key."}
        try:
            with self.assertRaisesRegex(commands.Problem, "cancelled.*Create a new key.*key.unknown"):
                commands.send_run(self.run_dir, yes=True, say=self.say)
        finally:
            Recorder.answer = {"result_id": "r1", "sha256": "0" * 64, "project_id": PROJECT, "trust_label": "member-computer"}

    def test_nothing_is_sent_without_a_connection(self):
        with self.assertRaisesRegex(commands.Problem, "not connected"):
            commands.send_run(self.run_dir, yes=True, say=self.say)
        self.assertEqual(Recorder.got, [])

    def test_result_writes_a_file_and_sends_nothing(self):
        out = os.path.join(self.home, "r.json")
        commands.result(self.run_dir, PROJECT, out, say=self.say)
        self.assertTrue(os.path.isfile(out) and Recorder.got == [])
        with self.assertRaises(commands.Problem):
            commands.result(self.run_dir, "not-a-project", out, say=self.say)

    # -- the offers ------------------------------------------------------------------------------------------------------
    def test_after_a_scan_not_now_does_nothing(self):
        ask = Ask("no")
        commands.after_scan(self.run_dir, ask=ask, say=self.say)
        self.assertEqual(len(ask.asked), 1)  # nothing else is asked
        self.assertIsNone(connection.load())
        self.assertEqual(Recorder.got, [])

    def test_after_a_scan_you_can_connect_and_send_in_one_go(self):
        ask = Ask("connect", KEY, "send")
        commands.after_scan(self.run_dir, ask=ask, say=self.say)
        self.assertEqual(connection.load()["project_id"], PROJECT)
        self.assertEqual(len(Recorder.got), 1)
        self.assertIn("Keep this result in KorelexOne? (optional)", ask.asked[0])

    def test_when_connected_the_offer_is_to_send(self):
        connection.save(KEY, seen_result=True)
        ask = Ask("send")
        commands.after_scan(self.run_dir, ask=ask, say=self.say)
        self.assertEqual(ask.asked, ["Send this result to KorelexOne?"])
        self.assertEqual(len(Recorder.got), 1)

    def test_an_offer_never_breaks_the_scan(self):
        connection.save(KEY, seen_result=True)
        Recorder.status = 500
        Recorder.answer = {}
        try:
            commands.after_scan(self.run_dir, ask=Ask("send"), say=self.say)  # must not raise
        finally:
            Recorder.answer = {"result_id": "r1", "sha256": "0" * 64, "project_id": PROJECT, "trust_label": "member-computer"}
        self.assertTrue(any(line.startswith("Problem:") for line in self.said))

    def test_an_unexpected_error_in_an_offer_never_breaks_the_scan(self):
        connection.save(KEY, seen_result=True)
        with mock.patch.object(commands, "build", side_effect=RuntimeError("boom")):
            commands.after_scan(self.run_dir, ask=Ask("send"), say=self.say)  # must not raise
        self.assertTrue(any(line.startswith("Could not offer KorelexOne") for line in self.said))
        self.assertEqual(Recorder.got, [])

    def test_a_value_that_looks_like_a_key_is_withheld_not_sent(self):
        from aibom_engine.korelex.result import _Cleaner
        c = _Cleaner()
        self.assertIsNone(c.keep("identifier", "sk-proj-" + "Ab1x9QzR" * 6))
        self.assertEqual(c.keep("identifier", "gpt-4o"), "gpt-4o")
        self.assertEqual(c.withheld, 1)

    def test_no_offer_in_ci_a_script_or_when_turned_off(self):
        with mock.patch("aibom_engine.interactive.is_interactive", return_value=True):
            self.assertTrue(commands.offers_allowed() or "CI" in os.environ)
            for env in ({"CI": "true"}, {"AIBOM_NO_KORELEX_PROMPT": "1"}):
                with mock.patch.dict(os.environ, env):
                    self.assertFalse(commands.offers_allowed())
        with mock.patch("aibom_engine.interactive.is_interactive", return_value=False):
            self.assertFalse(commands.offers_allowed())

    def test_a_scan_in_a_script_asks_nothing_and_keeps_its_exit_code(self):
        out = os.path.join(self.home, "scan")
        done = subprocess.run([sys.executable, "-m", "aibom_engine", "--plain", "scan", FIXTURE, "--out", out, "--fail-on", "high"],
                              cwd=self.tmp, env=dict(os.environ, PYTHONPATH=ROOT), capture_output=True, text=True, timeout=600,
                              stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 3)
        self.assertNotIn("KorelexOne", done.stdout)


class SendModuleTest(unittest.TestCase):
    def test_an_unreachable_server_is_said_plainly(self):
        with mock.patch.dict(os.environ, {"AIBOM_KORELEX_URL": "http://127.0.0.1:9"}):
            with self.assertRaisesRegex(send.SendError, "Could not reach KorelexOne"):
                send.send({"a": 1}, KEY)


if __name__ == "__main__":
    unittest.main()
