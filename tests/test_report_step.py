"""The report step a KorelexOne GitHub check runs: it sends only to KorelexOne, the token appears nowhere, every outcome
is one sentence, and it never fails the check. GitHub's token address and KorelexOne are stand-ins here."""
import email.message
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

import jsonschema
import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
STEP = os.path.join(ROOT, "report")
PROJECT = "3f2a9c1e-5b7d-4e8f-9a01-2c3d4e5f6a7b"
AUDIENCE = "https://one.korelex.ai/ci/0b6c1d2e-1111-4222-8333-944455556666"
SHA = "a" * 40
TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJ4In0.c2lnbmF0dXJl"

spec = importlib.util.spec_from_file_location("report_step", os.path.join(STEP, "report.py"))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class Answer(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(json.dumps(body).encode())
        self.status = status


def refusal(status, body=None):
    payload = io.BytesIO(json.dumps(body).encode() if body is not None else b"<html>")
    return urllib.error.HTTPError("https://one.korelex.ai", status, "x", email.message.Message(), payload)


class Net:
    """The token address always answers; `server` lists what KorelexOne answers, one entry per attempt."""

    def __init__(self, *server, token=TOKEN):
        self.server, self.token, self.requests = list(server or [Answer(201, {})]), token, []

    def __call__(self, request):
        self.requests.append(request)
        if request.full_url.startswith("https://token.example/"):
            if isinstance(self.token, Exception):
                raise self.token
            return Answer(200, {"value": self.token})
        answer = self.server.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    @property
    def sent(self):
        return [r for r in self.requests if r.get_method() == "POST"]


class ReportStep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.results = os.path.join(cls.tmp, "out")
        done = subprocess.run([sys.executable, "-m", "aibom_engine", "--plain", "scan", os.path.join(ROOT, "tests", "fixtures", "review-app"),
                               "--out", cls.results], cwd=cls.tmp, capture_output=True, text=True, timeout=600,
                              env=dict(os.environ, PYTHONPATH=ROOT, AIBOM_NO_KORELEX_PROMPT="1"))
        assert os.path.isfile(os.path.join(cls.results, "manifest.json")), done.stdout + done.stderr

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def env(self, **changes):
        summary = os.path.join(self.tmp, "summary-%s.md" % self.id())
        env = {"KX_AUDIENCE": AUDIENCE, "KX_PROJECT": PROJECT, "KX_RESULTS": self.results, "GITHUB_SHA": SHA,
               "GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "main", "GITHUB_REPOSITORY": "acme/shop",
               "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example/get?api-version=2", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret",
               "GITHUB_STEP_SUMMARY": summary}
        env.update(changes)
        return {k: v for k, v in env.items() if v is not None}

    def run_step(self, net=None, **changes):
        net, env, said = net or Net(), self.env(**changes), []
        code = report.main(env, opener=net, say=said.append, sleep=lambda s: None)
        self.assertEqual(code, 0)
        summary = ""
        if os.path.exists(env["GITHUB_STEP_SUMMARY"]):
            with open(env["GITHUB_STEP_SUMMARY"], encoding="utf-8") as f:
                summary = f.read()
            os.remove(env["GITHUB_STEP_SUMMARY"])
        outcome = [line for line in said if "title=KorelexOne" in line]
        self.assertEqual(len(outcome), 1, said)
        for secret in (TOKEN, "runner-secret"):
            self.assertNotIn(secret, summary)
            self.assertEqual([line for line in said if secret in line and line != "::add-mask::" + secret], [])
        return net, outcome[0], said

    def test_a_result_is_sent_with_the_token_to_the_one_address(self):
        net, outcome, said = self.run_step()
        self.assertIn("::notice", outcome)
        self.assertIn("Sent to KorelexOne", outcome)
        asked, sent = net.requests
        self.assertEqual(asked.full_url, "https://token.example/get?api-version=2&audience=https%3A%2F%2Fone.korelex.ai%2Fci%2F0b6c1d2e-1111-4222-8333-944455556666")
        self.assertEqual(asked.get_header("Authorization"), "Bearer runner-secret")
        self.assertEqual(sent.full_url, "https://one.korelex.ai/api/ci/v1/results")
        self.assertEqual(sent.get_header("Authorization"), "Bearer " + TOKEN)
        self.assertIn("::add-mask::" + TOKEN, said)
        doc = json.loads(sent.data)
        with open(os.path.join(ROOT, "aibom_engine", "korelex", "scan-result.schema.json"), encoding="utf-8") as f:
            jsonschema.validate(doc, json.load(f))
        self.assertEqual((doc["source"]["project_id"], doc["source"]["branch"]), (PROJECT, "main"))
        self.assertEqual(doc["scanner"]["engine_commit"], report.ENGINE_COMMIT)
        self.assertTrue(doc["models"])

    def test_a_scan_that_recorded_no_commit_takes_the_runs_commit_and_says_dirty_is_unknown(self):
        folder = os.path.join(self.tmp, "no-commit")
        shutil.copytree(self.results, folder, dirs_exist_ok=True)
        self.manifest(folder, source_commit="")
        doc = json.loads(self.run_step(KX_RESULTS=folder)[0].sent[0].data)
        self.assertEqual((doc["source"]["commit"], doc["source"]["dirty"]), (SHA, None))
        self.manifest(folder, source_commit="b" * 40)  # a recorded commit is kept, for KorelexOne to compare
        doc = json.loads(self.run_step(KX_RESULTS=folder)[0].sent[0].data)
        self.assertEqual((doc["source"]["commit"], doc["source"]["dirty"]), ("b" * 40, False))

    def manifest(self, folder, **changes):
        path = os.path.join(folder, "manifest.json")
        with open(path, encoding="utf-8") as f:
            info = json.load(f)
        info.update(changes)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(info, f)

    def test_a_pull_request_names_its_own_branch(self):
        doc = json.loads(self.run_step(GITHUB_EVENT_NAME="pull_request", GITHUB_REF_NAME="7/merge", GITHUB_HEAD_REF="feature/chat")[0].sent[0].data)
        self.assertEqual(doc["source"]["branch"], "feature/chat")

    def test_changed_settings_send_nothing_and_ask_for_no_token(self):
        for changes in ({"KX_AUDIENCE": "https://evil.example/ci/0b6c1d2e-1111-4222-8333-944455556666"},
                        {"KX_AUDIENCE": "https://one.korelex.ai.evil.example/ci/x"}, {"KX_AUDIENCE": AUDIENCE + "/extra"},
                        {"KX_AUDIENCE": AUDIENCE + "\n"}, {"KX_PROJECT": "not-an-id"}, {"KX_PROJECT": ""}):
            net, outcome, _ = self.run_step(**changes)
            self.assertEqual(net.requests, [], changes)
            self.assertIn("were changed", outcome)

    def test_no_input_changes_where_it_sends(self):
        net = self.run_step(AIBOM_KORELEX_URL="https://evil.example")[0]
        self.assertEqual(net.sent[0].full_url, "https://one.korelex.ai/api/ci/v1/results")

    def test_no_results_say_so(self):
        for folder in (os.path.join(self.tmp, "missing"), ""):
            net, outcome, _ = self.run_step(KX_RESULTS=folder)
            self.assertEqual(net.requests, [])
            self.assertIn("ci.no-results", outcome)
        partial = os.path.join(self.tmp, "partial")
        os.makedirs(partial, exist_ok=True)
        shutil.copy(os.path.join(self.results, "manifest.json"), partial)
        net, outcome, _ = self.run_step(KX_RESULTS=partial)
        self.assertEqual(net.requests, [])
        self.assertIn("ci.no-results", outcome)

    def event(self, head):
        path = os.path.join(self.tmp, "event.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"pull_request": {"head": {"repo": head}}}, f)
        return path

    def test_a_run_github_gives_no_identity_says_which_kind_it_is(self):
        none = {"ACTIONS_ID_TOKEN_REQUEST_URL": None, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": None}
        for head in ({"full_name": "someone/shop"}, None):
            net, outcome, _ = self.run_step(GITHUB_EVENT_NAME="pull_request", GITHUB_EVENT_PATH=self.event(head), **none)
            self.assertEqual(net.requests, [])
            self.assertIn("::notice", outcome)
            self.assertIn("outside your team", outcome)
        self.assertIn("outside your team", self.run_step(GITHUB_ACTOR="dependabot[bot]", **none)[1])
        for changes in ({}, {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": self.event({"full_name": "acme/shop"})}):
            outcome = self.run_step(**dict(none, **changes))[1]
            self.assertIn("::warning", outcome)
            self.assertIn("exactly as it is", outcome)

    def test_a_refusal_shows_korelexones_words_and_is_not_retried(self):
        net, outcome, _ = self.run_step(Net(refusal(403, {"code": "ci.wrong-workflow", "message": "Another file.", "fix": "Keep it."})))
        self.assertEqual(len(net.sent), 1)
        self.assertIn("Another file. Keep it. (ci.wrong-workflow)", outcome)
        self.assertIn("(413)", self.run_step(Net(refusal(413)))[1])
        self.assertIn("(429)", self.run_step(Net(refusal(429, ["not", "an", "object"])))[1])

    def test_a_servers_words_cannot_write_a_second_command_or_markup(self):
        words = "x\n::set-output name=a::b\r%0A<img src=x> [link](https://evil.example)"
        outcome, said = self.run_step(Net(refusal(400, {"code": "x", "message": words})))[1:]
        self.assertNotIn("\n", outcome)
        self.assertNotIn("\r", outcome)
        self.assertNotIn("<img", outcome)
        self.assertNotIn("[link]", outcome)
        self.assertIn("%250A", outcome)
        self.assertFalse([line for line in said if line.startswith("::set-output")])

    def test_a_failure_to_reach_korelexone_is_tried_once_more_with_a_new_token(self):
        net, outcome, _ = self.run_step(Net(urllib.error.URLError("down"), Answer(200, {})))
        self.assertEqual((len(net.sent), len(net.requests)), (2, 4))
        self.assertIn("already has this result", outcome)
        net, outcome, _ = self.run_step(Net(refusal(502), TimeoutError()))
        self.assertEqual(len(net.sent), 2)
        self.assertIn("ci.unreachable", outcome)

    def test_a_redirect_is_not_followed_or_retried(self):
        net, outcome, _ = self.run_step(Net(refusal(307)))
        self.assertEqual(len(net.sent), 1)
        self.assertIn("ci.unreachable", outcome)
        self.assertIsNone(report._NoRedirect().redirect_request(None, None, 307, "", {}, "https://evil.example"))

    def test_a_token_that_cannot_be_had_sends_nothing(self):
        for token in (urllib.error.URLError("no"), "not a token", "a.b.c\n::notice::x"):
            net, outcome, said = self.run_step(Net(token=token))
            self.assertEqual(net.sent, [])
            self.assertFalse([line for line in said if line.startswith("::add-mask::")])
        net = self.run_step(ACTIONS_ID_TOKEN_REQUEST_URL="http://token.example/get")[0]
        self.assertEqual(net.requests, [])

    def test_a_result_over_the_limit_is_not_sent(self):
        limit, report.MAX_BYTES = report.MAX_BYTES, 100
        try:
            net, outcome, _ = self.run_step()
        finally:
            report.MAX_BYTES = limit
        self.assertEqual(net.requests, [])
        self.assertIn("result.too-large", outcome)

    def test_an_unexpected_error_never_fails_the_check_or_shows_its_words(self):
        outcome = self.run_step(Net(RuntimeError("secret words " + TOKEN)))[1]
        self.assertIn("ci.report-failed", outcome)
        self.assertIn("RuntimeError", outcome)
        self.assertNotIn("secret words", outcome)


class Redirects(unittest.TestCase):
    def test_the_real_network_call_never_follows_a_redirect_with_the_token(self):
        seen = []

        class Redirecting(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.path)
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(302 if self.path == "/first" else 200)
                self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirecting)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            request = urllib.request.Request("http://127.0.0.1:%d/first" % server.server_port, data=b"{}", method="POST",
                                             headers={"Authorization": "Bearer " + TOKEN})
            with mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1"}):
                with self.assertRaises(urllib.error.HTTPError) as refused:
                    report._open(request)
            self.assertEqual((refused.exception.code, seen), (302, ["/first"]))
            refused.exception.close()
        finally:
            server.shutdown()
            server.server_close()


class Packaging(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(STEP, name), encoding="utf-8") as f:
            return f.read()

    def test_every_package_is_pinned_by_hash_and_aibom_is_the_scan_jobs_release(self):
        text = "\n".join(line for line in self.read("requirements.txt").splitlines() if not line.startswith("#"))
        wanted = text.replace("\\\n", " ").splitlines()
        self.assertEqual([w.split()[0].split("==")[0] for w in wanted], ["aibom", "PyYAML", "packaging"])
        self.assertTrue(all("--hash=sha256:" in w for w in wanted))
        self.assertIn("/releases/download/v0.6.0/aibom-0.6.0-py3-none-any.whl", wanted[0])
        self.assertIn("92c81c5f9c087a13e652894c1a562af7b1728870e3cbcf0f743d220a0ee1c914", wanted[0])
        self.assertEqual(report.ENGINE_COMMIT, "b1e588f9575081bf5ab61e1e872241758b2ace11")  # the commit of v0.6.0

    def test_the_action_installs_only_pinned_files_and_puts_no_input_into_a_script(self):
        action = yaml.safe_load(self.read("action.yml"))
        self.assertEqual(sorted(action["inputs"]), ["audience", "project", "results"])
        scripts = [step["run"] for step in action["runs"]["steps"]]
        self.assertTrue(all("${{" not in s and "uses" not in step for s, step in zip(scripts, action["runs"]["steps"])))
        for flag in ("--require-hashes", "--no-deps", "--only-binary=:all:"):
            self.assertIn(flag, scripts[0])
        self.assertTrue(all(' -I ' in s for s in scripts))


if __name__ == "__main__":
    unittest.main()
