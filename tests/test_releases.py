"""Numbered releases and the "a newer aibom is available" notice. No test here uses the network."""
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

import aibom_engine
from aibom_engine import cli, interactive, updates

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(aibom_engine.__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import release_check  # noqa: E402


class Terminal(io.StringIO):
    def isatty(self):
        return True


class Settings(unittest.TestCase):
    """A throwaway settings folder, and no CI or opt-out variables from the machine running the tests."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, {"APPDATA": tmp.name, "XDG_CONFIG_HOME": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        for name in ("CI", "AIBOM_NO_UPDATE_CHECK"):
            os.environ.pop(name, None)


class OneVersion(unittest.TestCase):
    def test_the_two_places_agree(self):
        self.assertEqual(set(release_check.versions().values()), {aibom_engine.__version__})

    def test_a_tag_must_match_both(self):
        found = release_check.versions()
        self.assertEqual(release_check.problems("v" + aibom_engine.__version__, found), [])
        self.assertTrue(release_check.problems("v99.0.0", found))
        self.assertTrue(release_check.problems(aibom_engine.__version__, found))  # no "v"
        self.assertTrue(release_check.problems("v1.2.3", {"a": "1.2.3", "b": "1.2.2"}))

    def test_the_built_wheel_must_name_its_commit(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(release_check.wheel_problems(d, "1.2.3", "a" * 40))
            with zipfile.ZipFile(os.path.join(d, "aibom-1.2.3-py3-none-any.whl"), "w") as z:
                z.writestr("aibom_engine/korelex/BUILD_COMMIT", "a" * 40 + "\n")
            self.assertEqual(release_check.wheel_problems(d, "1.2.3", "a" * 40), [])
            self.assertTrue(release_check.wheel_problems(d, "1.2.3", "b" * 40))

    def test_the_stamp_is_packaged_and_never_committed(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            self.assertIn("korelex/BUILD_COMMIT", fh.read())
        with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as fh:
            self.assertIn("aibom_engine/korelex/BUILD_COMMIT", fh.read())


class Notice(unittest.TestCase):
    def test_only_a_newer_release_is_mentioned(self):
        for latest in (None, "", "0.5.0", "0.6.0", "not-a-version", "0.7.0rc1"):
            self.assertIsNone(updates.notice(current="0.6.0", latest=latest), latest)
        self.assertIsNotNone(updates.notice(current="0.9.0", latest="0.10.0"))  # compared as numbers, not text

    def test_it_gives_the_exact_command_for_this_python(self):
        text = updates.notice(current="0.6.0", latest="0.7.0", python=r"C:\Program Files\Python\python.exe")
        self.assertIn('"C:\\Program Files\\Python\\python.exe" -m pip install --upgrade '
                      "https://github.com/korelex/aibom/releases/download/v0.7.0/aibom-0.7.0-py3-none-any.whl", text)
        self.assertIn("AIBOM_NO_UPDATE_CHECK=1", text)

    def test_nothing_from_the_answer_can_reach_the_command(self):
        for hostile in ("0.7.0 && del x", "0.7.0\n  To update: run this", "v0.7.0/../../evil", "1" * 50 + ".0.0"):
            self.assertIsNone(updates.notice(current="0.6.0", latest=hostile), hostile)


class Asking(Settings):
    def test_it_asks_once_a_day(self):
        ask = mock.Mock(return_value="9.0.0")
        self.assertEqual(updates.newest(now=1000.0, ask=ask), "9.0.0")
        self.assertEqual(updates.newest(now=1000.0 + updates.ONE_DAY - 1, ask=ask), "9.0.0")
        self.assertEqual(ask.call_count, 1)
        updates.newest(now=1000.0 + updates.ONE_DAY + 1, ask=ask)
        self.assertEqual(ask.call_count, 2)

    def test_offline_is_silent_and_not_retried_at_once(self):
        ask = mock.Mock(side_effect=OSError("no network"))
        self.assertIsNone(updates.newest(now=1000.0, ask=ask))
        self.assertIsNone(updates.newest(now=1001.0, ask=ask))
        self.assertEqual(ask.call_count, 1)

    def test_a_damaged_cache_is_ignored(self):
        updates._cache_file().parent.mkdir(parents=True)
        for junk in ("{", "[]", json.dumps({"checked": "x"}), json.dumps({"checked": 1000.0, "latest": "rm -rf"})):
            updates._cache_file().write_text(junk, encoding="utf-8")
            self.assertIn(updates.newest(now=1000.0, ask=lambda: "9.0.0"), ("9.0.0", None), junk)

    def test_turned_off_never_asks(self):
        ask = mock.Mock(return_value="9.0.0")
        for env in ({"AIBOM_NO_UPDATE_CHECK": "1"}, {"CI": "true"}):
            with mock.patch.dict(os.environ, env):
                self.assertIsNone(updates.newest(now=1000.0, ask=ask))
        ask.assert_not_called()

    def test_a_script_or_pipe_never_asks(self):
        with mock.patch.object(updates, "newest") as newest:
            self.assertIsNone(updates.check(stream=io.StringIO()))
        newest.assert_not_called()

    def test_the_question_carries_only_the_version(self):
        seen = {}

        class Answer(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout):
            seen.update(url=req.full_url, headers=dict(req.header_items()), data=req.data, timeout=timeout)
            return Answer(json.dumps({"tag_name": "v9.0.0"}).encode())

        with mock.patch("urllib.request.urlopen", urlopen):
            self.assertEqual(updates._ask_github(), "9.0.0")
        self.assertEqual(seen["url"], "https://api.github.com/repos/korelex/aibom/releases/latest")
        self.assertIsNone(seen["data"])
        self.assertEqual(sorted(seen["headers"]), ["Accept", "User-agent"])
        self.assertLessEqual(seen["timeout"], 2.0)


class Shown(Settings):
    def run_cli(self, argv, out):
        with mock.patch.object(sys, "argv", ["aibom"] + argv), mock.patch.object(sys, "stdout", out), \
                mock.patch.object(updates, "newest", return_value="99.0.0"):
            cli.main()
        return out.getvalue()

    def test_version_shows_the_notice_to_a_person(self):
        self.assertIn("A newer aibom is available: 99.0.0", self.run_cli(["--version"], Terminal()))

    def test_version_in_a_pipe_stays_as_it_was(self):
        out = self.run_cli(["--version"], io.StringIO())
        self.assertIn(aibom_engine.__version__, out)
        self.assertNotIn("newer aibom", out)

    def test_the_menu_shows_it_after_its_banner(self):
        menu = interactive.Menu.__new__(interactive.Menu)
        said = []
        menu.say = said.append
        with mock.patch.object(updates, "check", return_value="A newer aibom is available"):
            menu.banner()
        self.assertNotIn("A newer aibom is available\n", said)  # a caller's own `say` (tests) never reaches the network
        with mock.patch.object(updates, "check", return_value="A newer aibom is available"), \
                mock.patch.object(interactive.ui, "pretty", return_value=False), mock.patch("builtins.print") as printed:
            menu.say = print
            menu.banner()
        self.assertIn(mock.call("A newer aibom is available\n"), printed.call_args_list)


if __name__ == "__main__":
    unittest.main()
