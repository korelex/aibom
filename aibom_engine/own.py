"""aibom's own files are never part of the product being scanned.

Found on a real install: aibom unzipped inside a project and scanned with it reported its own model list (thousands of
names in its data and tests) as the project's models, and `aibom scan .` from aibom's folder scanned aibom itself. Three
kinds of folder are tools, not product, wherever they sit in the scanned folder:

- aibom itself: a folder holding the `aibom_engine` package with a pyproject.toml that names the project "aibom", or the
  folder the running aibom was loaded from;
- a Python environment: a folder with pyvenv.cfg (a virtual environment, whatever its name) or conda-meta;
- aibom's own results: a folder with the manifest.json and merged.json that a scan writes.

A folder that *is* one of these is not scanned at all: `refuse_root` says what to scan instead.
"""
import json
import os
import re

from .safety import SourceError

KINDS = {"aibom": "aibom itself", "environment": "a Python environment", "results": "earlier aibom results"}
_NAME = re.compile(r'^\s*name\s*=\s*["\']aibom["\']\s*$', re.M)
_RUNNING = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the folder `aibom_engine` was loaded from


def _same(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def is_aibom(path):
    if _same(path, _RUNNING) and os.path.isfile(os.path.join(path, "aibom_engine", "__init__.py")):
        return True
    if not os.path.isfile(os.path.join(path, "aibom_engine", "__init__.py")):
        return False
    try:
        with open(os.path.join(path, "pyproject.toml"), encoding="utf-8", errors="replace") as f:
            return bool(_NAME.search(f.read(200_000)))
    except OSError:
        return False


def is_environment(path):
    return os.path.isfile(os.path.join(path, "pyvenv.cfg")) or os.path.isdir(os.path.join(path, "conda-meta"))


def is_results(path):
    manifest = os.path.join(path, "manifest.json")
    if not (os.path.isfile(manifest) and os.path.isfile(os.path.join(path, "merged.json"))):
        return False
    try:
        with open(manifest, encoding="utf-8") as f:
            data = json.loads(f.read(2_000_000))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and "engine_version" in data and "finders" in data


def kind(path):
    """'aibom', 'environment', 'results', or None for a folder that may be part of the product."""
    if is_environment(path):
        return "environment"
    if is_aibom(path):
        return "aibom"
    if is_results(path):
        return "results"
    return None


def refuse_root(root):
    """Raise SourceError when the folder to scan is aibom itself, a Python environment or aibom's results."""
    what = kind(root)
    if what is None:
        return
    parent = os.path.dirname(os.path.abspath(root))
    hint = (" Scan your project's folder instead, for example the folder above this one:  aibom scan \"%s\"" % parent
            if parent and parent != os.path.abspath(root) else " Scan your project's folder instead.")
    raise SourceError({"aibom": "This is aibom's own folder, not your project.",
                       "environment": "This is a Python environment, not your project.",
                       "results": "This folder holds aibom's results from an earlier scan, not your project."}[what] + hint)


def note(skipped):
    """One line for the scan's notes, naming the folders left out and why."""
    if not skipped:
        return None
    shown = ", ".join("%s (%s)" % (rel, KINDS[k]) for rel, k in skipped[:4]) + (" ..." if len(skipped) > 4 else "")
    return ("Left out %d %s that belong%s to tools, not to your product: %s." %
            (len(skipped), "folder" if len(skipped) == 1 else "folders", "s" if len(skipped) == 1 else "", shown))
