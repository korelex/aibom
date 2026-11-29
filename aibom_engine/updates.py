"""Tell you when a newer aibom has been released. It only tells you: it never downloads or installs anything.

It asks GitHub for the newest release of korelex/aibom, at most once a day, and only when you run `aibom --version`
or open the guided menu in a terminal. Never during a scan, never in CI or a script, and never when
AIBOM_NO_UPDATE_CHECK=1. The question sends nothing about you or your code: it is one read of a public address. If
there is no network, it says nothing.
"""
from __future__ import annotations  # aibom supports Python 3.9

import json
import os
import re
import sys
import time
import urllib.request

from . import __version__

LATEST = "https://api.github.com/repos/korelex/aibom/releases/latest"
RELEASES = "https://github.com/korelex/aibom/releases"
TAG = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")  # only plain release numbers; anything else is ignored
ONE_DAY = 24 * 60 * 60
TIMEOUT = 2.0  # seconds; a slow network never holds up the command for long


def turned_off() -> bool:
    if os.environ.get("AIBOM_NO_UPDATE_CHECK", "").strip().lower() in ("1", "true", "yes"):
        return True
    return bool(os.environ.get("CI"))  # CI runners set CI=true


def _number(text):
    m = TAG.match((text or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def _cache_file():
    from .korelex.connection import settings_dir
    return settings_dir() / "update-check.json"


def _read_cache(now):
    try:
        data = json.loads(_cache_file().read_text(encoding="utf-8"))
        if 0 <= now - float(data["checked"]) < ONE_DAY:
            return True, data.get("latest")
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return False, None


def _write_cache(now, latest):
    try:
        path = _cache_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"checked": now, "latest": latest}), encoding="utf-8")
    except OSError:
        pass


def _ask_github():
    req = urllib.request.Request(LATEST, headers={"Accept": "application/vnd.github+json", "User-Agent": "aibom/" + __version__})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 (a fixed https address)
        data = json.loads(r.read(65536).decode("utf-8"))
    if data.get("draft") or data.get("prerelease"):
        return None
    n = _number(data.get("tag_name"))
    return "%d.%d.%d" % n if n else None


def newest(now=None, ask=_ask_github):
    """The newest released version as "1.2.3", or None when it is not known (offline, turned off, or a bad answer).

    The answer, or the fact that there was none, is kept for a day, so being offline costs at most one short wait a day."""
    if turned_off():
        return None
    now = time.time() if now is None else now
    fresh, latest = _read_cache(now)
    if not fresh:
        try:
            latest = ask()
        except Exception:  # offline, blocked, rate-limited or a strange answer: say nothing
            latest = None
        _write_cache(now, latest)
    return latest if _number(latest) else None


def notice(current=__version__, latest=None, python=None):
    """The lines to show when `latest` is newer than `current`, else None. The commands are built here from the version
    number alone, never taken from the answer."""
    new, old = _number(latest), _number(current)
    if not new or not old or new <= old:
        return None
    version = "%d.%d.%d" % new
    wheel = "%s/download/v%s/aibom-%s-py3-none-any.whl" % (RELEASES, version, version)
    py = python or sys.executable or "python"
    if " " in py:
        py = '"%s"' % py
    return ("A newer aibom is available: %s (you have %s). What changed: %s/tag/v%s\n"
            "  To update:  %s -m pip install --upgrade %s\n"
            "  Or in the folder you installed aibom from:  git pull, then  python -m pip install .\n"
            "  aibom never updates itself. Turn this check off with AIBOM_NO_UPDATE_CHECK=1."
            % (version, current, RELEASES, version, py, wheel))


def check(stream=None):
    """The notice for this computer, or None. Only when a person is at a terminal."""
    stream = stream if stream is not None else sys.stdout
    try:
        if not (stream and stream.isatty()):
            return None
    except (AttributeError, ValueError):
        return None
    return notice(latest=newest())
