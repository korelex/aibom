"""Optional: send a scan's result to KorelexOne.

aibom works the same without it. Nothing is sent unless you connect aibom with a key made on a KorelexOne project page
and then choose to send. What is sent is a small result built by allow-list (names, versions, file places and
problems): never a line of code, a comment, a key or password, or an absolute path. aibom shows it to you before the
first send.
"""
import hashlib
import pathlib
import re
import subprocess

VERSION = "1.0.0"  # of the result format support in aibom
_PACKAGE = pathlib.Path(__file__).resolve().parents[1]
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


def engine_id() -> str:
    """Which aibom made a result, as 40 hex characters, so KorelexOne can refuse a version with a known problem.

    A release stamps its commit in BUILD_COMMIT. A git checkout gives its commit. Otherwise (for example a zip from
    GitHub) it is a fingerprint of aibom's own files; `aibom --version` shows it either way."""
    stamped = _PACKAGE / "korelex" / "BUILD_COMMIT"
    if stamped.is_file():
        value = stamped.read_text(encoding="ascii", errors="replace").strip()
        if _COMMIT.match(value):
            return value
    try:
        r = subprocess.run(["git", "-C", str(_PACKAGE.parent), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        top = subprocess.run(["git", "-C", str(_PACKAGE.parent), "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=10)
        if (r.returncode == 0 and _COMMIT.match(r.stdout.strip()) and top.returncode == 0
                and pathlib.Path(top.stdout.strip()).resolve() == _PACKAGE.parent):
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    digest = hashlib.sha1()
    for path in sorted(p for p in _PACKAGE.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"):
        digest.update(path.relative_to(_PACKAGE).as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")  # the same on every system
    return digest.hexdigest()
