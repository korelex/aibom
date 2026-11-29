"""Checks the release workflow runs before it publishes anything.

Usage:  python scripts/release_check.py v1.2.3
        python scripts/release_check.py v1.2.3 --wheel dist --commit <sha>
The tag must be the version in both pyproject.toml and aibom_engine/__init__.py. With --wheel, the built wheel must
carry that version in its name and the commit in aibom_engine/korelex/BUILD_COMMIT.
"""
import argparse
import os
import re
import sys
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def versions(root=ROOT):
    """The version written in each of the two places."""
    found = {}
    for name, pattern in (("pyproject.toml", r'(?m)^version = "([^"]+)"'),
                          ("aibom_engine/__init__.py", r'(?m)^__version__ = "([^"]+)"')):
        with open(os.path.join(root, name), encoding="utf-8") as fh:
            m = re.search(pattern, fh.read())
        found[name] = m.group(1) if m else None
    return found


def problems(tag, found):
    if not re.match(r"^v\d+\.\d+\.\d+$", tag):
        return ["the tag %r must look like v1.2.3" % tag]
    return ["%s says %s, the tag says %s" % (name, v, tag[1:]) for name, v in found.items() if v != tag[1:]]


def wheel_problems(dist, version, commit):
    name = "aibom-%s-py3-none-any.whl" % version
    path = os.path.join(dist, name)
    if not os.path.isfile(path):
        return ["%s was not built" % name]
    with zipfile.ZipFile(path) as z:
        try:
            stamped = z.read("aibom_engine/korelex/BUILD_COMMIT").decode("ascii").strip()
        except KeyError:
            return ["the wheel has no BUILD_COMMIT"]
    return [] if stamped == commit else ["the wheel says commit %s, expected %s" % (stamped, commit)]


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("tag")
    p.add_argument("--wheel")
    p.add_argument("--commit")
    a = p.parse_args(argv)
    bad = problems(a.tag, versions())
    if not bad and a.wheel:
        bad = wheel_problems(a.wheel, a.tag[1:], a.commit)
    for line in bad:
        print("release check:", line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
