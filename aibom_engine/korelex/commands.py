"""`aibom korelex ...` and the optional offers after a scan and in the menu.

Offers appear only for a person at a terminal (never in CI, a script or a pipe), always with "Not now", and never stop
or fail a scan. AIBOM_NO_KORELEX_PROMPT=1 turns them off."""
import json
import os
import re
import subprocess
import sys

from ..source import SourceError
from . import connection, engine_id
from .result import NotAnAibomFolder, adapt
from .send import SendError, send

RESULT_FILE = "korelex-result.json"
PROJECT_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
NEVER = "Never sent: your code, comments, keys or passwords, or absolute paths."


class Problem(SourceError):
    """A plain sentence for a person. aibom shows it as "Problem: ..." like its other problems."""


def _git(folder, *args):
    try:
        r = subprocess.run(["git", "-C", folder, *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def latest_run(runs_dir="runs"):
    from ..interactive import find_runs
    runs = find_runs(runs_dir, limit=1)
    if not runs:
        raise Problem("There is no finished scan in %s yet. Scan first: aibom scan <folder>" % runs_dir)
    return runs[0]


def build(run_dir, project_id):
    """The result for one project, written next to the scan as korelex-result.json so you can read exactly what is sent."""
    try:
        with open(os.path.join(run_dir, "manifest.json"), encoding="utf-8") as f:
            folder = json.load(f).get("scanned_folder") or ""
    except (OSError, ValueError):
        raise Problem("%s does not hold a finished scan." % run_dir) from None
    branch = dirty = None
    if folder and os.path.isdir(folder):
        branch = _git(folder, "rev-parse", "--abbrev-ref", "HEAD")
        status = _git(folder, "status", "--porcelain")
        dirty = None if status is None else bool(status)
    try:
        doc = adapt(run_dir, project_id=project_id, engine_commit=engine_id(),
                    branch=branch if branch and branch != "HEAD" else None, dirty=dirty)
    except NotAnAibomFolder:
        raise Problem("%s does not hold a finished scan." % run_dir) from None
    path = os.path.join(run_dir, RESULT_FILE)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True, ensure_ascii=False)
    return doc, path


# KorelexOne's own rule for AI packages with known security problems: one problem per package, as serious as its worst
# advisory. aibom counts them the same way, so the numbers here match the project page.
SEVERITY_OF_ADVISORY = {"critical": "high", "high": "high", "medium": "medium", "moderate": "medium", "low": "low"}
ADVISORY_ORDER = ("critical", "high", "medium", "moderate", "low")


def package_problems(doc):
    """The severities of the problems KorelexOne adds for the result's AI packages with known security problems."""
    from .. import db as aibom_db
    data, out = aibom_db.load_db(), []
    for p in doc["packages"]:
        if not (p["name"] and p["version"]):
            continue
        found = aibom_db.vulnerability_check(p["ecosystem"], p["name"], p["version"], db=data)
        if found["status"] != "checked" or not found["advisories"]:
            continue
        worst = min((a["severity"] for a in found["advisories"]),
                    key=lambda s: ADVISORY_ORDER.index(s) if s in SEVERITY_OF_ADVISORY else len(ADVISORY_ORDER))
        out.append(SEVERITY_OF_ADVISORY.get(worst, "medium"))
    return out


def summary(doc, path, sending=True):
    severities = [f["severity"] for f in doc["findings"]] + package_problems(doc)
    vulnerable = len(severities) - len(doc["findings"])
    lines = [("What is sent: " if sending else "What the file holds: ") + "%d AI models, %d AI packages, %d MCP servers and %d model files,"
             % (len(doc["models"]), len(doc["packages"]), len(doc["mcp_servers"]), len(doc["model_files"])),
             "  with their names, versions and file places inside the project.", "  " + (NEVER if sending else NEVER.replace("Never sent", "Never in it")),
             "  KorelexOne will show %d %s: %d to fix first, %d worth fixing." % (len(severities), "problem" if len(severities) == 1 else "problems",
                                                                              severities.count("high"), severities.count("medium"))
             + (" 1 of them is an AI package with known security problems." if vulnerable == 1 else
                " %d of them are AI packages with known security problems." % vulnerable if vulnerable else ""),
             ("  The exact result is saved here, so you can open it first: %s" if sending else "  Saved here: %s") % path]
    if not doc["completeness"]["complete"]:
        lines.append("  Some files could not be read, so KorelexOne will show this result as Incomplete, never as clear.")
    return lines


# -- commands -------------------------------------------------------------------------------------------------------------
def connect(ask=None, say=print):
    """Ask for the key (hidden as you paste it) and keep it. In a script, the key is read from standard input."""
    if ask is not None:
        key = ask.secret("Paste the key from Scan on my computer on your KorelexOne project page:")
        if not isinstance(key, str) or not key.strip():  # Esc or nothing pasted
            return None
    else:
        key = sys.stdin.readline()
    try:
        project = connection.save(key)
    except ValueError as e:
        raise Problem(str(e)) from None
    say("Connected to KorelexOne project %s. The key is kept in %s, readable by you only." % (project, connection.settings_file()))
    say("Send a scan with:  aibom korelex send")
    return project


def disconnect(say=print):
    say("Disconnected: the key is removed from this computer. Cancel it on the project page too if you no longer need it."
        if connection.forget() else "aibom is not connected to KorelexOne.")


def status(say=print):
    current = connection.load()
    say("Connected to KorelexOne project %s (%s)." % (current["project_id"], connection.server()) if current
        else "Not connected. Connect with:  aibom korelex connect")
    say("aibom version code (KorelexOne shows it, and support may ask for it): %s" % engine_id())


def result(run_dir, project_id, out=None, say=print):
    """Write the result file only, to upload by hand. Sends nothing."""
    project_id = str(project_id or "").strip().lower()
    if not PROJECT_ID.match(project_id):
        raise Problem("The project id should look like 3f2a9c1e-5b7d-4e8f-9a01-2c3d4e5f6a7b. Copy it from the project page in KorelexOne.")
    doc, path = build(run_dir or latest_run(), project_id)
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1, sort_keys=True, ensure_ascii=False)
        path = out
    for line in summary(doc, path, sending=False):
        say(line)
    say("Nothing was sent. Upload the file under Scan on my computer on the project page.")
    return path


def send_run(run_dir=None, yes=False, ask=None, say=print):
    """Send one finished scan (the newest by default). The first send shows what is sent and asks first."""
    current = connection.load()
    if current is None:
        raise Problem("aibom is not connected to KorelexOne. Connect first:  aibom korelex connect")
    doc, path = build(run_dir or latest_run(), current["project_id"])
    if not current["seen_result"] and not yes:
        for line in summary(doc, path):
            say(line)
        if ask is None:
            raise Problem("Before the first send, aibom asks you to confirm. Run the same command in a terminal and answer the question, "
                          "or read %s and then add --yes." % path)
        if ask.select("Send it to KorelexOne?", [("Send", "send"), ("Not now", "no")]) != "send":
            say("Not sent.")
            return None
    try:
        answer = send(doc, current["key"])
    except (SendError, ValueError) as e:
        raise Problem(str(e)) from None
    connection.mark_seen()
    say("Sent to KorelexOne%s. It shows on the project page as scanned on a computer." % ("" if answer.get("new") else " (it already had this result)"))
    return answer


# -- the optional offers --------------------------------------------------------------------------------------------------
def offers_allowed():
    from ..interactive import is_interactive
    return is_interactive() and os.environ.get("AIBOM_NO_KORELEX_PROMPT", "") not in ("1", "true", "yes") and not os.environ.get("CI")


def after_scan(run_dir, ask=None, say=print):
    """After a scan, for a person at a terminal: offer to connect (or to send, when connected). Never raises."""
    try:
        if ask is None:
            if not offers_allowed():
                return
            from ..interactive import Prompter
            ask = Prompter()
        say("")
        if connection.load() is None:
            pick = ask.select("Keep this result in KorelexOne? (optional)", [
                ("Connect aibom to KorelexOne (paste a key from your project page)", "connect"), ("Not now", "no")])
            if pick != "connect" or connect(ask, say) is None:
                return
        elif ask.select("Send this result to KorelexOne?", [("Send", "send"), ("Not now", "no")]) != "send":
            return
        send_run(run_dir, ask=ask, say=say)
    except Problem as e:
        say("Problem: %s" % e)
    except KeyboardInterrupt:
        say("")
    except Exception as e:  # an offer never breaks the scan that came before it
        say("aibom could not show the KorelexOne option (%s). Your scan is finished and saved." % type(e).__name__)
