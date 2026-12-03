"""Send one finished scan to KorelexOne from GitHub Actions, trusted through GitHub's signed identity token.

Runs in a job that checks out nothing. It reads the files the scan job saved, builds the same facts-only result that
`aibom korelex send` builds, asks GitHub for a token for this project and sends both. The address is fixed, redirects
are not followed, the token is never printed or written to a file, and the check never turns red: every outcome is one
plain sentence in the log and the job summary."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SERVER = "https://one.korelex.ai"
AUDIENCE_PREFIX = "https://one.korelex.ai/ci/"
# The aibom that the check file's scan job runs: the 0.6.1 release that requirements.txt installs. Change them together.
ENGINE_COMMIT = "70aa94880dfac54a38c679080de33b5ba4feef9a"
MAX_BYTES = 8 * 1024 * 1024  # the most KorelexOne accepts
TIMEOUT = 60
ATTEMPTS = 2

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
SHA = re.compile(r"^[0-9a-f]{40}\Z")
TOKEN = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\Z")

CHANGED_FILE = "Use the check file from KorelexOne exactly as it is, then run the check again."
NO_RESULTS = ("The scan finished without results, so nothing was sent. The run's log on GitHub says why. "
              "Fix what the log reports, then run the check again. (ci.no-results)")
FROM_OUTSIDE = ("GitHub doesn't let this run sign in, so nothing was sent. This is normal for a pull request from "
                "someone outside your team or from Dependabot. The result is on GitHub, and your main branch check sends "
                "it to KorelexOne after the merge. (ci.no-token)")
NOT_ALLOWED = "GitHub did not let this run sign in, so nothing was sent. " + CHANGED_FILE + " (ci.no-token)"
UNREACHABLE = ("KorelexOne could not be reached, so this run's result was not saved there. Your check is not affected. "
               "The next run sends a new result. If it keeps happening, tell us. (ci.unreachable)")
FAILED = ("Something unexpected went wrong while sending the result, so nothing was sent. Your check is not affected. "
          "Tell us, with a link to this run. It holds no code. (ci.report-failed)")


class Stop(Exception):
    """The end of the step, with the sentence to show."""

    def __init__(self, message, level="warning"):
        super().__init__(message)
        self.message, self.level = message, level


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect is an error here: the token goes to one address only


def _open(request):
    return urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT)


def _from_outside(env):
    if env.get("GITHUB_ACTOR") == "dependabot[bot]":
        return True
    if not env.get("GITHUB_EVENT_NAME", "").startswith("pull_request"):
        return False
    try:
        with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            head = json.load(f)["pull_request"]["head"]["repo"]
        return head is None or head["full_name"] != env.get("GITHUB_REPOSITORY")
    except (OSError, KeyError, TypeError, ValueError):
        return False


def build_body(results, project, env):
    """The bytes to send, from the scan job's files."""
    from aibom_engine.korelex.result import NotAnAibomFolder, adapt

    pull_request = env.get("GITHUB_EVENT_NAME", "").startswith("pull_request")
    branch = env.get("GITHUB_HEAD_REF" if pull_request else "GITHUB_REF_NAME") or None
    try:
        doc = adapt(results, project_id=project, engine_commit=ENGINE_COMMIT, branch=branch)
    except NotAnAibomFolder:
        raise Stop(NO_RESULTS) from None
    source = doc["source"]
    if source["commit"]:
        source["dirty"] = False  # aibom records a commit only when the files it read are that commit's
    else:
        # The files differ from the commit in a way git reports, for example line endings. The runner checked out
        # exactly GITHUB_SHA, so that is the commit; whether the files are unchanged stays unknown.
        sha = env.get("GITHUB_SHA", "")
        source["commit"] = sha if SHA.match(sha) else None
    body = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_BYTES:
        raise Stop("The result is larger than KorelexOne accepts, so nothing was sent. Scan the product's own folder, "
                   "then run the check again. (result.too-large)")
    return body


def get_token(audience, env, opener, say):
    url = env["ACTIONS_ID_TOKEN_REQUEST_URL"]
    if not url.startswith("https://"):
        raise Stop(FAILED)
    url += ("&" if "?" in url else "?") + "audience=" + urllib.parse.quote(audience, safe="")
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"],
                                                   "User-Agent": "aibom-report"})
    with opener(request) as response:
        token = json.loads(response.read(64 * 1024))["value"]
    if not isinstance(token, str) or not TOKEN.match(token):
        raise Stop(FAILED)
    say("::add-mask::" + token)  # the runner hides it from every later line of the log
    return token


def _said(error):
    """KorelexOne's own words for a refusal. The status and code alone when it sent none."""
    try:
        answer = json.loads(error.read(64 * 1024))
        words = [str(answer[k]) for k in ("message", "fix") if answer.get(k)]
        code = str(answer.get("code") or error.code)
    except (OSError, ValueError, TypeError, AttributeError):
        words, code = [], str(error.code)
    return "%s (%s)" % (" ".join(words) or "KorelexOne did not accept the result, so nothing was saved.", code)


def deliver(body, audience, env, opener, say, sleep):
    for attempt in range(1, ATTEMPTS + 1):
        try:
            token = get_token(audience, env, opener, say)  # a token works once, so every attempt asks for its own
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
            if attempt == ATTEMPTS:
                raise Stop(NOT_ALLOWED) from None
            sleep(5)
            continue
        request = urllib.request.Request(SERVER + "/api/ci/v1/results", data=body, method="POST",
                                         headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                                                  "User-Agent": "aibom-report"})
        try:
            with opener(request) as response:
                if response.status == 201:
                    return "Sent to KorelexOne. Open the project to see it."
                if response.status == 200:
                    return "KorelexOne already has this result."
                raise Stop(UNREACHABLE)
        except urllib.error.HTTPError as e:
            if e.code < 500:
                if e.code < 400:
                    raise Stop(UNREACHABLE) from None
                raise Stop(_said(e)) from None
        except (urllib.error.URLError, OSError):
            pass
        if attempt < ATTEMPTS:
            sleep(5)
    raise Stop(UNREACHABLE)


def run(env, opener, say, sleep):
    audience, project = env.get("KX_AUDIENCE", ""), env.get("KX_PROJECT", "")
    if not (audience.startswith(AUDIENCE_PREFIX) and UUID.match(audience[len(AUDIENCE_PREFIX):]) and UUID.match(project)):
        raise Stop("The check file's settings for KorelexOne were changed, so nothing was sent. " + CHANGED_FILE)
    results = env.get("KX_RESULTS", "")
    if not results or not os.path.isfile(os.path.join(results, "manifest.json")):
        raise Stop(NO_RESULTS)
    if not (env.get("ACTIONS_ID_TOKEN_REQUEST_URL") and env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")):
        if _from_outside(env):
            raise Stop(FROM_OUTSIDE, "notice")
        raise Stop(NOT_ALLOWED)
    return deliver(build_body(results, project, env), audience, env, opener, say, sleep)


def _plain(text):
    """One line that a server's words cannot turn into a workflow command or markup."""
    return re.sub(r"[\x00-\x1f\x7f<>`\[\]]+", " ", text).strip()[:600]


def show(message, level, env, say):
    message = _plain(message)
    say("::%s title=KorelexOne::%s" % (level, message.replace("%", "%25")))
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as f:
                f.write("## KorelexOne\n\n%s\n" % message)
        except OSError:
            pass


def main(env=None, opener=_open, say=None, sleep=time.sleep):
    """Always returns 0: sending never changes whether the check passed."""
    env = os.environ if env is None else env
    say = say or (lambda line: print(line, flush=True))
    try:
        message, level = run(env, opener, say, sleep), "notice"
    except Stop as stop:
        message, level = stop.message, stop.level
    except Exception as e:  # noqa: BLE001  only the kind of error: its words could hold anything
        message, level = "%s (%s)" % (FAILED, type(e).__name__), "warning"
    show(message, level, env, say)
    return 0


if __name__ == "__main__":
    sys.exit(main())
