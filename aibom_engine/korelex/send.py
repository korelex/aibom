"""Send one result to KorelexOne over HTTPS with the project key. Nothing else is sent: no file, no folder name beyond
what the result holds, no information about this computer.

urllib is used on purpose: it follows the computer's proxy settings (HTTPS_PROXY, and the system setting on Windows and
macOS), which many companies require."""
from __future__ import annotations  # aibom supports Python 3.9

import json
import ssl
import urllib.error
import urllib.request

from .connection import server

TIMEOUT = 60
# Refusals KorelexOne gives before it reads the result. After a broken upload, asking again with an empty body brings
# these back at once, so the person sees the real reason instead of a network error.
EARLY_REFUSALS = ("key.unknown", "rate.limited")


class SendError(Exception):
    """A plain sentence for a person, from KorelexOne's own words when it answered."""


def _request(body: bytes, key: str) -> urllib.request.Request:
    return urllib.request.Request(server() + "/api/scan/v1/results", data=body, method="POST",
                                  headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                           "User-Agent": "aibom"})


def _said(error: urllib.error.HTTPError) -> dict:
    """KorelexOne's answer to a refusal, or {} when it cannot be read (for example, the connection broke)."""
    try:
        said = json.loads(error.read(64 * 1024) or b"{}")
    except (ValueError, OSError):
        return {}
    return said if isinstance(said, dict) else {}


def _sentence(said: dict, status) -> str:
    return "%s %s (%s)" % (said["message"], said.get("fix", ""), said.get("code", status))


def _early_refusal(key: str) -> str | None:
    """After a broken upload, ask once more with an empty body. KorelexOne checks the key before it reads anything,
    so a refused key (or the hourly limit) is answered at once. Returns that answer, or None for anything else."""
    try:
        with urllib.request.urlopen(_request(b"{}", key), timeout=TIMEOUT, context=ssl.create_default_context()):
            return None
    except urllib.error.HTTPError as e:
        said = _said(e)
        return _sentence(said, e.code) if said.get("message") and said.get("code") in EARLY_REFUSALS else None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def send(doc: dict, key: str) -> dict:
    """Returns KorelexOne's answer: result_id, sha256, project_id, and whether it was new."""
    body = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
    try:
        with urllib.request.urlopen(_request(body, key), timeout=TIMEOUT, context=ssl.create_default_context()) as response:
            answer = json.loads(response.read(64 * 1024) or b"{}")
            answer["new"] = response.status == 201
            return answer
    except urllib.error.HTTPError as e:
        said = _said(e)
        if said.get("message"):
            raise SendError(_sentence(said, e.code)) from None
        refused = _early_refusal(key)  # the answer was cut off: ask once more for the reason
        if refused:
            raise SendError(refused) from None
        raise SendError("KorelexOne could not save the result (error %s). Try again in a few minutes. "
                        "If it keeps happening, tell us." % e.code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        refused = _early_refusal(key)  # the upload broke: a refused key closes the connection before reading it all
        if refused:
            raise SendError(refused) from None
        reason = getattr(e, "reason", e)
        raise SendError("aibom could not reach KorelexOne (%s). Check your internet connection or your company's proxy, "
                        "then try again." % reason) from None
