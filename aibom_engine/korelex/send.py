"""Send one result to KorelexOne over HTTPS with the project key. Nothing else is sent: no file, no folder name beyond
what the result holds, no information about this computer."""
import json
import ssl
import urllib.error
import urllib.request

from .connection import server

TIMEOUT = 60


class SendError(Exception):
    """A plain sentence for a person, from KorelexOne's own words when it answered."""


def send(doc: dict, key: str) -> dict:
    """Returns KorelexOne's answer: result_id, sha256, project_id, and whether it was new."""
    body = json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(server() + "/api/scan/v1/results", data=body, method="POST",
                                     headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                              "User-Agent": "aibom"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=ssl.create_default_context()) as response:
            answer = json.loads(response.read(64 * 1024) or b"{}")
            answer["new"] = response.status == 201
            return answer
    except urllib.error.HTTPError as e:
        try:
            said = json.loads(e.read(64 * 1024) or b"{}")
        except ValueError:
            said = {}
        if said.get("message"):
            raise SendError("%s %s (%s)" % (said["message"], said.get("fix", ""), said.get("code", e.code))) from None
        raise SendError("KorelexOne answered %s. Try again later." % e.code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        reason = getattr(e, "reason", e)
        raise SendError("Could not reach KorelexOne (%s). Check your internet connection and try again." % reason) from None
