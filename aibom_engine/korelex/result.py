"""A finished aibom scan to a KorelexOne result (`scan-result/1.0.0`), by allow-list.

Every field is copied one by one from a known place and checked against the format's own pattern. A value that does
not fit, or that looks like a secret, is left out and counted in `completeness.withheld`, which makes the result
Incomplete rather than silently smaller. No aibom output file is forwarded: `aibom.cdx.json`, `merged.json` and
`findings.json` hold lines of code. aibom's own key detector and redactor are reused, so the result recognises exactly
the keys the scan does.
"""
import hashlib
import json
import pathlib
import re

from .. import credentials, redact
from ..db import load_db
from . import VERSION as __version__

CONTRACT = pathlib.Path(__file__).resolve().parent / "scan-result.schema.json"
SCHEMA = json.loads(CONTRACT.read_text(encoding="utf-8"))
RULE = {k: (re.compile(v["pattern"]), v["maxLength"]) for k, v in SCHEMA["$defs"].items() if k in ("identifier", "label", "path")}
ENV = re.compile(SCHEMA["$defs"]["mcp_server"]["properties"]["env_names"]["items"]["pattern"])
FORMAT = re.compile(SCHEMA["$defs"]["model_file"]["properties"]["format"]["pattern"])
COMMIT = re.compile(r"[0-9a-f]{40}")
LIMITS = SCHEMA["properties"]["limits"]["items"]["enum"]
RULES = set(SCHEMA["$defs"]["finding"]["properties"]["rule"]["enum"])
OUTPUT_FILES = ("manifest.json", "merged.json", "packages.json", "mcp.json", "credentials.json", "modelfiles.json", "flags.json")
PROBLEM_FILES = ("mcp.json", "packages.json", "credentials.json", "modelfiles.json")
REASONS = (("time limit", "time-limit"), ("failed", "check-failed"), ("could not be read", "check-failed"), ("too many", "too-many-items"))


def fingerprint(rule, subject, file):
    """KorelexOne recomputes this from the same three values and refuses a result where they differ."""
    return hashlib.sha256(json.dumps([rule, subject, file]).encode("utf-8")).hexdigest()


class NotAnAibomFolder(Exception):
    """The folder does not hold a finished aibom scan. Carries no file content."""


class _Cleaner:
    def __init__(self):
        self.withheld = 0

    def keep(self, kind, value):
        """The value when it has the allowed shape and does not look like a secret; otherwise None, counted."""
        if value in (None, ""):
            return None
        pattern, longest = RULE[kind]
        text = str(value)
        if len(text) > longest or not pattern.search(text) or redact.redact(text) != text or self.secret(text):
            self.withheld += 1
            return None
        return text

    @staticmethod
    def secret(text):
        return any(f["how"] == "format" for f in credentials._scan_text(text, "name.txt", ""))

    def place(self, file, line):
        return {"file": self.keep("path", file), "line": max(0, int(line or 0))}


def _load(folder, name):
    path = pathlib.Path(folder) / name
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise NotAnAibomFolder(name) from None


def adapt(folder, *, project_id, engine_commit, branch=None, dirty=None, extra_reasons=(), not_read=0):
    """The result document for one aibom output folder."""
    for name in OUTPUT_FILES:
        if not (pathlib.Path(folder) / name).is_file():
            raise NotAnAibomFolder(name)
    c = _Cleaner()
    info = _load(folder, "manifest.json")
    reasons = set(extra_reasons)
    for why in info.get("incomplete") or []:
        reasons.add(next((code for words, code in REASONS if words in str(why)), "unknown"))

    unparsed = sum(len(_load(folder, f).get("problems", [])) for f in PROBLEM_FILES)
    if unparsed:  # behaviour 16: a file that could hold a finding and was not read makes the result incomplete
        reasons.add("file-not-parsed")
        not_read += unparsed

    def places(rows):
        seen = list(dict.fromkeys((r["file"], r.get("line") or 0) for r in rows if r.get("file")))
        return [c.place(*p) for p in seen[:10]], len(seen)

    models = []
    for m in _load(folder, "merged.json"):
        if m["tier"] == "rejected":
            continue
        live = [e for e in m["evidence"] if e.get("use") == "live"] or m["evidence"]
        shown, total = places(live)
        models.append({"name": c.keep("identifier", m["name"]), "role": m.get("role") if m.get("role") in ("used", "listed") else "other",
                       "confidence": m["tier"], "evidence": m.get("evidence_level") or "unknown", "places": shown, "places_total": total})

    packages = []
    for p in _load(folder, "packages.json")["packages"]:
        if p["left_out"]:
            continue
        shown, total = places([e for e in p["calls"] + p["imports"] + p["evidence"] if not e.get("left_out")])
        packages.append({"ecosystem": p["ecosystem"], "name": c.keep("identifier", p["name"]), "version": c.keep("identifier", p["version"]),
                         "direct": p["direct"], "evidence": p["evidence_level"], "places": shown, "places_total": total})

    servers, by_ref = [], {}
    for s in _load(folder, "mcp.json")["servers"]:
        if s["left_out"]:
            continue
        released = s["ecosystem"] in ("npm", "pypi", "docker")  # any other "package" is a URL or a path
        name = c.keep("label", s["name"])
        by_ref[s["ref"]] = name
        env = [e for e in s["env_keys"] if len(e) <= 64 and ENV.search(e) and not c.secret(e) and redact.redact(e) == e]
        c.withheld += len(s["env_keys"]) - len(env)
        servers.append({"name": name, "transport": s["transport"], "ecosystem": s["ecosystem"] or "none",
                        "package": c.keep("identifier", s["package"]) if released else None,
                        "version": c.keep("identifier", s["version"]) if released else None,
                        "pinned": s["pinned"], "env_names": env[:50], "enabled": s["enabled"], "place": c.place(s["file"], s["line"])})

    files = []
    for f in _load(folder, "modelfiles.json")["files"]:
        kind = (f["format"] or "").strip()
        files.append({"file": c.keep("path", f["file"]), "format": kind if len(kind) <= 48 and FORMAT.search(kind) else "",
                      "status": f["status"], "location": f["location"]})

    findings, seen = [], {}
    for f in _load(folder, "flags.json")["flags"]:
        if f["rule"] not in RULES:  # a rule this contract does not know yet: counted, never sent as free text
            c.withheld += 1
            continue
        category = f["category"]
        if category == "mcp":
            subject = by_ref.get(f["ref"])  # the server's name, never "server: name of the setting"
        elif category == "model":
            subject = c.keep("identifier", f["subject"])
        elif category == "secret":
            subject = c.keep("label", f["subject"])
        else:
            subject = None  # the file itself, which is already the place
        place = c.place(f["file"], f["line"]) if f["file"] else {"file": None, "line": 0}
        mark = fingerprint(f["rule"], subject, place["file"])
        seen[mark] = seen.get(mark, 0) + 1
        if seen[mark] > 10000:
            continue
        findings.append({"rule": f["rule"], "severity": f["severity"], "subject": subject, "place": place, "fingerprint": mark,
                         "occurrence": seen[mark]})

    for rows, key in ((models, "models"), (packages, "packages"), (servers, "mcp_servers"), (files, "model_files"), (findings, "findings")):
        cap = SCHEMA["properties"][key]["maxItems"]
        if len(rows) > cap:
            del rows[cap:]
            reasons.add("result-trimmed")

    meta = load_db().get("meta") or {}
    commit = info.get("source_commit") or ""
    if not_read and not reasons:
        reasons.add("unknown")  # a caller-reported unread file without a reason still never reads as complete
    return {
        "schema": "scan-result/1.0.0",
        "scanner": {"engine_commit": engine_commit, "engine_version": info["engine_version"], "connector_version": __version__,
                    "model_data_date": str(meta.get("built"))[:10], "advisory_data_date": str((meta.get("vulnerabilities") or {}).get("fetched"))[:10]},
        "source": {"project_id": project_id, "commit": commit if COMMIT.fullmatch(commit) else None,
                   "branch": c.keep("identifier", branch), "dirty": dirty, "files": info["files"]},
        # KorelexOne also counts not_read and withheld, so a withheld name alone makes the result Incomplete.
        "completeness": {"complete": not reasons, "reasons": sorted(reasons), "not_read": not_read, "withheld": c.withheld},
        "models": models, "packages": packages, "mcp_servers": servers, "model_files": files, "findings": findings, "limits": LIMITS,
    }
