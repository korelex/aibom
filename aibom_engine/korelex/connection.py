"""The connection to one KorelexOne project: a key kept in your own settings folder, readable by you only.

The key is never taken from the command line (it would stay in your shell history) and never printed back."""
from __future__ import annotations  # aibom supports Python 3.9

import json
import os
import pathlib
import re
import stat
import uuid

KEY = re.compile(r"^kxp_([0-9a-f]{32})_([A-Za-z0-9_-]{43})$")
SERVER = "https://one.korelex.ai"


def settings_dir() -> pathlib.Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(pathlib.Path.home() / "AppData" / "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or str(pathlib.Path.home() / ".config")
    return pathlib.Path(base) / "aibom"


def settings_file() -> pathlib.Path:
    return settings_dir() / "korelex.json"


def project_of(key: str) -> str | None:
    m = KEY.match(key or "")
    return str(uuid.UUID(m.group(1))) if m else None


def server() -> str:
    """https://one.korelex.ai, or for testing on this computer only, AIBOM_KORELEX_URL=http://127.0.0.1:<port>."""
    url = (os.environ.get("AIBOM_KORELEX_URL") or SERVER).rstrip("/")
    if re.match(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$", url) or re.match(r"^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$", url):
        return url
    raise ValueError("AIBOM_KORELEX_URL must be an https:// address, or http:// on this computer only (127.0.0.1 or localhost).")


def load() -> dict | None:
    """{"key", "project_id", "seen_result"} when connected, else None. A damaged file reads as not connected."""
    try:
        data = json.loads(settings_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or project_of(data.get("key", "")) is None:
        return None
    return {"key": data["key"], "project_id": project_of(data["key"]), "seen_result": bool(data.get("seen_result"))}


def save(key: str, seen_result: bool = False) -> str:
    """Keep the key. Returns the project id it is for. Raises ValueError for anything that is not a KorelexOne key."""
    key = key.strip()
    project = project_of(key)
    if project is None:
        raise ValueError("That is not a KorelexOne key. Copy it again from Scan on my computer on the project page; it starts with kxp_.")
    folder = settings_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = settings_file()
    tmp = path.with_suffix(".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)  # yours only, from the first byte (on Windows your profile folder is already yours)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"key": key, "seen_result": seen_result}, f)
    os.replace(tmp, path)
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return project


def mark_seen() -> None:
    current = load()
    if current and not current["seen_result"]:
        save(current["key"], seen_result=True)


def forget() -> bool:
    try:
        settings_file().unlink()
        return True
    except FileNotFoundError:
        return False
