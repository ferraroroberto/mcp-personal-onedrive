"""The Streamlit server settings that open an app up, read from every `.streamlit/config.toml` in the repo.

No scanner reads this file: Semgrep has no TOML parser. Each file git lists is parsed, and a file that cannot be
read, or a setting whose value only Streamlit can resolve, is reported as not read, never as clean. A setting
passed another way (a command-line flag, a `STREAMLIT_*` variable, the user's own config file) is not seen.
Vendor-verbatim, part of the folder component `security_rules`; loaded by `security_ratchet.py`.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple, Protocol

TOOL = "streamlit-config"
CATEGORY = "access"
#: Rule id -> severity. CORS off alone is Medium: Streamlit turns it back on while XSRF protection is on.
RULES = {
    "streamlit-xsrf-off": "high",
    "streamlit-cors-off": "medium",
    "streamlit-wildcard-address": "medium",
}
_MESSAGES = {
    "streamlit-xsrf-off": "`enableXsrfProtection = false` lets a page from another site act as the signed-in user. Remove the line.",
    "streamlit-cors-off": "`enableCORS = false` lets any site read this app's answers. Remove the line, or list the allowed "
                          "origins in `corsAllowedOrigins`.",
    "streamlit-wildcard-address": "The app listens on every interface. Set `address = \"127.0.0.1\"`, or put it behind a sign-in "
                                  "and say so.",
}
_SWITCHES = {"enableXsrfProtection": "streamlit-xsrf-off", "enableCORS": "streamlit-cors-off"}
_WILDCARDS = ("0.0.0.0", "::", "[::]", "*")  # security-exempt: the addresses this rule looks for, never bound
_FILE = re.compile(r"(?:^|/)\.streamlit/config\.toml\Z")


class Collector(Protocol):
    """What the reader needs from `security_ratchet._Collector`."""
    def not_read(self, path: str) -> None: ...
    def code(self, tool: str, rule: str, path: str, row: int, severity: str, message: str, *, category: str) -> None: ...


class Hit(NamedTuple):
    rule: str
    row: int


def _row(text: str, key: str) -> int:
    """The line that sets `server.<key>`; 0 when it is written in a way this does not follow (an inline table)."""
    section = ""
    for number, line in enumerate(text.splitlines(), 1):
        bare = line.replace('"', "").replace("'", "").strip()
        if header := re.match(r"\[\s*([\w.]+)\s*\]", bare):
            section = header.group(1)
        elif re.match(rf"{re.escape(key) if section == 'server' else rf'server\s*\.\s*{re.escape(key)}'}\s*=", bare):
            return number
    return 0


def read_config(text: str) -> tuple[list[Hit], bool]:
    """(the settings that open the app up, whether every one could be judged). Invalid TOML raises `TOMLDecodeError`."""
    server = tomllib.loads(text).get("server", {})
    if not isinstance(server, dict):
        return [], False
    hits: list[Hit] = []
    judged = True
    for key, rule in _SWITCHES.items():
        value = server.get(key, True)
        judged = judged and isinstance(value, bool)
        if value is False:
            hits.append(Hit(rule, _row(text, key)))
    address = server.get("address", "")
    # Streamlit reads `env:NAME` from the environment of the machine that runs it.
    judged = judged and isinstance(address, str) and not address.startswith("env:")
    if isinstance(address, str) and address.strip() in _WILDCARDS:
        hits.append(Hit("streamlit-wildcard-address", _row(text, "address")))
    return hits, judged


def scan(root: Path, files: Iterable[str], col: Collector) -> None:
    """Every Streamlit config among `files` (repo-relative) -> findings in `col`."""
    for rel in files:
        path = root / rel
        if not _FILE.search(rel) or not (path.exists() or path.is_symlink()):  # a tracked file deleted in the tree
            continue
        try:
            hits, judged = read_config(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):  # a TOML error and a decoding error are both ValueErrors
            col.not_read(rel)
            continue
        if not judged:
            col.not_read(rel)
        for hit in hits:
            col.code(TOOL, hit.rule, rel, hit.row, RULES[hit.rule], _MESSAGES[hit.rule], category=CATEGORY)
