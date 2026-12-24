"""The vulnerability categories the security ratchet reports on, and which rules read each one.

A category has a rule when a file `<category>.yaml` sits in this folder, when a ruff code is mapped to it, or
when a whole tool belongs to it. A category nothing reads is printed as `NOT CHECKED`, and one whose tool did
not run or did not read a file as `NOT CONFIRMED`, so a count of zero always means "looked, found none".
Vendor-verbatim, part of the folder component `security_rules`; loaded by `security_ratchet.py`.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Protocol


class ScanResult(Protocol):
    """What the report reads from one run: `security_ratchet.Scan`."""
    not_run: dict[str, str]
    unread: dict[str, list[str]]
    skipped: dict[str, list[str]]
    versions: dict[str, str]


class Settings(Protocol):
    """What the report reads from `security_ratchet.Config`."""
    @property
    def tools(self) -> tuple[str, ...]: ...
    @property
    def ruff_rules(self) -> tuple[str, ...]: ...
    @property
    def not_applicable(self) -> dict[str, str]: ...


#: Category id -> what it covers, in report order.
CATEGORIES = {
    "access": "authentication, authorization and exposure",
    "secrets": "secrets, personal and sensitive data",
    "injection": "SQL, shell and code injection",
    "rendering": "cross-site scripting and unsafe rendering",
    "paths": "path, file and archive safety",
    "transport": "TLS and transport",
    "ssrf": "server-side request forgery",
    "deserialization": "unsafe deserialization",
    "supply-chain": "dependency and download integrity",
    "config": "configuration and validation hardening",
    "ai-trust": "AI prompt and content trust",
    "resources": "resource exhaustion",
    "formula": "spreadsheet formula injection",
}
#: A finding whose rule or CWE belongs to none of them (a registry rule, a ruff code a repo added).
OTHER = "other"

RUFF_CATEGORY = {
    "S104": "access",
    "S108": "paths",
    "S301": "deserialization",
    "S302": "deserialization",
    "S323": "transport",
    "S403": "deserialization",
    "S501": "transport",
}
#: Tools that read one category as a whole.
TOOL_CATEGORY = {
    "gitleaks": "secrets",
    "pip-audit": "supply-chain",
    "osv-scanner": "supply-chain",
    "npm-audit": "supply-chain",
}
#: The ratchet's own reader of `.streamlit/config.toml` (`streamlit_config.py`), which always runs: category -> rules.
STREAMLIT_READER = {"access": 3}
#: Left out on purpose in most repos, so their absence is not worth a note on the category's line.
OPTIONAL_TOOLS = ("osv-scanner", "npm-audit")

#: Registry rules name a CWE, not a category.
_CWE_CATEGORY = {
    "access": (208, 284, 285, 287, 288, 290, 294, 306, 346, 347, 348, 352, 620, 862, 863, 942, 1275, 1327, 1385),
    "secrets": (200, 209, 256, 259, 312, 321, 522, 532, 798),
    "injection": (77, 78, 88, 89, 90, 94, 95, 96, 470, 643, 943),
    "rendering": (79, 80, 116, 693, 1021, 1022),
    "paths": (22, 23, 36, 59, 73, 377, 379, 434),
    "transport": (295, 297, 319, 598, 757),
    "ssrf": (441, 918),
    "deserialization": (502,),
    "supply-chain": (353, 494, 829, 1104, 1357, 1395),
    "config": (15, 20, 489, 915),
    "ai-trust": (1426, 1427),
    "resources": (400, 409, 674, 770, 1333),
    "formula": (1236,),
}
_BY_CWE = {number: category for category, numbers in _CWE_CATEGORY.items() for number in numbers}


def category_of_cwe(metadata: object) -> str:
    """The category of a registry finding, from the first CWE in its metadata that has one."""
    cwe = metadata.get("cwe") if isinstance(metadata, dict) else None
    for number in re.findall(r"CWE-(\d+)", " ".join(map(str, cwe)) if isinstance(cwe, list) else str(cwe)):
        if int(number) in _BY_CWE:
            return _BY_CWE[int(number)]
    return OTHER


def rule_files(folder: Path) -> list[Path]:
    """The `<category>.yaml` files; raises `ValueError` when there is none or one is not named after a category."""
    files = sorted(folder.glob("*.yaml"))
    if not files:
        raise ValueError(f"no rule file in {folder.name}/")
    if unknown := [f.name for f in files if f.stem not in CATEGORIES]:
        raise ValueError(f"{', '.join(unknown)}: not named after a category")
    return files


def custom_rules(folder: Path) -> dict[str, str]:
    """Rule id -> category for every rule in the folder; raises `ValueError` on an id used twice."""
    out: dict[str, str] = {}
    for path in rule_files(folder):
        for rule in re.findall(r"^\s*- id:\s*(\S+)", path.read_text(encoding="utf-8"), flags=re.MULTILINE):
            if rule in out:
                raise ValueError(f"rule {rule} is defined twice")
            out[rule] = path.stem
    return out


def _readers(category: str, ruff_rules: Collection[str], custom: Mapping[str, str]) -> dict[str, str]:
    """Tool -> what it reads the category with, whether or not the repo lists the tool."""
    codes = [r for r in ruff_rules if RUFF_CATEGORY.get(r) == category]
    rules = sum(1 for c in custom.values() if c == category)
    out = {"ruff": ", ".join(codes)} if codes else {}
    if rules:
        out["semgrep"] = f"{rules} rule{'s' if rules > 1 else ''}"
    if category in STREAMLIT_READER:
        out["streamlit-config"] = f"{STREAMLIT_READER[category]} rules"
    return out | {tool: "" for tool, owned in TOOL_CATEGORY.items() if owned == category}


def category_lines(tools: Collection[str], ruff_rules: Collection[str], custom: Mapping[str, str],
                   counts: Mapping[tuple[str, bool], int], unconfirmed: Collection[str],
                   not_applicable: Mapping[str, str]) -> list[str]:
    """One report line per category. `counts` is keyed by (category, in the baseline)."""
    lines: list[str] = []
    for category in (*CATEGORIES, OTHER):
        found = counts.get((category, False), 0), counts.get((category, True), 0)
        tally = f"{found[0]} open, {found[1]} baselined"
        if category == OTHER:
            if any(found):
                lines.append(f"{category}: {tally} (a rule that belongs to no category above)")
            continue
        readers = _readers(category, ruff_rules, custom)
        ran = {t: what for t, what in readers.items() if t in tools}
        absent = [t for t in readers if t not in tools and t not in OPTIONAL_TOOLS]
        by = ", ".join(f"{t} {what}".strip() for t, what in ran.items())
        if category in not_applicable:
            state = f"does not apply: {not_applicable[category]}" + (f"; {tally}" if any(found) else "")
        elif failed := [t for t in ran if t in unconfirmed]:
            state = f"NOT CONFIRMED: {', '.join(failed)} did not run or did not read every file; {tally}"
        elif ran:
            state = f"{tally} ({by})" + (f"; NOT CHECKED by {', '.join(absent)}: not listed in tools" if absent else "")
        else:
            why = f"{', '.join(absent)} not listed in tools" if absent else "no rule of this ratchet reads it"
            state = f"NOT CHECKED: {why}" + (f"; {tally} from registry rules" if any(found) else "")
        lines.append(f"{category}: {state}")
    return lines


def scan_lines(scan: ScanResult, cfg: Settings, off: list[str], rules: Path,
               counts: Mapping[tuple[str, bool], int]) -> list[str]:
    """What ran, what was not read, and one line per category."""
    out = [f"security ratchet: {tool}: NOT RUN -- {why} (not checked, not clean)" for tool, why in scan.not_run.items()]
    for tool, files in scan.unread.items():
        out.append(f"security ratchet: {tool}: {len(files)} file(s) NOT READ (a syntax error, a timeout): not checked, not clean:")
        out += [f"  {name}" for name in files]
        out.append("  Fix the file, or name it alone in `exclude` when the scanner does not support its syntax.")
    for tool, names in scan.skipped.items():
        out.append(f"security ratchet: {tool}: no advisory lookup for {', '.join(names)} (not on the package index)")
    if off:
        out.append(f"security ratchet: not listed in tools, not checked: {', '.join(off)}")
    try:
        custom = custom_rules(rules)
    except (OSError, ValueError) as exc:
        return [*out, f"security ratchet: categories NOT CONFIRMED: {exc}"]
    out.append("security ratchet: categories (open = not in the baseline):")
    out += [f"  {line}" for line in category_lines(cfg.tools, cfg.ruff_rules, custom, counts, {*scan.not_run, *scan.unread},
                                                   cfg.not_applicable)]
    versions = ", ".join(f"{t} {v}" for t, v in scan.versions.items())
    return [*out, f"security ratchet: scanner versions: {versions or 'none ran'}"]
