"""Whether the security contract test is filled, for the security ratchet.

A scanner rule sees a code shape; the contract test proves behaviour (docs/ratchets/safety/security-ratchet.md,
"Contract tests"). This module reads the test file and names what is left unfilled. It cannot tell
whether a filled check drives the app's own code: the review does. Vendor-verbatim, part of the folder
component `security_rules`; loaded by `security_ratchet.py`.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from pathlib import Path

CONTRACT_FILE = "tests/api/security/test_security_contract.py"
CONTRACT_TEMPLATE = CONTRACT_FILE + ".template"
#: Each control and the check in tests/api/security/_security_contract.py that proves it.
CONTRACT_CHECKS = {
    "redirect": "assert_redirect_to_metadata_refused",
    "replay": "assert_replayed_delivery_refused",
    "ticket": "assert_ticket_single_use",
    "prompt": "assert_untrusted_content_kept_apart",
    "approval": "assert_action_waits_for_approval",
    "body": "assert_oversized_body_refused",
}
#: What `require_contract = true` covers. Any other control blocks only where `require_controls` names it, so a
#: control added here never fails a repo that filled the contract before it existed.
REQUIRED_CONTROLS = ("redirect", "replay", "ticket")
CONTRACT_EXEMPT_MARK = "security-contract-exempt:"
#: A template line left unfilled: a `# FILL:` comment or a `"FILL: ..."` placeholder string.
_FILL_LINE = re.compile(r"#\s*FILL:|[\"']FILL:")
_CONTRACT_EXEMPT = re.compile(r"security-contract-exempt:\s*([a-z]+)\s*:\s*(\S.*)?")


def required_controls(require_contract: bool, named: object, error: type[Exception]) -> tuple[str, ...]:
    """The controls whose gap blocks; raises `error` when `require_controls` is not a list of known ones."""
    if not isinstance(named, list) or not all(isinstance(c, str) and c in CONTRACT_CHECKS for c in named):
        raise error(f"[security_ratchet] require_controls must list some of {', '.join(CONTRACT_CHECKS)}")
    return tuple(c for c in CONTRACT_CHECKS if c in named or (require_contract and c in REQUIRED_CONTROLS))


def _file_gaps(root: Path) -> tuple[list[str] | None, list[str], set[str]]:
    """The contract file's lines (None when it could not be read), what is wrong with the file as a whole, and the controls it exempts."""
    path = root / CONTRACT_FILE
    if not path.is_file():
        source = CONTRACT_TEMPLATE if (root / CONTRACT_TEMPLATE).is_file() else f"{CONTRACT_TEMPLATE} (vendor it first)"
        return None, [f"{CONTRACT_FILE} is missing: rename {source} to it and fill it"], set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"{CONTRACT_FILE} cannot be read: {exc}"], set()
    gaps = [f"{CONTRACT_FILE}:{n} still holds a FILL: line" for n, line in enumerate(lines, 1) if _FILL_LINE.search(line)]
    exempt: set[str] = set()
    for n, line in enumerate(lines, 1):
        match = _CONTRACT_EXEMPT.search(line)
        if not match:
            continue
        control, reason = match.group(1), match.group(2)
        if control not in CONTRACT_CHECKS:
            gaps.append(f"{CONTRACT_FILE}:{n} exempts an unknown control {control!r} (one of {', '.join(CONTRACT_CHECKS)})")
        elif not reason:
            gaps.append(f"{CONTRACT_FILE}:{n} exempts {control} with no reason")
        else:
            exempt.add(control)
    return lines, gaps, exempt


def contract_gaps(root: Path, required: Collection[str] = tuple(CONTRACT_CHECKS)) -> tuple[list[str], list[str]]:
    """What keeps the contract test from proving the `required` controls, and the gaps of the other controls.

    A fault of the file itself (missing, unreadable, a `FILL:` line, a bad marker) counts for the first list.
    """
    lines, gaps, exempt = _file_gaps(root)
    others: list[str] = []
    if lines is None:
        return gaps, others
    text = "\n".join(lines)
    for control, check in CONTRACT_CHECKS.items():
        if control not in exempt and not re.search(rf"\b{check}\(", text):
            (gaps if control in required else others).append(
                f"{CONTRACT_FILE} neither calls {check} nor carries `{CONTRACT_EXEMPT_MARK} {control}: <reason>`")
    return gaps, others


def report_contract(root: Path, required: Collection[str]) -> bool:
    """Print the contract test's state; True when a gap blocks (a `required` control, or the file it lives in)."""
    gaps, others = contract_gaps(root, required)
    if not gaps and not others:
        print(f"security ratchet: contract test filled ({CONTRACT_FILE})")
        return False
    if not required:
        gaps, others = [], [*gaps, *others]
    for label, found in (("BLOCKING", gaps),
                         ("reported, not blocking until require_contract or require_controls covers it", others)):
        if found:
            print(f"security ratchet: contract test NOT FILLED ({label}):")
            print("\n".join(f"  {gap}" for gap in found))
    print(f"  Fill each FILL: line with this app's own code path, and mark a control the app does not have "
          f"`{CONTRACT_EXEMPT_MARK} <{'|'.join(CONTRACT_CHECKS)}>: <reason>` "
          "(docs/ratchets/safety/security-ratchet.md, \"Contract tests\").")
    return bool(gaps)
