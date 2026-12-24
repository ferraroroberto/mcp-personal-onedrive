"""Where every gate ratchet keeps its baseline: `.ratchets/<name>.json`, so the repo root holds no debt records.

Each ratchet loads this sibling to resolve its baseline path. A ratchet from before the folder kept
the file at the root as `.<name>-ratchet-baseline.json`; the first run of a newer copy moves it into
`.ratchets/` and says so, and the move must be committed. There is never a second copy: when both
exist, `resolve` names them and returns None, and the ratchet exits 2 with both left untouched.

Adopters wrote the old default out in `.fleet.toml` (`baseline = ".<name>-ratchet-baseline.json"`);
`configured` reads that value as the new default, so an existing table needs no edit. Any other
`baseline` value is a deliberate choice and is used as written, with no move.

It also holds the warn-first switch: a rule a ratchet ships after the package's 1.0.0 is listed in
`WARN_FIRST` and reports as a warning, never a failure, until the repo names it in the table's
`switch_on` list. The security ratchet never uses it: a new security rule fails at once.

And it answers which shared `src/` helpers the repo takes from the pinned `fleet-helpers` package
instead of holding a copy, for the ratchets that would otherwise look for the copy.

Vendor-verbatim (manifest key `ratchet_baseline`), stdlib-only, no import of any ratchet.
Mechanism: docs/ratchets/general/ratchet-catalog.md in project-scaffolding.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path, PurePosixPath

FOLDER = ".ratchets"
#: The `[<name>_ratchet]` key a repo lists a warn-first rule under to make it fail like any other.
SWITCH_ON = "switch_on"
#: The package `src/__init__.py` puts on the app's own `src` path (docs/shared-code/helpers-package.md in project-scaffolding).
HELPERS_PACKAGE = "fleet-helpers"
#: Rules each ratchet added after the package's 1.0.0, by table name. Until a repo switches one on, its
#: hits are printed as a warning, kept out of the baseline, and never fail. Never holds `security_ratchet`.
WARN_FIRST: dict[str, tuple[str, ...]] = {
    "structure_ratchet": ("loose", "entries", "name-claim", "thin", "init-only", "test-level", "test-domain",
                          "security-tests"),
}


def installed(script: Path) -> bool:
    """True when the script runs from an installed package rather than a copy inside a repo."""
    return "site-packages" in script.resolve().parts


def repo_root(script: Path) -> Path:
    """The repo a ratchet script serves: the nearest folder above it holding `.fleet.toml`.

    The scaffold keeps the scripts one folder deeper (`scripts/ratchets/`) than an adopter's flat
    `scripts/`, so the bytes cannot say how far up the root is. Two levels up when no folder has one.
    Run from the installed package, the repo is the working folder or the nearest one above it holding
    `.fleet.toml`: an environment can be shared by several checkouts, so its own location says nothing.
    """
    here = script.resolve()
    if installed(here):
        cwd = Path.cwd().resolve()
        return next((p for p in (cwd, *cwd.parents) if (p / ".fleet.toml").is_file()), cwd)
    return next((p for p in here.parents if (p / ".fleet.toml").is_file()), here.parent.parent)


def packaged_helpers_dir(root: Path) -> Path | None:
    """The folder of the installed package this repo's `fleet-helpers` pin (`requirements.txt`) puts on `src`.

    None without the pin, and None when the pinned package is not installed here: the caller then
    judges the repo as if the helpers were missing, so an environment that lacks them never passes.
    """
    pins = root / "requirements.txt"
    if not pins.is_file() or not any(
            line.startswith(HELPERS_PACKAGE) for line in pins.read_text(encoding="utf-8").splitlines()):
        return None
    spec = importlib.util.find_spec(HELPERS_PACKAGE.replace("-", "_"))
    return Path(spec.origin).parent / "modules" if spec is not None and spec.origin else None


def packaged_helpers(root: Path) -> frozenset[str]:
    """The `src/` modules (`build_info`, `notify`) that come from the pinned package; empty when none do."""
    modules = packaged_helpers_dir(root)
    return frozenset() if modules is None else frozenset(
        p.stem for p in modules.iterdir() if p.suffix == ".py" or (p / "__init__.py").is_file())


def warned_rules(table_name: str, table: dict[str, object]) -> frozenset[str]:
    """The warn-first rules of `table_name` this repo has not switched on; ValueError on a malformed `switch_on`."""
    new = WARN_FIRST.get(table_name, ())
    value = table.get(SWITCH_ON, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"[{table_name}] {SWITCH_ON} must be a list of rule names")
    unknown = sorted(set(value) - set(new))
    if unknown:
        raise ValueError(f"[{table_name}] {SWITCH_ON} names a rule that is not warn-first: {', '.join(unknown)}"
                         f" (warn-first here: {', '.join(new) or 'none'})")
    return frozenset(new) - frozenset(value)


def report_warned(label: str, table_name: str, counts: dict[str, int]) -> None:
    """One warning line per warn-first rule with hits; nothing when none has any."""
    for rule in sorted(r for r, n in counts.items() if n):
        print(f"{label}: WARN (warn-first rule, not failing): {counts[rule]} hit(s) of `{rule}` -- to make it "
              f"fail, add \"{rule}\" to {SWITCH_ON} in [{table_name}] and run --update-baseline "
              "--allow-additions once, so the baseline absorbs what exists")


def legacy_of(default: str) -> str:
    """The root path a ratchet kept its baseline at before `.ratchets/`: `.ratchets/x.json` -> `.x-ratchet-baseline.json`."""
    return f".{PurePosixPath(default).stem}-ratchet-baseline.json"


def configured(value: object, default: str) -> object:
    """The `baseline` value as the ratchet should read it: the old root default means the new default."""
    return default if value == legacy_of(default) else value


def resolve(root: Path, baseline: str, default: str, label: str) -> Path | None:
    """The baseline file, after moving an old root copy into `.ratchets/` once.

    Creates `.ratchets/` so `--init` can write into it. None, after printing why, when both copies exist:
    they could disagree, so neither is picked.
    """
    path, legacy = root / baseline, root / legacy_of(default)
    if baseline != default:
        return path
    # runtime-write-exempt: .ratchets/ holds the repo's baselines, never a code folder
    path.parent.mkdir(exist_ok=True)
    if not legacy.is_file():
        return path
    if path.exists():
        print(f"{label}: CONFIG ERROR: both {legacy.name} and {baseline} exist -- keep one, delete the other")
        return None
    # runtime-write-exempt: the repo's own baseline moving into .ratchets/; os.replace keeps one copy at every instant
    legacy.replace(path)
    print(f"{label}: moved {legacy.name} to {baseline} -- commit the move")
    return path
