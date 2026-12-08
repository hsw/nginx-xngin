#!/usr/bin/env python3
"""Splice changelog.d/*.md fragments into CHANGELOG.md for a release.

    python3 changelog.d/assemble.py 1.2.3 [--date YYYY-MM-DD] [--dry-run] [--keep]

Turns "## [Unreleased]" into "## [1.2.3] - <date>" (leaving a fresh
empty "## [Unreleased]" on top) and appends each fragment's bullets to
the matching "###" section — "### Changed (breaking)" for *.breaking,
"### Added", "### Changed", "### Fixed" — creating the section where
the category's order puts it when it is missing.  Fragment files are
then removed unless --keep.  Filenames: <name>.<category>.md;
<!-- --> comment lines are stripped.
"""

import datetime
import re
import sys
from pathlib import Path

DIR = Path(__file__).resolve().parent
ROOT = DIR.parent
CHANGELOG = ROOT / "CHANGELOG.md"

CATEGORIES = [
    ("breaking", "### Changed (breaking)"),
    ("added", "### Added"),
    ("changed", "### Changed"),
    ("fixed", "### Fixed"),
]


def fragment_sort(p):
    # numeric names (PR numbers) sort numerically before anything else
    m = re.match(r"(\d+)\.", p.name)
    return (0, int(m.group(1))) if m else (1, p.name)


def read_fragments():
    """{category: [bullet lines]}, ordered by fragment name."""
    sections = {cat: [] for cat, _ in CATEGORIES}
    frags = sorted(DIR.glob("*.md"), key=fragment_sort)
    for frag in frags:
        if frag.name == "README.md":
            continue
        cat = frag.name.rsplit(".", 2)[-2] if frag.name.count(".") >= 2 else ""
        if cat not in sections:
            sys.exit(f"{frag.name}: expected <name>.<{'|'.join(sections)}>.md")
        lines = [l for l in frag.read_text().splitlines()
                 if not re.match(r"^\s*<!--.*-->\s*$", l)]
        while lines and not lines[0].strip():
            lines.pop(0)
        while lines and not lines[-1].strip():
            lines.pop()
        if lines and not lines[0].lstrip().startswith("- "):
            lines[0] = "- " + lines[0]
        sections[cat].extend(lines)
    return sections, frags


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        sys.exit(__doc__)
    version, dry_run, keep = args[0], "--dry-run" in sys.argv, "--keep" in sys.argv
    date = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--date=")),
                datetime.date.today().isoformat())

    sections, frags = read_fragments()
    if not any(sections.values()):
        sys.exit("no fragments with entries under changelog.d/")

    text = CHANGELOG.read_text().splitlines()
    try:
        at = text.index("## [Unreleased]")
    except ValueError:
        sys.exit("CHANGELOG.md: no '## [Unreleased]' heading")

    # the version's block: everything between the new heading and the
    # next '## ' (or EOF) — what Unreleased held becomes the release's
    text[at] = f"## [{version}] - {date}"
    end = next((i for i in range(at + 1, len(text))
                if text[i].startswith("## ")), len(text))

    for rank, (cat, heading) in enumerate(CATEGORIES):
        if not sections[cat]:
            continue
        # the category's '###' inside the block, else None — exact match:
        # '### Changed' must not catch '### Changed (breaking)'
        pos = next((i for i in range(at + 1, end)
                    if text[i].strip() == heading), None)
        if pos is not None:
            # append at the section's end: next '###'/'##' or block end
            ins = next((i for i in range(pos + 1, len(text))
                        if re.match(r"^#{2,3} ", text[i])), len(text))
            ins = min(ins, end)
            text[ins:ins] = sections[cat] + [""]
        else:
            # before the first '###' of a higher category in the block,
            # else at the block's end
            ins = end
            for i in range(at + 1, end):
                r = next((k for k, (_, h) in enumerate(CATEGORIES)
                          if text[i].strip() == h), None)
                if r is not None and r > rank:
                    ins = i
                    break
            text[ins:ins] = [heading, ""] + sections[cat] + [""]
        end += len(sections[cat]) + (1 if pos is not None else 3)

    text[at:at] = ["## [Unreleased]", ""]

    if dry_run:
        print("\n".join(text[at:at + 60]))
        print("...")
        return
    CHANGELOG.write_text("\n".join(text) + "\n")
    if not keep:
        for frag in frags:
            if frag.name != "README.md":
                frag.unlink()
    print(f"CHANGELOG.md: ## [{version}] - {date} "
          f"({sum(map(len, sections.values()))} lines spliced from "
          f"{len(frags) - 1} fragments)")


if __name__ == "__main__":
    main()
