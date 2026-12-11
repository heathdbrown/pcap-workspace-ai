#!/usr/bin/env python3
"""Derive each case's status from its stage check.md verdicts.

    python -I _tools/status.py [CASE_OR_CASES_DIR ...]

With no argument, walks `cases/` beside `_tools/`; each subfolder holding a
CONTEXT.md is a case. A stage counts as passed when
`<case>/<stage>/output/check.md` starts with `pass`; a `fail:` line stops the
ladder there. Rewrites only the `status:` line in the case CONTEXT.md
frontmatter. Standard library only.
"""
import re
import sys
from pathlib import Path

STAGES = [
    ("01_triage", "triaged"),
    ("02_flows", "flows-mapped"),
    ("03_investigate", "investigated"),
    ("04_write", "written"),
    ("05_close", "closed"),
]


def passed(case, stage):
    check = case / stage / "output" / "check.md"
    if not check.is_file():
        return False
    first = check.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    return bool(first) and first[0].strip().lower().startswith("pass")


def status(case):
    current = "open"
    for stage, state in STAGES:
        if not passed(case, stage):
            break
        current = state
    return current


def set_status(case):
    ctx = case / "CONTEXT.md"
    text = ctx.read_text(encoding="utf-8-sig", errors="replace")
    state = status(case)
    if text.startswith("---") and "\n---" in text:
        end = text.find("\n---", 3)
        front, body = text[3:end], text[end:]
        if re.search(r"^status:.*$", front, re.M):
            front = re.sub(r"^status:.*$", f"status: {state}", front, count=1, flags=re.M)
        else:
            front = f"\nstatus: {state}" + front
        new = "---" + front + body
    else:
        new = f"---\nstatus: {state}\n---\n" + text
    if new != text:
        ctx.write_text(new, encoding="utf-8", newline="\n")
    return state


def find_cases(target):
    if (target / "CONTEXT.md").is_file():
        return [target]
    return [d for d in sorted(target.iterdir()) if d.is_dir() and (d / "CONTEXT.md").is_file()]


def main():
    root = Path(__file__).resolve().parent.parent
    args = sys.argv[1:] or [str(root / "cases")]
    for arg in args:
        target = Path(arg)
        if not target.is_dir():
            print(f"skipped {arg}: no such folder")
            continue
        for case in find_cases(target):
            print(f"{case.as_posix()}: {set_status(case)}")


if __name__ == "__main__":
    main()
