#!/usr/bin/env python3
"""Report-staleness guard for the checked-in OASIS replay artifacts.

``REPLAY_REPORT.{md,json}`` are committed artifacts. They were once stale
at 1 test, which hid a 92->89 Locate regression. This guard fails CI if
the committed report differs from a fresh ``dispatcher_replay.py`` run,
forcing contributors to commit a current report.

The reports carry ONE volatile field each that legitimately changes every
run and would otherwise make the guard always-red:

  * ``REPLAY_REPORT.md``   — the ``Generated: <UTC timestamp>`` line.
  * ``REPLAY_REPORT.json`` — the ``"generated_at": <epoch>`` field.

This script normalizes ONLY those two fields to a fixed sentinel, then
compares the freshly-generated working-tree report against the version at
``HEAD``. Everything else (every PASS/FAIL/SKIP, every per-test row) must
match byte-for-byte. Run this AFTER ``dispatcher_replay.py`` has
regenerated the working-tree report.

Usage (from ``kmip/``):

    python3 conformance/check_report_fresh.py

Exit 0 = committed report matches the fresh run (modulo timestamp);
exit 1 = stale (a diff is printed to stderr).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KMIP_ROOT = HERE.parent
MD = HERE / "REPLAY_REPORT.md"
JSON = HERE / "REPLAY_REPORT.json"


def _mapped_worktree_env(top: Path) -> dict[str, str] | None:
    """Git environment for a linked worktree seen through a remapped mount.

    A linked worktree's ``.git`` is a FILE naming an absolute host path
    (``gitdir: <main>/.git/worktrees/<name>``). Inside the gate container the
    workspace is mounted somewhere else, so that path does not exist and every
    git call fails with exit 128. The same directory is still reachable next
    to the checkout, so look for the longest tail of the recorded path under
    one of the checkout's parent directories and point git at it.
    """
    dotgit = top / ".git"
    if not dotgit.is_file():
        return None
    first = dotgit.read_text().splitlines()[0] if dotgit.read_text() else ""
    if not first.startswith("gitdir:"):
        return None
    parts = Path(first[len("gitdir:"):].strip()).parts
    for parent in top.parents:
        for i in range(1, len(parts)):
            cand = parent.joinpath(*parts[i:])
            if (cand / "HEAD").is_file() and (cand / "commondir").is_file():
                return {"GIT_DIR": str(cand), "GIT_WORK_TREE": str(top)}
    return None


_GIT_ENV: dict[str, str] | None = None


def _git(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=KMIP_ROOT, capture_output=True, text=True,
        env=_GIT_ENV,
    )


def _git_root() -> Path:
    global _GIT_ENV
    res = _git(["rev-parse", "--show-toplevel"])
    if res.returncode != 0:
        # Not resolvable as-is: try the remapped linked-worktree layout.
        extra = _mapped_worktree_env(KMIP_ROOT.parent)
        if extra is None:
            sys.stderr.write(res.stderr)
            raise SystemExit("check_report_fresh: not inside a git checkout")
        _GIT_ENV = {**os.environ, **extra}
        res = _git(["rev-parse", "--show-toplevel"])
        if res.returncode != 0:
            sys.stderr.write(res.stderr)
            raise SystemExit("check_report_fresh: git cannot read this worktree")
    return Path(res.stdout.strip())


_MD_TS = re.compile(r"^Generated: .*$", re.MULTILINE)


def normalize_md(text: str) -> str:
    return _MD_TS.sub("Generated: <NORMALIZED>", text)


def normalize_json(text: str) -> str:
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return text
    if isinstance(obj, dict):
        obj["generated_at"] = 0
    # Re-serialize with the same formatting the harness uses (indent=2)
    # so only semantic differences survive normalization.
    return json.dumps(obj, indent=2)


def head_blob(rel_path: Path) -> str | None:
    res = _git(["show", f"HEAD:{rel_path.as_posix()}"])
    if res.returncode != 0:
        return None
    return res.stdout


def check(path: Path, rel: Path, normalize) -> list[str]:
    problems: list[str] = []
    if not path.exists():
        return [f"{rel}: working-tree report missing — run dispatcher_replay.py"]
    committed = head_blob(rel)
    if committed is None:
        return [f"{rel}: not committed at HEAD (commit the fresh report)"]
    fresh_n = normalize(path.read_text())
    committed_n = normalize(committed)
    if fresh_n != committed_n:
        problems.append(
            f"{rel}: committed report is STALE — differs from a fresh "
            f"dispatcher_replay.py run (timestamp excluded). Re-run the "
            f"replay and commit the regenerated report."
        )
    return problems


def main() -> int:
    root = _git_root()
    md_rel = MD.relative_to(root)
    json_rel = JSON.relative_to(root)
    problems = check(MD, md_rel, normalize_md) + check(JSON, json_rel, normalize_json)
    if problems:
        print("REPORT STALENESS GUARD FAILED:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print("REPORT STALENESS GUARD OK: committed REPLAY_REPORT.{md,json} match a fresh run")
    restore_unchanged([(MD, md_rel), (JSON, json_rel)])
    return 0


def restore_unchanged(pairs: list[tuple[Path, Path]]) -> None:
    """Put the committed bytes back when a fresh run matched them.

    Only called after the guard PASSED, i.e. the fresh report differs from
    HEAD's in the timestamp alone. Leaving the fresh copy in place dirtied
    the tree on every gate run with a one-line timestamp diff -- noise that
    hides a real diff and invites `git add -A`. A report whose content
    changed never gets here (the guard fails first) and stays in the tree
    to be committed. (2026-09-24)
    """
    for path, rel in pairs:
        committed = head_blob(rel)
        if committed is not None and path.read_text() != committed:
            path.write_text(committed)
            print(f"  restored {rel} (fresh run identical apart from its timestamp)")


if __name__ == "__main__":
    raise SystemExit(main())
