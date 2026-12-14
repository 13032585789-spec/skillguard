"""skillguard: scan agent Skills (Claude Code, Codex, Cursor...) for risky behaviour.

    skillguard scan ~/.claude/skills
    skillguard scan https://github.com/OWNER/REPO
    skillguard scan ./my-skill --format sarif --fail-on high > skillguard.sarif
    skillguard rules
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__ as VERSION
from .output import rules_table, to_json, to_markdown, to_sarif, to_text
from .rules import SEVERITIES
from .scanner import scan_path

_GH = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?"
                 r"(?:/tree/([^/]+)(?:/(.*))?)?/?$")


def _fetch_github(target: str, workdir: Path) -> Path:
    m = _GH.match(target)
    if not m:
        raise ValueError(target)
    owner, repo, ref, sub = m.groups()
    dest = workdir / repo
    cmd = ["git", "clone", "--quiet", "--depth", "1"]
    if ref:
        cmd += ["--branch", ref]
    cmd += [f"https://github.com/{owner}/{repo}.git", str(dest)]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"git clone failed: {r.stderr.strip()[:300]}")
    return dest / sub if sub else dest


def _default_targets() -> list[Path]:
    home = Path.home()
    return [p for p in (home / ".claude" / "skills", home / ".codex" / "skills",
                        Path(".claude") / "skills") if p.is_dir()]


def cmd_scan(args) -> int:
    targets = args.paths or [str(p) for p in _default_targets()]
    if not targets:
        print("error: no path given and no ~/.claude/skills or ~/.codex/skills found", file=sys.stderr)
        return 2
    color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    worst = -1
    rendered = []
    with tempfile.TemporaryDirectory(prefix="skillguard-") as tmp:
        for t in targets:
            try:
                path = _fetch_github(t, Path(tmp)) if _GH.match(t) else Path(t).expanduser()
                res = scan_path(path, all_files=args.all_files)
            except (FileNotFoundError, RuntimeError, subprocess.TimeoutExpired) as e:
                print(f"error: {t}: {e}", file=sys.stderr)
                return 2
            if _GH.match(t):
                res.root = t
            fmt = {"text": lambda r: to_text(r, color, args.min_severity), "json": to_json,
                   "sarif": to_sarif, "markdown": to_markdown}[args.format]
            rendered.append(fmt(res))
            for f in res.findings:
                worst = max(worst, SEVERITIES.index(f.severity))
    out = "\n\n".join(rendered)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)
    if args.fail_on != "none" and worst >= SEVERITIES.index(args.fail_on):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillguard", description="Static security scanner for agent Skills.")
    p.add_argument("--version", action="version", version=f"skillguard {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan Skill folders, a repo, or a GitHub URL")
    s.add_argument("paths", nargs="*",
                   help="paths or GitHub URLs (default: ~/.claude/skills, ~/.codex/skills)")
    s.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    s.add_argument("-o", "--output", help="write to a file instead of stdout")
    s.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="high",
                   help="exit 1 if any finding is at least this severe (default: high)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="hide findings below this (text output)")
    s.add_argument("--all-files", action="store_true",
                   help="also scan tests/, docs/, examples/ outside Skill folders")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)
    r = sub.add_parser("rules", help="list every rule and why it exists")
    r.set_defaults(func=lambda a: print(rules_table(sys.stdout.isatty())) or 0)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
