"""Scan many Skill repos with SkillGuard and write per-finding CSV + a summary.

    python study/scan_repos.py study/repos.txt --out results

Clones each repo shallowly into a temp dir, scans it, and records the commit so
every number in the write-up can be reproduced. Nothing is executed.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import tempfile
from collections import Counter
from datetime import date
from pathlib import Path

from skillguard.scanner import scan_path


def repos(path: Path) -> list[str]:
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line.removeprefix("https://github.com/").rstrip("/"))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_list", type=Path)
    ap.add_argument("--out", type=Path, default=Path("results"))
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rows, summary = [], []
    with tempfile.TemporaryDirectory() as tmp:
        for name in repos(args.repo_list):
            dest = Path(tmp) / name.replace("/", "__")
            r = subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{name}.git",
                                str(dest)], capture_output=True, text=True, timeout=600)
            if r.returncode:
                summary.append({"repo": name, "error": r.stderr.strip()[:200]})
                print(f"[skip] {name}: clone failed")
                continue
            commit = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True,
                                    text=True).stdout.strip()
            res = scan_path(dest)
            sev = Counter(f.severity for f in res.findings)
            skills = [s for s in res.skills if s.name != "(outside any skill)"]
            summary.append({"repo": name, "commit": commit, "skills": len(skills),
                            "files": res.files_scanned, **{k: sev.get(k, 0) for k in
                                                           ("critical", "high", "medium", "low")},
                            "skills_flagged": sum(s.grade in "DF" for s in skills)})
            for s in res.skills:
                for f in s.findings:
                    rows.append({"repo": name, "commit": commit, "skill": s.name, **f.__dict__})
            print(f"[ok] {name}: {len(skills)} skills, {dict(sev)}")
    with (args.out / "findings.csv").open("w", newline="", encoding="utf-8") as fh:
        if rows:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    (args.out / "summary.json").write_text(json.dumps({"date": str(date.today()), "repos": summary},
                                                      indent=2), encoding="utf-8")
    n_sk = sum(r.get("skills", 0) for r in summary)
    n_flag = sum(r.get("skills_flagged", 0) for r in summary)
    by_rule = Counter((r["rule"], r["severity"]) for r in rows if r["severity"] in ("critical", "high"))
    print(f"\n{len(summary)} repos, {n_sk} skills, {n_flag} with a high/critical finding")
    for (rule, sev), n in by_rule.most_common(10):
        print(f"  {n:4d}  {rule} ({sev})")


if __name__ == "__main__":
    main()
