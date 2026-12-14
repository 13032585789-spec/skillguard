"""Step 2 of the study: keep the first N candidates that ship a SKILL.md and scan their Skill folders.

    python study/scan_repos.py results/candidates.json --out results --target 100

Scope: only Skill folders (directories that contain SKILL.md) are checked out and scanned; if
SKILL.md sits at the repo root, the whole repo is the Skill. Repos whose Skill folders hold more
than 8,000 files are recorded as "too large" and do not count. Resumable: re-run to continue.
Nothing from the scanned repos is executed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from skillguard.scanner import scan_path

MAX_FILES = 8000


def git(*args: str, cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def scan_repo(name: str, work: Path) -> dict:
    d = work / name.replace("/", "__")
    try:
        if git("clone", "-q", "--depth", "1", "--filter=blob:none", "--no-checkout",
               f"https://github.com/{name}.git", str(d)).returncode:
            return {"error": "clone"}
        files = git("ls-tree", "-r", "--name-only", "HEAD", cwd=d).stdout.splitlines()
        skill_files = [f for f in files if f.split("/")[-1] == "SKILL.md"]
        roots = sorted({f.rsplit("/", 1)[0] if "/" in f else "" for f in skill_files})
        if not roots:
            return {"skip": "no SKILL.md"}
        patterns = ["/*"] if "" in roots else [f"/{r}/" for r in roots]
        git("sparse-checkout", "set", "--no-cone", *patterns, cwd=d)
        if git("checkout", "-q", cwd=d).returncode:
            return {"error": "checkout"}
        n = sum(1 for p in d.rglob("*") if p.is_file() and ".git" not in p.parts)
        if n > MAX_FILES:
            return {"skip": f"too large ({n} files)"}
        res = scan_path(d)
        skills = [s for s in res.skills if s.name != "(outside any skill)"]
        return {"commit": git("rev-parse", "HEAD", cwd=d).stdout.strip(), "skills": len(skills),
                "files": res.files_scanned, "sev": dict(Counter(f.severity for f in res.findings)),
                "flagged": [s.name for s in skills if s.grade in "DF"],
                "rows": [{"skill": s.name, **f.__dict__} for s in res.skills for f in s.findings]}
    except Exception as e:  # noqa: BLE001 - one bad repo must not stop the study
        return {"error": type(e).__name__}
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("candidates", type=Path)
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--target", type=int, default=100)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    state = args.out / "scan.json"
    rows = json.loads(state.read_text()) if state.exists() else []
    done = {r["repo"] for r in rows}
    cands = [(n, m) for n, m in json.loads(args.candidates.read_text()) if n not in done]
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(6) as ex:
        while sum("commit" in r for r in rows) < args.target and cands:
            batch, cands = cands[:12], cands[12:]
            results = ex.map(lambda c: scan_repo(c[0], Path(tmp)), batch)
            for (name, meta), res in zip(batch, results, strict=True):
                rows.append({"repo": name, "stars": meta["stars"], **res})
            state.write_text(json.dumps(rows))
            print(f"checked {len(rows)}, kept {sum('commit' in r for r in rows)}", flush=True)
    kept = [r for r in rows if "commit" in r][: args.target]
    n_sk = sum(r["skills"] for r in kept)
    n_flag = sum(len(r["flagged"]) for r in kept)
    print(f"{len(kept)} repos, {n_sk} skills, {n_flag} with a high/critical finding")


if __name__ == "__main__":
    main()
