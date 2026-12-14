"""Step 1 of the study: candidate Skill repos from GitHub search, written before any scanning.

    python study/select_repos.py > results/candidates.json   (needs an authenticated `gh`)

Rule: union of 8 repository searches (fork:false archived:false), sorted by stars.
scan_repos.py then keeps the first 100 that contain at least one SKILL.md.
"""

import json
import subprocess

QUERIES = ["topic:agent-skills", "topic:claude-skills", "topic:claude-code-skills", "topic:codex-skills",
           "topic:claude-skill", "topic:skills topic:claude-code", "SKILL.md in:readme claude",
           "agent skills in:name,description claude"]


def main() -> None:
    seen: dict[str, dict] = {}
    for q in QUERIES:
        for page in (1, 2, 3):
            out = subprocess.run(["gh", "api", "-X", "GET", "search/repositories",
                                  "-f", f"q={q} fork:false archived:false", "-f", "sort=stars",
                                  "-f", "per_page=100", "-f", f"page={page}"],
                                 capture_output=True, text=True, check=True).stdout
            items = json.loads(out)["items"]
            for it in items:
                seen.setdefault(it["full_name"], {"stars": it["stargazers_count"],
                                                  "desc": (it["description"] or "")[:80], "query": q})
            if len(items) < 100:
                break
    print(json.dumps(sorted(seen.items(), key=lambda kv: -kv[1]["stars"]), indent=1))


if __name__ == "__main__":
    main()
