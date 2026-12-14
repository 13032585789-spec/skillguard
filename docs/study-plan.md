# Study plan: "We scanned the top N agent Skills"

Goal: a reproducible, fair data post about what popular Skills actually do. This is the
launch content for SkillGuard; the numbers must survive scrutiny from the projects named.

## 1. Sample
- N ≈ 100 public repos that ship a `SKILL.md`: GitHub Trending (Nov-Dec 2026), awesome-*
  Skill lists, and `npx skills` / marketplace listings. Record the selection rule before
  scanning, so the list is not picked to make a point.
- Pin every repo to a commit (`study/scan_repos.py` records it).

## 2. Run
```bash
python study/select_repos.py > results/candidates.json
python study/scan_repos.py results/candidates.json --out results
```

## 3. Label by hand (the part that makes it credible)
For every high/critical finding, read the code and label it:
- `true-risk`: the Skill really does it at run time (e.g. tells the agent to `curl | bash`)
- `documented-feature`: risky but disclosed and needed (e.g. reads browser cookies to log in)
- `false-positive`: SkillGuard is wrong -> fix the rule, add a regression test
Report SkillGuard's precision on this labelled set next to the headline numbers.

## 4. Disclosure before publishing
- Anything that looks malicious or exposes users: contact the maintainer privately (GitHub
  security advisory or email), wait at least 14 days, do not name them before that.
- Risky-but-legit patterns: name the *pattern*, not the project, unless the maintainer agrees.

## 5. Write-up outline
1. Headline: share of Skills with at least one high/critical *true-risk* finding.
2. The 5 most common risky patterns, each with a short anonymised example and the fix.
3. What a safe Skill looks like (scoped `allowed-tools`, no remote installers, no env access).
4. Method, limits, precision of the scanner on the labelled set, how to reproduce.
5. Call to action: `skillguard scan` your own `~/.claude/skills`, add the GitHub Action.

## Pilot (8 repos, 2026-12-14, before hand labelling)
329 Skills, 29 with a high/critical finding. Most common: remote installer piped into a shell
(SG-C04), exfil-style endpoints inside an offensive-security pack (SG-C09), `~/.bashrc` edits
(SG-C11). Not publishable yet: no hand labels, and the sample is 8 trending repos.
