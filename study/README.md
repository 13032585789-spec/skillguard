# Study: what do popular agent Skills do?

1. `python study/select_repos.py > results/candidates.json` (fixed search rule, before scanning)
2. `python study/scan_repos.py results/candidates.json --out results` (first 100 that ship a SKILL.md)
3. Hand-label a random sample of high/critical findings (true / false) to measure precision per
   rule. Only report counts for rules whose measured precision is high.
4. Before naming any project, contact its maintainers privately (see docs/study-plan.md).

Results of the first run: [docs/study-2026-12.md](../docs/study-2026-12.md).
