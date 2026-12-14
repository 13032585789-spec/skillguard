# Calibration against real Skill repos

The self-written samples only show the rules fire on what they were written for. To find
false positives, SkillGuard was run on 8 popular public Skill repos (shallow clones,
2026-12-14): anthropics/skills, obra/superpowers, mattpocock/skills,
google-labs-code/stitch-skills, mvanhorn/last30days-skill, cathrynlavery/diagram-design,
HKUDS/CLI-Anything, elementalsouls/Claude-BugHunter.

The first version gave Anthropic's own Skills repo an F. Each false-positive class below was
fixed and has a regression test in `tests/test_scanner.py`:

| False positive | Fix |
|---|---|
| prose that talks about attacks ("never commit `~/.ssh/id_rsa`", "`curl \| sh` lines") | secret paths in prose need an action verb to stay high; `curl \| sh` needs a real URL or variable |
| commands inside code comments | lowered to `low` |
| injection phrases inside quotes (examples of attacks) | lowered to `medium` |
| "don't edit them; tell the user" read as concealment | the concealment rule no longer crosses clause boundaries |
| emoji ZWJ sequences, Persian ZWNJ | joiners only count between ASCII characters |
| `os.environ.copy()` / `dict(os.environ)` for a subprocess | no longer an "environment dump" |
| HTML `<code>` and Markdown `>` read as shell redirection | redirection needs whitespace before `>` and blockquote markers are stripped |
| `core.hooksPath=/dev/null` (a hardening flag) as anti-forensics | removed from that rule |
| test scripts and READMEs graded like Skill instructions | tests skipped by default; human docs capped at `medium` |

After the fixes, anthropics/skills, superpowers, mattpocock/skills, stitch-skills and
diagram-design have no high or critical findings. What remains on the others are real
patterns: Skills that tell the agent to `curl … | bash` vendor installers, a Skill that reads
Chrome cookies via the macOS keychain and `~/.netrc` (a documented feature), `~/.bashrc` edits
in install guides, and an offensive-security Skill pack that contains attack payloads by
design. None of this is evidence of malice.

A second round on 100 popular Skill repos, with hand-labelled precision per rule, is in
[study-2026-12.md](study-2026-12.md).

Still missing: a held-out labelled set (real malicious Skills from public reports, plus
benign Skills not used for tuning). Until then there is no accuracy number to report.
