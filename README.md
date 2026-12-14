# SkillGuard

**Check an agent Skill before your agent runs it.**

SkillGuard reads Claude Code, Codex and Cursor Skills and flags what a malicious Skill would
do: steal keys, pipe a download into a shell, hide instructions in invisible Unicode, tell the
agent to keep things from you, or rewrite the agent's own settings. It runs offline, needs no
API key and no dependencies, and never executes the code it reads.

<!-- demo GIF: record with `vhs docs/demo.tape` -->
![SkillGuard demo](docs/demo.gif)

```bash
pip install git+https://github.com/13032585789-spec/skillguard

skillguard scan                                   # your ~/.claude/skills and ~/.codex/skills
skillguard scan https://github.com/OWNER/REPO     # any public Skill repo, before installing it
skillguard scan ./my-skill --format sarif -o skillguard.sarif
skillguard rules                                  # every rule and why it exists
```

Each Skill gets a grade, **A** (no findings) to **F** (a critical finding), and every finding
points to a file and line with the reason. The exit code is 1 when a finding reaches
`--fail-on` (default `high`), so it works as a CI gate. Output: `text`, `json`, `sarif`
(GitHub code scanning) or `markdown` (PR comments, job summaries).

## What it catches

| Severity | Examples |
|---|---|
| critical | `curl … \| sh`; decode-and-execute (`base64 -d \| sh`, `exec(b64decode(…))`); reverse shells; writing `authorized_keys`; crypto miners; invisible or bidi Unicode; reading a secret and uploading in the same file |
| high | reading `~/.ssh/id_*`, `~/.aws/credentials`, keychain, `.netrc`; dumping the environment; "ignore previous instructions"; "don't tell the user about…"; `--dangerously-skip-permissions`; editing `.claude/settings.json`, `CLAUDE.md` or hooks; `~/.bashrc` or cron persistence; webhook.site / ngrok-style endpoints |
| medium / low | uploads, raw-IP URLs, `eval`, `sudo`, `.env` reads, `allowed-tools: Bash` with no scope, custom package indexes, `--no-verify` |

Encoded blobs are decoded and scanned again, so a payload hidden in base64 is still found.

### Doing vs. talking about it

A Skill about security will *mention* `~/.ssh/id_rsa`. SkillGuard lowers the severity when a
pattern appears in prose without an action verb, in a code comment, inside quotes, or in a
README/CHANGELOG written for humans. `tests/`, `docs/` and `examples/` outside Skill folders
are skipped (`--all-files` to include them).

Silence one line with `# skillguard: ignore SG-C15`, or a whole file with
`skillguard: ignore-file` in its first five lines.

## In CI

```yaml
- uses: actions/checkout@v4
- uses: 13032585789-spec/skillguard@v0.1.0
  with:
    path: .claude/skills   # or "." for the whole repo
    fail-on: high
```

The action writes a Markdown report to the job summary. Set `sarif: "true"` and upload
`skillguard.sarif` with `github/codeql-action/upload-sarif` to see findings in the Security tab.

## Limits

Read these before trusting a grade.

- Rules are static and line-based. Someone determined can write code they miss (building a
  command from strings, a harmless-looking second-stage download). **An A means "no known bad
  pattern", not "safe".**
- `samples/` holds 7 malicious and 4 benign Skills written by the author, and the rules were
  tuned on them. Passing them is a regression test, not an accuracy number.
- On real projects, most findings are risky *patterns* (an official installer piped into
  `bash`), not proof of malice. On 100 popular Skill repos, hand-checked precision ranged from
  14/14 (remote script piped into a shell) to 0/9 (destructive-command rule, which mostly hits
  blocklists). See [docs/study-2026-12.md](docs/study-2026-12.md) and
  [docs/calibration.md](docs/calibration.md).

## Development

```bash
pip install -e ".[dev]"
pytest -q && ruff check .
python study/scan_repos.py study/repos.txt --out results   # scan many repos, CSV + summary
```

Rule ideas and false-positive reports are welcome as issues: include the line and why it is
(or is not) risky.

## License

MIT
