"""Render a ScanResult as terminal text, JSON, SARIF 2.1.0 or Markdown."""

from __future__ import annotations

import json

from . import __version__ as VERSION
from .rules import EXTRA_RULES, RULES, SEVERITY_RANK
from .scanner import ScanResult

_COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m",
           "A": "\033[1;32m", "B": "\033[32m", "C": "\033[33m", "D": "\033[1;31m", "F": "\033[1;97;41m",
           "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}


def _c(text: str, key: str, color: bool) -> str:
    return f"{_COLORS[key]}{text}{_COLORS['reset']}" if color else text


def _n(k: int, word: str) -> str:
    return f"{k} {word}" if k == 1 else f"{k} {word}s"


def _short(snippet: str, width: int = 88) -> str:
    return snippet if len(snippet) <= width else snippet[: width - 1] + "…"


def to_text(res: ScanResult, color: bool = True, min_severity: str = "low") -> str:
    floor = SEVERITY_RANK[min_severity]
    lines = [_c(f"SkillGuard {VERSION}", "bold", color) + _c(f"  scanned {res.root}", "dim", color), ""]
    for s in res.skills:
        shown = [f for f in s.findings if SEVERITY_RANK[f.severity] >= floor]
        if s.name == "(outside any skill)" and not s.findings:
            continue  # loose READMEs etc. next to the Skills: only worth a row if something was found
        grade = _c(f" {s.grade} ", s.grade, color)
        lines.append(f"{grade} {_c(s.name, 'bold', color)}  "
                     + _c(f"score {s.score}/100 · {_n(s.files, 'file')}"
                          + (f" · {s.path}" if s.path not in (".", s.name) else ""), "dim", color))
        for f in shown:
            sev = _c(f"{f.severity.upper():<8}", f.severity, color)
            lines.append(f"    {sev} {f.rule}  {f.title}")
            lines.append(_c(f"             {f.file}:{f.line}", "dim", color))
            lines.append(f"               {_short(f.snippet)}")
            if f.note:
                lines.append(_c(f"             note: {f.note}", "dim", color))
        if shown:
            lines.append("")
    counts = {sev: sum(f.severity == sev for f in res.findings) for sev in reversed(SEVERITY_RANK)}
    summary = ", ".join(f"{n} {sev}" for sev, n in counts.items() if n) or "no findings"
    n_sk = sum(1 for s in res.skills if s.name != "(outside any skill)")
    lines.append(f"{_n(n_sk, 'skill')}, {_n(res.files_scanned, 'file')}: {summary}")
    if res.findings:
        lines.append(_c("Explain a rule: skillguard rules   ·   silence a line: "
                        "# skillguard: ignore SG-XXX", "dim", color))
    return "\n".join(lines)


def to_json(res: ScanResult) -> str:
    return json.dumps({"tool": "skillguard", "version": VERSION, "root": res.root,
                       "files_scanned": res.files_scanned,
                       "skills": [s.to_dict() for s in res.skills]}, indent=2, ensure_ascii=False)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _all_rules() -> list[tuple[str, str, str, str]]:
    out = [(r.id, r.severity, r.title, r.why) for r in RULES]
    out += [(rid, sev, title, why) for rid, (sev, _cat, title, why) in EXTRA_RULES.items()]
    return sorted(out)


def to_sarif(res: ScanResult) -> str:
    rules = [{"id": rid, "name": rid, "shortDescription": {"text": title}, "fullDescription": {"text": why},
              "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
              "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5",
                                                   "low": "2.0"}[sev], "tags": ["security"]}}
             for rid, sev, title, why in _all_rules()]
    results = [{"ruleId": f.rule, "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}. {f.why}" + (f" ({f.note})" if f.note else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                    "region": {"startLine": f.line}}}]}
               for f in res.findings]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "SkillGuard", "version": VERSION,
                                         "informationUri": "https://github.com/13032585789-spec/skillguard",
                                         "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2, ensure_ascii=False)


def to_markdown(res: ScanResult) -> str:
    out = ["## SkillGuard report", "", "| Skill | Grade | Score | Findings |", "|---|---|---|---|"]
    for s in res.skills:
        out.append(f"| `{s.name}` | **{s.grade}** | {s.score} | {len(s.findings)} |")
    for s in res.skills:
        if not s.findings:
            continue
        out += ["", f"### `{s.name}`", "", "| Severity | Rule | Where | What |", "|---|---|---|---|"]
        for f in s.findings:
            snippet = f.snippet.replace("|", "\\|").replace("`", "'")
            out.append(f"| {f.severity} | {f.rule} | `{f.file}:{f.line}` | {f.title}: `{snippet}` |")
    return "\n".join(out) + "\n"


def rules_table(color: bool = True) -> str:
    lines = []
    for rid, sev, title, why in _all_rules():
        lines.append(f"{rid}  {_c(f'{sev:<8}', sev, color)} {title}")
        lines.append(_c(f"                  {why}", "dim", color))
    return "\n".join(lines)
