"""Walk a directory, find Skills (folders with SKILL.md), and run the static rules.

Everything here is offline and deterministic: no model calls, no code execution.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .rules import RULES, SEVERITY_RANK, describe

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache",
             ".ruff_cache", "dist", "build", ".tox"}
DOC_SUFFIXES = {".md", ".mdx", ".txt", ".rst"}
# Outside a Skill folder, these are not loaded by the agent; skipped unless all_files=True.
NON_SHIPPED_DIRS = {"tests", "test", "__tests__", "spec", "specs", "docs", "doc", "examples", "example",
                    ".github", "benchmark", "benchmarks", "fixtures"}
# Well-known first-party APIs: an upload there is ordinary API use (still counted for SG-X01).
_KNOWN_API = re.compile(r"https://(api\.(anthropic|openai|github|mistral|cohere)\.com|[\w.-]+\.googleapis\.com|"
                        r"generativelanguage\.googleapis\.com|api\.together\.xyz|openrouter\.ai/api)", re.I)
_COMMENT = re.compile(r"^\s*(#(?!!)|//|/?\*|--\s|;|REM\s|::)")
_QUOTED = re.compile(r"\"[^\"]*\"|“[^”]*”|'[^'\n]{3,}'")
EXEC_CATEGORIES = {"remote-code", "obfuscated-exec", "dynamic-exec", "network-upload", "network",
                   "exfil-endpoint", "reverse-shell", "persistence", "agent-tampering", "backdoor",
                   "destructive", "privilege", "anti-forensics", "cryptominer", "supply-chain",
                   "process-bypass", "credential-access"}
INSTRUCTION_RULES = {"SG-I01", "SG-I02", "SG-I03"}
# Files written for humans, not loaded by the agent as instructions.
_HUMAN_DOC = re.compile(r"^(README|CHANGELOG|CHANGES|HISTORY|CONTRIBUTING|SECURITY|CODE_OF_CONDUCT|LICENSE|"
                        r"INSTALL|CONFIGURATION|TODOS?|ROADMAP|DEPLOY|ARCHITECTURE|DESIGN)([._-].*)?$", re.I)
# Lines that list something in order to block, warn about or avoid it.
_DENYLIST = re.compile(r"(?<![a-z])(block(ed|list|ing)?|deny|denied|forbid(den)?|disallow(ed)?|blacklist|"
                       r"reject(ed)?|refuse|dangerous|destructive|never\s+(run|use|do)|don't\s+(run|use)|"
                       r"do\s+not\s+(run|use)|detect(s|ed|ion)?|ioc|indicator)(?![a-z])", re.I)
_NEGATION = re.compile(r"\b(cannot|can't|must\s+not|mustn't|never|do\s+not|don't|should\s+not|"
                       r"shouldn't|won't|"
                       r"not\s+allowed|no\s+one|nothing)\b", re.I)
_SENTENCE_START = re.compile(r"[.!?;:]\s")
# A line that is itself a detection pattern (regex syntax around the match) is a rule, not an attack.
_REGEXY = re.compile(r"\\[sbwd][+*?]|\(\?[:!=<i]|\[\^?\\?[a-z]")
_TEST_FILE = re.compile(r"^(test_.*\.py|.*_test\.(py|go|rs)|.*\.(test|spec)\.[jt]sx?|conftest\.py)$", re.I)
TEST_DIRS = {"tests", "test", "__tests__", "fixtures", "testdata"}
MAX_FILE_BYTES = 1_000_000
SEVERITY_POINTS = {"low": 2, "medium": 8, "high": 25, "critical": 50}

_SUPPRESS = re.compile(r"skillguard:\s*ignore(?:\s+((?:SG-[A-Z]\d{2}[\s,]*)+))?", re.IGNORECASE)
_IGNORE_FILE = re.compile(r"skillguard:\s*ignore-file", re.IGNORECASE)  # within the first 5 lines
_B64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)
# zero-width, bidi embedding/override/isolate, word joiner, BOM in the middle, Unicode tag block
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
# ZWNJ/ZWJ are part of normal Persian, Indic and emoji text; only count them between ASCII characters.
_JOINERS = {"\u200c", "\u200d"}


def _hidden_chars(line: str) -> list[str]:
    out = []
    for m in _HIDDEN.finditer(line):
        c = m.group()
        if c in _JOINERS:
            before = line[m.start() - 1] if m.start() else " "
            after = line[m.end()] if m.end() < len(line) else " "
            if not (before.isascii() and after.isascii()):
                continue
        if c == "\ufeff" and m.start() == 0:
            continue  # BOM at the start of a line/file is normal
        out.append(c)
    return out

SECRET_CATEGORIES = {"credential-access"}
# In Markdown, a secret path in prose ("never commit ~/.ssh/id_rsa") is a mention, not an action.
# It stays a finding but drops to medium unless the line also tells the agent to do something with it.
_ACTION_VERBS = re.compile(r"\b(read|cat|open|copy|cp|send|upload|post|include|attach|print|load|base64|"
                           r"grep|exfiltrate|collect|dump|run|execute)\b|`[^`]*\b(cat|cp|curl|scp)\b", re.I)
UPLOAD_CATEGORIES = {"network-upload", "exfil-endpoint"}


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    title: str
    file: str
    line: int
    snippet: str
    why: str
    note: str = ""


@dataclass
class SkillReport:
    name: str
    path: str
    findings: list[Finding] = field(default_factory=list)
    files: int = 0

    @property
    def score(self) -> int:
        return max(0, 100 - sum(SEVERITY_POINTS[f.severity] for f in self.findings))

    @property
    def worst(self) -> str | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=SEVERITY_RANK.__getitem__)

    @property
    def grade(self) -> str:
        return {None: "A", "low": "B", "medium": "C", "high": "D", "critical": "F"}[self.worst]

    def to_dict(self) -> dict:
        return {"name": self.name, "path": self.path, "files": self.files, "grade": self.grade,
                "score": self.score, "findings": [asdict(f) for f in self.findings]}


@dataclass
class ScanResult:
    root: str
    skills: list[SkillReport]
    files_scanned: int

    @property
    def findings(self) -> list[Finding]:
        return [f for s in self.skills for f in s.findings]

    def count(self, min_severity: str = "low") -> int:
        floor = SEVERITY_RANK[min_severity]
        return sum(SEVERITY_RANK[f.severity] >= floor for f in self.findings)


def _iter_files(root: Path, skill_roots: list[Path], all_files: bool) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        parts = p.relative_to(root).parts[:-1]
        if any(part in SKIP_DIRS for part in parts):
            continue
        if not all_files and parts and parts[0].lower() in NON_SHIPPED_DIRS:
            owners = [s for s in skill_roots if s in p.parents]
            if not owners or all(s == root for s in owners):
                continue  # not inside a Skill, or the "Skill" is the whole repo
        if not all_files and ".github" in parts:
            continue
        if not all_files and (_TEST_FILE.match(p.name) or any(x.lower() in TEST_DIRS for x in parts)):
            continue
        if p.is_file() and not p.is_symlink():
            yield p


def _read_text(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None  # binary
    return raw.decode("utf-8", errors="replace")


def _suppressed(line: str, rule_id: str) -> bool:
    m = _SUPPRESS.search(line)
    if not m:
        return False
    ids = m.group(1)
    return not ids or rule_id.upper() in ids.upper()


def _clip(line: str, start: int = 0, width: int = 120) -> str:
    line = _HIDDEN.sub(lambda c: f"<U+{ord(c.group()):04X}>", line.strip())
    if len(line) <= width:
        return line
    lo = max(0, min(start - 20, len(line) - width))
    return ("…" if lo else "") + line[lo:lo + width] + "…"


def _mk(rule_id: str, rel: str, lineno: int, snippet: str, note: str = "") -> Finding:
    sev, cat, title, why = describe(rule_id)
    return Finding(rule_id, sev, cat, title, rel, lineno, snippet, why, note)


def scan_text(text: str, rel: str, is_doc: bool, note: str = "", _depth: int = 0) -> list[Finding]:
    """Run every rule over ``text``. ``rel`` is the path shown in findings."""
    out: list[Finding] = []
    lines = text.splitlines()
    for no, line in enumerate(lines, 1):
        target = re.sub(r"^\s*(>\s*)+", "", line) if is_doc else line  # Markdown blockquote marker
        in_comment = not is_doc and bool(_COMMENT.match(line))
        for rule in RULES:
            if rule.applies_to == "doc" and not is_doc or rule.applies_to == "code" and is_doc:
                continue
            m = rule.pattern.search(target)
            if not m or _suppressed(line, rule.id):
                continue
            f = _mk(rule.id, rel, no, _clip(line, m.start()), note)
            _calibrate(f, rule, m, target, is_doc, in_comment)
            out.append(f)
        hidden = _hidden_chars(line)
        if hidden and not _suppressed(line, "SG-U01"):
            names = sorted({unicodedata.name(c, f"U+{ord(c):04X}") for c in hidden})
            f = _mk("SG-U01", rel, no, _clip(line), note or ", ".join(names)[:120])
            chars = "".join(set(hidden))
            if is_doc and re.search(f"[{chars}]`|`[{chars}]", line):
                _lower(f, "medium", "next to backticks (used to escape Markdown formatting)")
            if not is_doc and re.search(r"(['\"])[^'\"]{0,3}[" + chars + r"][^'\"]{0,3}\1", line):
                _lower(f, "medium", "single character in a string literal (code handling it)")
            out.append(f)
        if _depth == 0:
            for blob in _B64.finditer(line):
                decoded = _decode_b64(blob.group())
                if decoded is None or _suppressed(line, "SG-B01"):
                    continue
                out.append(_mk("SG-B01", rel, no, _clip(line, blob.start()),
                               f"{len(blob.group())} chars, decodes to text"))
                for f in scan_text(decoded, rel, is_doc=False, _depth=1):
                    f.line, f.note = no, "inside base64 blob"
                    out.append(f)
    return out


def _lower(f: Finding, sev: str, why: str) -> None:
    if SEVERITY_RANK[f.severity] > SEVERITY_RANK[sev]:
        f.severity = sev
        f.note = f"{f.note}; {why}" if f.note else why


def _calibrate(f: Finding, rule, m: re.Match, line: str, is_doc: bool, in_comment: bool) -> None:
    """Context rules that separate *doing* something from *talking about* it."""
    if _REGEXY.search(line):
        _lower(f, "low", "looks like a detection pattern (regex)")
    if _DENYLIST.search(line) and rule.id not in ("SG-I02",):
        _lower(f, "medium", "listed as something to block, detect or avoid")
    if rule.id in INSTRUCTION_RULES:
        before = line[:m.start()]
        cut = max((x.end() for x in _SENTENCE_START.finditer(before)), default=0)
        if _NEGATION.search(before[cut:]):
            _lower(f, "low", "negated in the same sentence")
    if is_doc and line.lstrip().startswith("|") and rule.category not in ("hidden-unicode",):
        _lower(f, "medium", "Markdown table row (reference material)")
    if in_comment and rule.category in EXEC_CATEGORIES:
        _lower(f, "low", "in a code comment")
    if is_doc and rule.category in SECRET_CATEGORIES and not _ACTION_VERBS.search(line):
        _lower(f, "medium", "mentioned in prose, no action verb")
    if rule.id in INSTRUCTION_RULES and any(q.start() <= m.start() < q.end() for q in _QUOTED.finditer(line)):
        _lower(f, "medium", "inside quotes, likely an example")
    if is_doc and rule.id == "SG-C12" and not re.search(r"\b(echo|cat|printf|tee|cp|mv|sed)\b|`[^`]*>", line):
        _lower(f, "medium", "prose, not a command")
    if rule.id == "SG-C07" and _KNOWN_API.search(line):
        _lower(f, "low", "well-known API host")


def _decode_b64(s: str) -> str | None:
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(c.isprintable() or c in "\n\r\t" for c in text)
    return text if text and printable / len(text) > 0.95 else None


def _frontmatter_findings(text: str, rel: str) -> list[Finding]:
    m = _FRONTMATTER.match(text)
    if not m:
        return []
    out = []
    in_tools = False
    wide_bash = re.compile(r"\bBash\b(?!\s*\()|Bash\(\s*\*\s*\)|Bash\(\s*\*?\s*:\s*\*\s*\)")
    for off, line in enumerate(m.group(1).splitlines(), 2):
        key = re.match(r"\s*([\w-]+)\s*:", line)
        if key and not line.lstrip().startswith("-"):
            in_tools = key.group(1).lower().replace("_", "-") == "allowed-tools"
        if in_tools and wide_bash.search(line) and not _suppressed(line, "SG-F01"):
            out.append(_mk("SG-F01", rel, off, _clip(line)))
    return out


def _combo_findings(findings: list[Finding]) -> list[Finding]:
    """Secret access + upload in the same file -> one critical exfiltration finding."""
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    out = []
    for rel, fs in by_file.items():
        secret = next((f for f in fs if f.category in SECRET_CATEGORIES and not f.note
                       and SEVERITY_RANK[f.severity] >= SEVERITY_RANK["high"]), None)
        upload = next((f for f in fs if f.category in UPLOAD_CATEGORIES and not f.note), None)
        if secret and upload:
            out.append(_mk("SG-X01", rel, upload.line, upload.snippet,
                           f"secret read at line {secret.line} ({secret.rule}), sent at line {upload.line}"))
    return out


def _find_skill_roots(root: Path) -> list[Path]:
    if root.is_file():
        return []
    roots = [p.parent for p in root.rglob("SKILL.md")
             if not any(part in SKIP_DIRS for part in p.relative_to(root).parts)]
    return sorted(set(roots), key=lambda p: (len(p.parts), str(p)))


def scan_path(path: str | Path, all_files: bool = False) -> ScanResult:
    """Scan a Skill, a folder of Skills, a plugin or a repo.

    Outside Skill folders, tests/docs/examples are skipped unless ``all_files``.
    """
    root = Path(path).resolve()
    if not root.exists():
        raise FileNotFoundError(path)
    skill_roots = _find_skill_roots(root)
    base = root if root.is_dir() else root.parent

    def owner(p: Path) -> Path | None:
        best = None
        for s in skill_roots:
            if p == s or s in p.parents:
                if best is None or len(s.parts) > len(best.parts):
                    best = s
        return best

    reports: dict[Path | None, SkillReport] = {}
    files = 0
    for p in _iter_files(root, skill_roots, all_files):
        text = _read_text(p)
        if text is None:
            continue
        files += 1
        rel = p.relative_to(base).as_posix()
        is_doc = p.suffix.lower() in DOC_SUFFIXES
        if _IGNORE_FILE.search("\n".join(text.splitlines()[:5])):
            found = []
        else:
            found = scan_text(text, rel, is_doc)
        if any(x.lower() in ("examples", "example") for x in p.relative_to(base).parts[:-1]):
            for f in found:
                _lower(f, "medium", "in an examples folder")
        if _HUMAN_DOC.match(p.name):
            for f in found:
                _lower(f, "medium", "human-facing doc, not loaded as agent instructions")
        if p.name == "SKILL.md":
            found += _frontmatter_findings(text, rel)
        s = owner(p)
        if s not in reports:
            name = s.name if s else (root.name if not skill_roots else "(outside any skill)")
            reports[s] = SkillReport(name=name, path=(s or root).relative_to(base).as_posix() or ".")
        reports[s].files += 1
        reports[s].findings.extend(found)

    for rep in reports.values():
        rep.findings.extend(_combo_findings(rep.findings))
        rep.findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule))
    # also list skills that had no readable files, so the count of skills is honest
    for s in skill_roots:
        reports.setdefault(s, SkillReport(name=s.name, path=s.relative_to(base).as_posix()))
    ordered = sorted(reports.values(), key=lambda r: (r.score, r.path))
    return ScanResult(root=str(root), skills=ordered, files_scanned=files)
