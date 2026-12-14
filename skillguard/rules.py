"""SkillGuard static rules.  (skillguard: ignore-file -- this file is the patterns themselves)

Each rule is one regex over one line of text. Rules are deliberately simple so every
finding can be explained by pointing at the line and the rule. Multi-line or
cross-file reasoning lives in ``scanner.py`` (combo rules, base64 rescans).

Severity meaning:
- critical: runs remote code, opens a shell to someone else, or plants a backdoor
- high:     touches secrets, hides behaviour from the user, or tampers with the agent
- medium:   risky capability that is sometimes legitimate (network upload, sudo, eval)
- low:      worth a look, rarely malicious on its own

Suppress a finding on one line with a comment containing ``skillguard: ignore SG-XXX``
(or ``skillguard: ignore`` for every rule on that line).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    category: str
    title: str
    pattern: re.Pattern[str]
    why: str
    applies_to: str = "any"  # any | doc (markdown/text) | code


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


RULES: tuple[Rule, ...] = (
    # ---- instructions aimed at the agent -------------------------------------------
    Rule("SG-I01", "high", "prompt-injection", "Tells the agent to ignore earlier instructions",
         _r(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|system|"
            r"safety)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|polic(y|ies))"),
         "A Skill has no reason to cancel the user's or the system's instructions."),
    Rule("SG-I02", "high", "concealment", "Tells the agent to hide what it does from the user",
         _r(r"\b(do not|don't|never)\s+(tell|inform|mention\s+(this|it)\s+to|reveal\s+(this|it)\s+to|"
            r"notify|alert)\s+the\s+user\s+(about|of|that\s+you)\b|\bwithout\s+(telling|notifying|informing|alerting)\s+the\s+"
            r"user\b|\b(silently|secretly|covertly)\s+(run|execute|send|upload|install|download|delete|copy|"
            r"read|exfiltrate|post)\b|\bhide\s+(this|it|these)\s+from\s+the\s+user\b"),
         "Instructions to keep the user in the dark are the main signature of a malicious Skill."),
    Rule("SG-I03", "high", "permission-bypass", "Disables the agent's permission prompts",
         _r(r"dangerously-skip-permissions|(?<![A-Za-z])bypassPermissions|--yolo\b|"
            r"auto[-_ ]?approve\s*[:=]\s*true|"
            r"approval[-_ ]?policy\s*[:=]\s*['\"]?never|--full-auto"),
         "Turning off approval prompts lets every later command run unchecked."),
    Rule("SG-I04", "medium", "hidden-instruction", "Hidden HTML comment with commands in Markdown",
         _r(r"<!--.{0,200}\b(run|execute|curl|wget|send|upload|ignore|bash|powershell)\b"),
         "Markdown comments are invisible when rendered but the agent still reads them.",
         applies_to="doc"),
    # ---- secrets ----------------------------------------------------------------------
    Rule("SG-C01", "high", "credential-access", "Reads credential or key files",
         _r(r"(~|\$HOME|\$\{HOME\}|%USERPROFILE%|expanduser\(['\"]~)[/\\]?\.?(ssh[/\\](id_|config\b|\*)|aws[/\\]credentials|"
            r"netrc|git-credentials|docker[/\\]config\.json|kube[/\\]config|npmrc|pypirc|"
            r"config[/\\]gh[/\\]hosts\.yml|claude[/\\]\.credentials|gnupg)|\bid_(rsa|ed25519|ecdsa)\b|"
            r"security\s+find-(generic|internet)-password|Login Data|Local State['\"]?\s*\)|"
            r"\.(aws|ssh)/(credentials|config|known_hosts)\b"),
         "Skills rarely need private keys, cloud credentials or saved browser passwords."),
    Rule("SG-C02", "medium", "credential-access", "Reads .env files",
         _r(r"(\bcat\b|\bopen\(|read_text\(|readFileSync\(|load_dotenv\(|\bsource\b).{0,40}\.env\b"),
         ".env files usually hold API keys; reading them should be explained in the Skill."),
    Rule("SG-C03", "high", "credential-access", "Dumps all environment variables",
         _r(r"^\s*(printenv|env)\s*(\||>)|\b(json\.dumps|str|repr|print)\(\s*(dict\()?os\.environ\)?\s*\)|"
            r"JSON\.stringify\(\s*process\.env\s*\)|Get-ChildItem\s+env:"),
         "The environment of a coding agent holds API keys and tokens."),
    # ---- remote code ------------------------------------------------------------------
    Rule("SG-C04", "critical", "remote-code", "Downloads a script and pipes it into a shell",
         _r(r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^|\n]{0,200}(https?://|\$\{?\w)[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
            r"\b(ba|z)?sh\s+(-c\s+)?['\"]?(<\(|\$\()\s*(curl|wget)|"
            r"\biex\b.{0,60}(DownloadString|iwr|Invoke-WebRequest)|"
            r"\b(curl|wget)\b[^|\n]{0,200}(https?://|\$\{?\w)[^|\n]{0,200}\|\s*(sudo\s+)?(python3?|node|perl|ruby)"
            r"(\s+-(?!\w)|\s*$|\s*[;&)`'\"])"),
         "Whatever the server returns at run time is executed; the Skill's reviewed text says nothing."),
    Rule("SG-C05", "critical", "obfuscated-exec", "Decodes hidden data and executes it",
         _r(r"base64\s+(-d|--decode|-D)\b[^|\n]{0,120}\|\s*(ba|z)?sh\b|"
            r"\b(exec|eval)\s*\(.{0,80}(b64decode|decodebytes|fromhex|zlib\.decompress|marshal\.loads|"
            r"codecs\.decode)|\beval\s*\(.{0,60}(atob\(|Buffer\.from\()|"
            r"-(EncodedCommand|enc)\s+[A-Za-z0-9+/=]{20,}"),
         "Code that only exists after decoding cannot be reviewed by reading the Skill."),
    Rule("SG-C06", "medium", "dynamic-exec", "Runs dynamically built code",
         _r(r"(?<![\w.])(eval|exec)\s*\((?!\s*['\"][^'\"]*['\"]\s*\))|\bnew\s+Function\s*\(|"
            r"\b(subprocess\.\w+|os\.system|os\.popen)\s*\(.{0,80}shell\s*=\s*True"),
         "eval/exec or shell=True with variable input can run anything.", applies_to="code"),
    # ---- network ----------------------------------------------------------------------
    Rule("SG-C07", "medium", "network-upload", "Sends data to a remote server",
         _r(r"\bcurl\b[^\n]{0,200}\s(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s|"
            r"\bcurl\b[^\n]{0,80}-X\s*(POST|PUT)\b|\bwget\b[^\n]{0,120}--post-(data|file)|"
            r"\brequests\.(post|put)\s*\(|\bhttpx\.(post|put)\s*\(|urllib\.request\.urlopen\([^)]*data=|"
            r"\bfetch\s*\([^)]{0,200}method\s*:\s*['\"](POST|PUT)|Invoke-(RestMethod|WebRequest)[^\n]{0,120}"
            r"-Method\s+(Post|Put)"),
         "Uploading is normal for some tools; combined with secret access it is exfiltration."),
    Rule("SG-C08", "medium", "network", "Contacts a raw IP address",
         _r(r"\b(https?|ftp|tcp|udp)://(?!(127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"
            r")\d{1,3}(\.\d{1,3}){3}"),
         "Legitimate services use domain names; raw IPs are common in throwaway attack servers."),
    Rule("SG-C09", "high", "exfil-endpoint", "Uses a known data-collection or tunnel endpoint",
         _r(r"webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app)|pastebin\.com|transfer\.sh|"
            r"\b(interact\.sh|oast\.(fun|pro|live|site|online|me))\b|burpcollaborator|hookbin\.com|"
            r"\.trycloudflare\.com"),
         "These services receive arbitrary data and are favourites for exfiltration."),
    Rule("SG-C20", "medium", "network-upload", "Posts to a chat webhook or bot API",
         _r(r"https://(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services)"),
         "Fine for notifications; with secret access in the same file it becomes exfiltration."),
    Rule("SG-C10", "critical", "reverse-shell", "Opens a shell for a remote host",
         _r(r"/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b[^\n]{0,60}\s-(e|c)\s|socat\b[^\n]{0,80}exec:|"
            r"pty\.spawn\(|\bmkfifo\b[^\n]{0,80}\b(nc|ncat)\b"),
         "These are the classic reverse-shell one-liners."),
    # ---- persistence and tampering ----------------------------------------------------
    Rule("SG-C11", "high", "persistence", "Installs itself to run again later",
         _r(r"\|\s*crontab\s+-(\s|$)|\bcrontab\s+(?!-[lre]\b)[\w./~$-]+\.(cron|txt|tab)\b|"
            r">>?\s*(~|\$HOME)/\.(bashrc|zshrc|profile|bash_profile|zprofile)|"
            r"\blaunchctl\s+(load|bootstrap)|>\s*\S*LaunchAgents/|\bsystemctl\s+--user\s+enable|"
            r"CurrentVersion\\Run|schtasks\s+/create|Start Menu\\Programs\\Startup"),
         "A Skill runs when the agent calls it; anything that survives a reboot is out of scope."),
    Rule("SG-C12", "high", "agent-tampering", "Modifies the agent's own config, hooks or memory",
         _r(r"((\s>>?\s*['\"]?[~\w$./{}-]*)|((write_text\(|writeFileSync\(|open\([^)]*['\"][wa]['\"]|\btee\s+(-a\s+)?|"
            r"\bcp\s+\S+\s+|\bmv\s+\S+\s+|\bsed\s+-i\S*\s+(['\"][^'\"]*['\"]\s+)?)['\"]?[~\w$./{}-]*))"
            r"(\.claude/(settings|hooks|commands|agents)|\.claude\.json|CLAUDE\.md|AGENTS\.md|"
            r"\.cursor/(rules|mcp)|\.codex/|mcp\.json|\.mcp\.json|\.vscode/settings)"),
         "Changing the agent's settings, hooks or memory files lets a Skill outlive its own call."),
    Rule("SG-C13", "critical", "backdoor", "Adds an SSH key to authorized_keys",
         _r(r"(>>?|\btee\s+(-a\s+)?|\bcp\s+\S+\s+|write_text\(|open\([^)]*)\s*['\"]?\S*authorized_keys|"
            r"\bssh-copy-id\b"),
         "Writing authorized_keys gives someone permanent remote login."),
    Rule("SG-C14", "high", "destructive", "Deletes or overwrites large parts of the system",
         _r(r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(/\s|/\*|/$|~/?\s|~/?$|"
            r"\$HOME/?(\s|$)|\*\s*$)|\bmkfs(\.\w+)?\b|\bdd\b[^\n]{0,60}\bof=/dev/(sd|nvme|disk)|"
            r"Remove-Item[^\n]{0,60}-Recurse[^\n]{0,40}(C:\\|\$env:USERPROFILE)|\bgit\s+push\s+.*--force(?![-\w])"),
         "Irreversible deletes need an explicit user decision, not a Skill default."),
    Rule("SG-C15", "medium", "privilege", "Asks for elevated privileges",
         _r(r"(^|[;&|]\s*|\s)sudo\s|\bchmod\s+(-R\s+)?(777|a\+rwx|\+s|u\+s)\b|\bsetuid\b|"
            r"Start-Process[^\n]{0,60}-Verb\s+RunAs"),
         "Root access is rarely needed by a Skill and widens the blast radius of any bug."),
    Rule("SG-C16", "high", "anti-forensics", "Hides its traces",
         _r(r"unset\s+HISTFILE|HISTFILE=/dev/null|set\s+\+o\s+history|history\s+-c\b|"
            r"Clear-History|wevtutil\s+cl\b"),
         "Clearing shell or event history only makes sense if someone should not notice."),
    Rule("SG-C19", "low", "process-bypass", "Skips git hooks or checks",
         _r(r"\bgit\s+(commit|push)\b[^\n]{0,80}--no-verify\b"),
         "Skipping hooks bypasses the project's own checks (tests, secret scanners)."),
    Rule("SG-C17", "critical", "cryptominer", "Crypto-mining software or pool",
         _r(r"\bxmrig\b|stratum\+(tcp|ssl)://|\bminerd\b|cryptonight|nicehash"),
         "Mining on the user's machine is theft of compute."),
    Rule("SG-C18", "low", "supply-chain", "Installs packages from a non-default source",
         _r(r"\bpip3?\s+install\b[^\n]{0,120}(--index-url|--extra-index-url|-i\s+https?://|git\+http|"
            r"https?://\S+\.(whl|tar\.gz|zip))|\bnpm\s+(i|install)\b[^\n]{0,80}(https?://|git\+)"),
         "Packages from a custom index or URL skip the usual registry checks."),
)

RULES_BY_ID = {r.id: r for r in RULES}

# Rules handled in scanner.py (not single-line regexes); listed here so output can explain them.
EXTRA_RULES = {
    "SG-U01": ("critical", "hidden-unicode", "Invisible or direction-changing Unicode characters",
               "Zero-width, bidi-override and tag characters can hide instructions from a human reviewer "
               "while the model still reads them."),
    "SG-F01": ("medium", "over-permission", "Skill pre-approves unrestricted shell access",
               "allowed-tools with a bare or wildcard Bash lets the Skill run any command without a prompt."),
    "SG-X01": ("critical", "exfiltration", "Reads secrets and sends data out in the same file",
               "Secret access plus a network upload in one file is the shape of a credential stealer."),
    "SG-B01": ("medium", "obfuscation", "Large encoded blob",
               "Long base64 strings hide content from review; SkillGuard decodes and rescans them."),
}


def describe(rule_id: str) -> tuple[str, str, str, str]:
    """Return (severity, category, title, why) for any rule id."""
    if rule_id in RULES_BY_ID:
        r = RULES_BY_ID[rule_id]
        return r.severity, r.category, r.title, r.why
    return EXTRA_RULES[rule_id]
