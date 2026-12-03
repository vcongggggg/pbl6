import re

from app.security.models import AttackType, InspectionLocation, RuleMatch, Severity
from app.security.rules.base import BaseRule, RegexRule, clean_evidence

_CMD3_STATIC_RE = re.compile(r"(?i)\b(?:cmd(?:\.exe)?\s*/(?:c|k)|certutil\s+-urlcache)(?:\b|\s)")
_POWERSHELL_START_RE = re.compile(r"(?i)\bpowershell(?:\.exe)?\s+")
_POWERSHELL_FLAG_RE = re.compile(
    r"(?i)(?:^|\s)(?:-[eE]nc|-[cC]ommand|-[eE]xecutionPolicy|-[nN]o[pP](?:rofile)?|"
    r"-[nN]on[iI](?:nteractive)?|-[wW](?:indow[sS]tyle)?\s+[hH]idden|-[cC](?:\s|$))"
)

_CMD4_SHELL_RE = re.compile(
    r"(?i)(?:\bnc\s+(?:-\w+\s+){0,10}\d+\.\d+\.\d+\.\d+\s+\d+\s+-e\s+/bin/(?:sh|bash)|/bin/(?:ba)?sh\s+-i)"
)
_PIPE_SHELL_RE = re.compile(r"(?i)\|\s*(?:sh|bash|zsh)\b")
_CURL_WGET_RE = re.compile(r"(?i)\b(?:curl|wget)\s+")


class PowerShellExecutionRule(BaseRule):
    """Linear-time CMD-003 detector without overlapping regex backtracking."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="CMD-003",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.95,
            description="Windows Command Shell and PowerShell Execution",
            rationale=(
                "Detects invocation of cmd.exe /c, PowerShell encoded commands, "
                "or certutil downloaders without ReDoS backtracking (A-01)."
            ),
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if not input_text:
            return None

        m = _CMD3_STATIC_RE.search(input_text)
        if m:
            return RuleMatch(
                rule_id=self.rule_id,
                attack_type=self.attack_type,
                severity=self.severity,
                confidence=self.confidence,
                description=self.description,
                location=location,
                location_key=location_key,
                matched_pattern=_CMD3_STATIC_RE.pattern,
                evidence=clean_evidence(m.group(0)),
                normalized_sample=input_text[:100],
            )

        # Scan each PowerShell command segment once up to the next shell separator.
        pos = 0
        n = len(input_text)
        while pos < n:
            ps_match = _POWERSHELL_START_RE.search(input_text, pos)
            if not ps_match:
                break
            after_ws = ps_match.end()
            seg_end = n
            for sep in ("\n", ";", "&", "|"):
                idx = input_text.find(sep, after_ws)
                if idx != -1 and idx < seg_end:
                    seg_end = idx
            # Include trailing whitespace of _POWERSHELL_START_RE so _POWERSHELL_FLAG_RE
            # matches its leading `(?:^|\s)` separator even when pos > 0.
            if _POWERSHELL_FLAG_RE.search(input_text, after_ws - 1, seg_end):
                return RuleMatch(
                    rule_id=self.rule_id,
                    attack_type=self.attack_type,
                    severity=self.severity,
                    confidence=self.confidence,
                    description=self.description,
                    location=location,
                    location_key=location_key,
                    matched_pattern=_POWERSHELL_FLAG_RE.pattern,
                    evidence=clean_evidence(input_text[ps_match.start():min(seg_end, ps_match.start() + 120)]),
                    normalized_sample=input_text[:100],
                )
            pos = seg_end + 1
        return None


class PipeReverseShellRule(BaseRule):
    """Linear-time CMD-004 detector anchoring on pipe-to-shell instead of repeated curl tokens."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="CMD-004",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.95,
            description="Network Reverse Shell and Pipe Execution",
            rationale=(
                "Detects piped script executions (curl ... | bash) "
                "or netcat reverse shells (nc -e /bin/sh) in O(N) time (A-01)."
            ),
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if not input_text:
            return None

        m = _CMD4_SHELL_RE.search(input_text)
        if m:
            return RuleMatch(
                rule_id=self.rule_id,
                attack_type=self.attack_type,
                severity=self.severity,
                confidence=self.confidence,
                description=self.description,
                location=location,
                location_key=location_key,
                matched_pattern=_CMD4_SHELL_RE.pattern,
                evidence=clean_evidence(m.group(0)),
                normalized_sample=input_text[:100],
            )

        for pipe_match in _PIPE_SHELL_RE.finditer(input_text):
            pipe_idx = pipe_match.start()
            seg_start = max(
                0,
                input_text.rfind("\n", 0, pipe_idx) + 1,
                input_text.rfind(";", 0, pipe_idx) + 1,
                input_text.rfind("&", 0, pipe_idx) + 1,
                input_text.rfind("|", 0, pipe_idx) + 1,
            )
            if _CURL_WGET_RE.search(input_text, seg_start, pipe_idx):
                return RuleMatch(
                    rule_id=self.rule_id,
                    attack_type=self.attack_type,
                    severity=self.severity,
                    confidence=self.confidence,
                    description=self.description,
                    location=location,
                    location_key=location_key,
                    matched_pattern=_PIPE_SHELL_RE.pattern,
                    evidence=clean_evidence(input_text[seg_start:pipe_match.end()]),
                    normalized_sample=input_text[:100],
                )
        return None


def get_command_injection_rules() -> list[BaseRule]:
    """Returns the deterministic Command Injection rule collection."""
    return [
        RegexRule(
            rule_id="CMD-001",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.95,
            description="Shell Metacharacter Command Chaining",
            rationale=(
                "Detects shell metacharacters (; | && ||) chained with core OS utilities "
                "(whoami, id, uname, cat, env, printenv, ls, dir, head, tail, sh, bash, python, etc.)."
            ),
            pattern=r"""(?i)(?:[;&|`]\s*(?:whoami|id|uname(?:\s+-a)?|cat(?:\s+[/\\]etc)?|netstat|ifconfig|ipconfig|hostname|env|printenv|ls|dir|head|tail|sh|bash|python|python3|perl|php|ruby|awk|sed|sleep|curl|wget|base64|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b)""",
        ),
        RegexRule(
            rule_id="CMD-002",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.95,
            description="Subshell and Backtick Command Substitution",
            rationale="Detects $() or backtick command substitution evaluating shell binaries.",
            pattern=r"""(?i)(?:\$\((?:whoami|id|cat|uname|ls|dir|pwd|curl|wget|env|printenv|head|tail|sh|bash|python|python3|perl|php|ruby|awk|sed|sleep|base64)\b|`\s*(?:whoami|id|cat|uname|ls|dir|pwd|curl|wget|env|printenv|head|tail|sh|bash|python|python3|perl|php|ruby|awk|sed|sleep|base64)\b[^`]*`)""",
        ),
        PowerShellExecutionRule(),
        PipeReverseShellRule(),
        RegexRule(
            rule_id="CMD-005",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.96,
            description="Shell Quote-Splitting, $@ Variable Splitting, and $IFS Obfuscation",
            rationale=(
                "Detects evasion techniques splitting shell binaries with empty quotes "
                "(w''hoami), $@/$* variables (c$@at), or ${IFS}/$IFS whitespace substitution."
            ),
            pattern=r"""(?i)(?:(?:[;&|`{,]\s*|\b)[a-z]{1,4}(?:''|""|\$(?:@|\*|\{\}))[a-z]{1,8}\b|\$\{?IFS\}?)""",
        ),
        RegexRule(
            rule_id="CMD-006",
            attack_type=AttackType.COMMAND_INJECTION,
            severity=Severity.CRITICAL,
            confidence=0.95,
            description="Wildcard-Globbing Shell Execution and Server-Side Include (SSI) Directive Injection",
            rationale=(
                "Detects wildcard-globbed filesystem binary invocations (/???/c?t, /bin/c?t) "
                "chained after shell separators and SSI directives (<!--#exec / <!--#include). "
                "Wave 7A #1: the path segment is bounded by [^\\n;&|\\\\]{0,200} (no newline, "
                "no ; & |, no backslash) so a missing wildcard cannot backtrack: "
                "';/a/b' and ';/bin/ls' do NOT match, ';/bin/c?t' and ';/bin/*' do."
            ),
            pattern=(
                r"""(?i)(?:(?:[;&|`]\s*|&&\s*|\|\|\s*)/[^\n;&|\\]{0,200}[?*]"""
                r"""|<!--\s*#\s*(?:exec|include|config|echo|fsize|flastmod|printenv)\b)"""
            ),
        ),
    ]
