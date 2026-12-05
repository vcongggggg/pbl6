"""Universal OWASP API7:2023 Server-Side Request Forgery (SSRF) Detection Rules.

Inspects query parameters and request body values (never normal HTTP headers like
Origin/Referer or static URI paths) for internal loopback, RFC1918 private networks,
cloud instance metadata services, dangerous non-HTTP URI schemes, and IP obfuscation.
"""

import ipaddress
import re
import socket
from typing import Pattern
from urllib.parse import urlparse

from app.security.models import AttackType, InspectionLocation, RuleMatch, Severity
from app.security.rules.base import BaseRule, RegexRule, clean_evidence


class ParameterScopedRegexRule(RegexRule):
    """Evaluates SSRF regex patterns strictly on query/body parameter values."""

    # Outcome depends on location_key: key locations are skipped entirely.
    location_key_sensitive = True

    def __init__(
        self,
        rule_id: str,
        severity: Severity,
        confidence: float,
        description: str,
        rationale: str,
        pattern: str | Pattern[str],
    ) -> None:
        super().__init__(
            rule_id=rule_id,
            attack_type=AttackType.SSRF,
            severity=severity,
            confidence=confidence,
            description=description,
            rationale=rationale,
            pattern=pattern,
            flags=re.IGNORECASE | re.DOTALL,
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if location not in (InspectionLocation.QUERY, InspectionLocation.BODY):
            return None
        if location_key and (location_key.startswith(("key:", "form_key:")) or ".key(" in location_key):
            return None
        return super().evaluate(input_text=input_text, location=location, location_key=location_key)


_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


_WILD_OR_LOCAL_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "nip.io",
    "sslip.io",
    "xip.io",
    "localtest.me",
    "lvh.me",
)


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified)


class NormalizedHostIPRule(BaseRule):
    """Blocks SSRF URLs whose host normalizes to a non-public IP (SSRF-005).

    Fix4 #3: SSRF-003 only matches full 4-octet dotted quads, so
    inet_aton-style short forms (``127.1``, ``127.0.1``, ``0``, ``10.1``),
    dotted-hex quads (``0x7f.0.0.1``) and IPv4-mapped IPv6
    (``[::ffff:127.0.0.1]``) all sailed through with score 0.0. This rule
    parses the URL host and normalizes it with ``ipaddress`` —
    ``socket.inet_aton`` for the short forms, ``.ipv4_mapped`` for mapped
    IPv6 — and blocks when the resolved IP is private, loopback,
    link-local or reserved. The regex rules stay as a fast pre-filter;
    this rule only adds the forms they cannot express.
    """

    # Outcome depends on location_key: key locations are skipped entirely.
    location_key_sensitive = True

    def __init__(self) -> None:
        super().__init__(
            rule_id="SSRF-005",
            attack_type=AttackType.SSRF,
            severity=Severity.CRITICAL,
            confidence=0.96,
            description="SSRF URL host normalizes to a private/loopback/reserved IP",
            rationale="Blocks SSRF pivots using short-form, hex, or IPv4-mapped IPv6 loopback/private addresses.",
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if not input_text or location not in (InspectionLocation.QUERY, InspectionLocation.BODY):
            return None
        if location_key and (location_key.startswith(("key:", "form_key:")) or ".key(" in location_key):
            return None
        if "://" not in input_text:
            return None
        for m in _URL_RE.finditer(input_text):
            if self._blocked_host(m.group(0)) is not None:
                return RuleMatch(
                    rule_id=self.rule_id,
                    attack_type=self.attack_type,
                    severity=self.severity,
                    confidence=self.confidence,
                    description=self.description,
                    location=location,
                    location_key=location_key,
                    matched_pattern="ssrf_normalized_private_ip_host",
                    evidence=clean_evidence(m.group(0)),
                    normalized_sample=input_text[:100],
                )
        return None

    @staticmethod
    def _blocked_host(url: str) -> str | None:
        """Returns the offending host when the URL host resolves to a non-public IP, else None."""
        try:
            host = urlparse(url).hostname
        except ValueError:
            return None
        if not host:
            return None
        host = host.strip().lower().rstrip(".")
        if not host:
            return None
        if any(host == sfx or host.endswith(f".{sfx}") for sfx in _WILD_OR_LOCAL_SUFFIXES):
            return host
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            pass
        if ip is None:
            # inet_aton-style short forms: "127.1" -> 127.0.0.1, "0" ->
            # 0.0.0.0, "10.1" -> 10.0.0.1, "0x7f.0.0.1" -> 127.0.0.1,
            # decimal "2130706433" and octal "0177.0.0.1" likewise.
            try:
                ip = ipaddress.IPv4Address(socket.inet_aton(host))
            except (OSError, ValueError):
                ip = None
        if ip is not None:
            return host if _is_non_public_ip(ip) else None
        # Fix5 #3: resolve custom hostnames via DNS and block if any returned address
        # is non-public (fail-open on OSError/gaierror so benign offline domains do
        # not false-positive while wildcard-DNS suffixes above are blocked deterministically).
        try:
            addrinfos = socket.getaddrinfo(host, None)
        except OSError:
            return None
        for info in addrinfos:
            raw_addr = info[4][0].split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(raw_addr)
            except ValueError:
                continue
            if _is_non_public_ip(resolved_ip):
                return host
        return None


def get_ssrf_rules() -> list[BaseRule]:
    """Returns universal target-agnostic SSRF signature rules."""
    return [
        ParameterScopedRegexRule(
            rule_id="SSRF-001",
            severity=Severity.CRITICAL,
            confidence=0.98,
            description="Dangerous non-HTTP URI scheme (file/gopher/dict/ldap/tftp)",
            rationale="Blocks local file read and internal protocol smuggling via SSRF sinks.",
            pattern=r"\b(?:file|gopher|dict|ldap|ldaps|tftp|netdoc|jar|php)://[^\s'\"<>]+",
        ),
        ParameterScopedRegexRule(
            rule_id="SSRF-002",
            severity=Severity.CRITICAL,
            confidence=0.99,
            description="Cloud Instance Metadata Service (IMDS) SSRF probe",
            rationale="Blocks credential theft against AWS/GCP/Azure/Alibaba metadata endpoints.",
            pattern=(
                r"(?:https?://)?(?:169\.254\.169\.254|100\.100\.100\.200|"
                r"metadata\.google\.internal|metadata\.azure\.com|\[?fd00:ec2::254\]?)(?:[:/?#&\s]|$)"
            ),
        ),
        ParameterScopedRegexRule(
            rule_id="SSRF-003",
            severity=Severity.CRITICAL,
            confidence=0.96,
            description="Internal loopback or RFC1918 private network URL in parameter",
            rationale="Blocks SSRF pivots targeting localhost, IPv6 loopback, or private LAN services.",
            pattern=(
                r"\bhttps?://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|"
                r"\[::1?\]|\[0:0:0:0:0:0:0:1\]|"
                r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                r"192\.168\.\d{1,3}\.\d{1,3}|"
                r"172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(?:[:/?#&\s]|$)"
            ),
        ),
        ParameterScopedRegexRule(
            rule_id="SSRF-004",
            severity=Severity.CRITICAL,
            confidence=0.97,
            description="Decimal, hexadecimal, or octal obfuscated loopback/metadata IP URL",
            rationale="Blocks SSRF filter bypasses using integer or hex IPv4 representations.",
            pattern=(
                r"\bhttps?://(?:0x7f[0-9a-f]{6}|2130706433|0177\.[0-7.]+|"
                r"2852039166|0xa9fea9fe)(?:[:/?#&\s]|$)"
            ),
        ),
        NormalizedHostIPRule(),
    ]
