"""Universal OWASP API3:2023 Broken Object Property Level Authorization (Mass Assignment) Rules.

Detects unauthorized client-side injection of privileged object properties
(e.g., is_admin, is_superuser, is_staff, permissions, role=admin) across any REST/JSON API,
without false-positiving on legitimate authentication fields like {"username": "admin"}.
"""

import json
import re
from typing import Any

from app.security.models import AttackType, InspectionLocation, RuleMatch, Severity
from app.security.rules.base import BaseRule, clean_evidence

_FORBIDDEN_PRIVILEGE_KEYS = {
    "is_admin",
    "is_superuser",
    "is_staff",
    "is_root",
    "permissions",
    "privileges",
    "account_balance",
    "wallet_balance",
    "credit_limit",
    "verified_admin",
    "admin_override",
}

_BOOL_FLAG_KEYS = {
    "is_admin",
    "is_superuser",
    "is_staff",
    "is_root",
    "verified_admin",
    "admin_override",
}

_BALANCE_KEYS = {
    "account_balance",
    "wallet_balance",
    "credit_limit",
}

_PERMISSIONS_KEYS = {
    "permissions",
    "privileges",
}

_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")


def _decode_key_value(value_text: str) -> tuple[str, Any]:
    """Decodes the ``=value`` half of a JSON key inspection text.

    The engine sends ``key=<JSON literal>`` (see engine
    ``_json_key_value_text``): strings quoted, ``true``/``false``/``null``
    bare, numbers bare, containers as an emptiness sentinel (``[]`` /
    ``[...]``, ``{}`` / ``{...}``). Returns ``(kind, value)`` where kind
    is one of ``"string"``, ``"bool"``, ``"null"``, ``"number"``,
    ``"array"``, ``"object"``; a non-empty container decodes to ``True``
    as its value, an empty one to its empty container. A bare unquoted
    token (only possible from a direct caller, never the engine) is
    treated as a plain string.
    """
    v = value_text.strip()
    if v.startswith('"'):
        try:
            decoded = json.loads(v)
        except (json.JSONDecodeError, ValueError):
            decoded = v[1:-1] if len(v) >= 2 else v
        return "string", decoded if isinstance(decoded, str) else v
    if v == "true":
        return "bool", True
    if v == "false":
        return "bool", False
    if v == "null":
        return "null", None
    if v == "[]":
        return "array", []
    if v == "{}":
        return "object", {}
    if v.startswith("["):
        return "array", True
    if v.startswith("{"):
        return "object", True
    if _NUMBER_RE.fullmatch(v):
        return "number", v
    return "string", v


def _json_key_value_is_privileged(key: str, value_text: str) -> bool:
    """True only when a JSON ``key=value`` pair carries a privileged value.

    Mirrors the raw-body regex semantics: boolean flag keys match only on
    ``true``/``1``/``"true"``/``"yes"`` (case-insensitive); balance keys on
    a number or a non-empty string; permissions/privileges on ``true``, a
    non-empty string, or a non-empty array/object; role keys on a
    privileged role string. ``false``/``0``/``null``/``""``/empty
    containers never match.
    """
    kind, val = _decode_key_value(value_text)
    if key in _BOOL_FLAG_KEYS:
        if kind == "bool":
            return val is True
        if kind == "number":
            try:
                return float(val) == 1.0
            except (TypeError, ValueError):
                return False
        if kind == "string":
            return isinstance(val, str) and val.lower() in {"true", "1", "yes"}
        return False
    if key in _BALANCE_KEYS:
        if kind == "number":
            return True
        if kind == "string":
            return isinstance(val, str) and val != ""
        return False
    if key in _PERMISSIONS_KEYS:
        if kind == "bool":
            return val is True
        if kind == "string":
            return isinstance(val, str) and val != ""
        if kind in ("array", "object"):
            return bool(val)
        return False
    if key in _ROLE_FIELD_NAMES:
        return kind == "string" and isinstance(val, str) and val.lower() in _PRIVILEGED_ROLE_VALUES
    return False


_ROLE_FIELD_NAMES = {
    "role",
    "user_role",
    "account_role",
    "access_level",
    "privilege_level",
}

_PRIVILEGED_ROLE_VALUES = {
    "admin",
    "administrator",
    "superadmin",
    "superuser",
    "moderator",
    "root",
    "staff",
    "system",
    "owner",
}

_RAW_MASS_ASSIGNMENT_RE = re.compile(
    r"(?:^|[?&])(?:is_admin|is_superuser|is_staff|is_root)=(?:true|1|yes)\b"
    r"|(?:^|[?&])(?:role|user_role|access_level)=(?:admin|administrator|superadmin|superuser|moderator|root)\b"
    # JSON form (raw_body fallback when JSON traversal caps out at depth/node
    # limits): "is_admin": true / "role": "admin". Benign values (false, "user",
    # 0-as-string, null, empty containers) must NOT match.
    r'|"(?:is_admin|is_superuser|is_staff|is_root|verified_admin|admin_override)"\s*:\s*(?:true\b|1\b|"true"|"yes")'
    r'|"(?:role|user_role|account_role|access_level|privilege_level)"\s*:\s*"(?:admin|administrator|superadmin|superuser|moderator|root|staff|system|owner)"'
    r'|"(?:account_balance|wallet_balance|credit_limit)"\s*:\s*(?:-?\d|"[^"]+?")'
    r'|"(?:permissions|privileges)"\s*:\s*(?:\[[^\]\s]|"[^"]+?"|true\b|\{[^\s}])',
    re.IGNORECASE,
)


class PrivilegedKeyMassAssignmentRule(BaseRule):
    """Flags client-supplied administrative/financial object keys in JSON or query payloads."""

    # Outcome depends on location_key: the ".key("/"key:"/"form_key:" branch
    # only fires for key locations.
    location_key_sensitive = True

    def __init__(self) -> None:
        super().__init__(
            rule_id="MASS-001",
            attack_type=AttackType.MASS_ASSIGNMENT,
            severity=Severity.CRITICAL,
            confidence=0.98,
            description="Unauthorized privileged property injection (Mass Assignment)",
            rationale="Blocks client-supplied administrative flags (is_admin, is_superuser, is_staff, permissions).",
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if not input_text or location not in (InspectionLocation.BODY, InspectionLocation.QUERY):
            return None

        if location_key and ".key(" in location_key:
            # JSON key location: the engine inspects "key=<JSON literal>"
            # text, so the value is visible here. Fire ONLY on privileged
            # values — {"is_admin": false}, {"permissions": null} and
            # {"account_balance": null} must NOT match (trial-audit #4).
            # A bare key with no "=" (direct callers only; the engine
            # always attaches a value) falls through to the raw regex.
            if "=" in input_text:
                key_part, _, value_part = input_text.partition("=")
                key_norm = key_part.strip().lower()
                if _json_key_value_is_privileged(key_norm, value_part):
                    return RuleMatch(
                        rule_id=self.rule_id,
                        attack_type=self.attack_type,
                        severity=self.severity,
                        confidence=self.confidence,
                        description=self.description,
                        location=location,
                        location_key=location_key,
                        matched_pattern="forbidden_privileged_property_value",
                        evidence=clean_evidence(f"{key_norm}={value_part.strip()}"),
                        normalized_sample=input_text[:100],
                    )
        elif location_key and location_key.startswith(("key:", "form_key:")):
            # Query/form key locations carry the bare key name only, so the
            # pre-existing key-presence semantics stay: a bare privileged
            # key flags MASS-001 even with a benign value — a query string
            # "is_admin=false" still matches (see
            # test_mass_assignment_keyval_form_still_works).
            normalized_key = input_text.strip().lower()
            if normalized_key in _FORBIDDEN_PRIVILEGE_KEYS:
                return RuleMatch(
                    rule_id=self.rule_id,
                    attack_type=self.attack_type,
                    severity=self.severity,
                    confidence=self.confidence,
                    description=self.description,
                    location=location,
                    location_key=location_key,
                    matched_pattern="forbidden_privileged_property",
                    evidence=clean_evidence(f"{normalized_key}"),
                    normalized_sample=input_text[:100],
                )

        m = _RAW_MASS_ASSIGNMENT_RE.search(input_text)
        if m:
            return RuleMatch(
                rule_id=self.rule_id,
                attack_type=self.attack_type,
                severity=self.severity,
                confidence=self.confidence,
                description=self.description,
                location=location,
                location_key=location_key,
                matched_pattern=_RAW_MASS_ASSIGNMENT_RE.pattern,
                evidence=clean_evidence(m.group(0)),
                normalized_sample=input_text[:100],
            )
        return None


class PrivilegedRoleEscalationRule(BaseRule):
    """Flags attempts to self-assign administrative roles via role/access_level properties."""

    # Outcome depends on location_key: the leaf key is derived from it.
    location_key_sensitive = True

    def __init__(self) -> None:
        super().__init__(
            rule_id="MASS-002",
            attack_type=AttackType.MASS_ASSIGNMENT,
            severity=Severity.CRITICAL,
            confidence=0.98,
            description="Unauthorized administrative role escalation in request payload",
            rationale="Prevents privilege escalation through self-service role mutation.",
        )

    def evaluate(
        self,
        input_text: str,
        location: InspectionLocation,
        location_key: str | None = None,
    ) -> RuleMatch | None:
        if not input_text or location not in (InspectionLocation.BODY, InspectionLocation.QUERY):
            return None
        if not location_key:
            return None

        leaf_key = location_key.rsplit(".", 1)[-1].lower()
        if leaf_key in _ROLE_FIELD_NAMES:
            val_norm = input_text.strip().lower()
            if val_norm in _PRIVILEGED_ROLE_VALUES:
                return RuleMatch(
                    rule_id=self.rule_id,
                    attack_type=self.attack_type,
                    severity=self.severity,
                    confidence=self.confidence,
                    description=self.description,
                    location=location,
                    location_key=location_key,
                    matched_pattern="privileged_role_value",
                    evidence=clean_evidence(f"{leaf_key}={val_norm}"),
                    normalized_sample=input_text[:100],
                )
        return None


def get_mass_assignment_rules() -> list[BaseRule]:
    """Returns universal OWASP API3 Mass Assignment rules."""
    return [
        PrivilegedKeyMassAssignmentRule(),
        PrivilegedRoleEscalationRule(),
    ]
