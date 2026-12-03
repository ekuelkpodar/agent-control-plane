"""Shared primitives: canonical JSON, hashing, UUIDs, secret redaction."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

# Keys whose values must never be written to the audit ledger / logs in raw form.
_SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|apikey|authorization|credential|"
    r"private[_-]?key|client[_-]?secret|ssn|dob|date_of_birth|account_id|iban)",
    re.IGNORECASE,
)
# Inline secret shapes inside free text (bearer tokens, sk- keys, basic auth).
_SECRET_VALUE_RES = [
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/=]{8,}"),
    re.compile(r"\bsk-(live|test)-[A-Za-z0-9]{8,}\b"),
    re.compile(r"(?i)\b(api[_-]?key\s*[:=]\s*)([A-Za-z0-9\-._~+/=]{8,})"),
]


def new_id() -> str:
    """Portable UUID as String(36) — keeps SQL portable across SQLite/Postgres."""
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """Stable digest of an object (for inputs_digest fields)."""
    return sha256_hex(canonical_json(obj))


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_AWS_KEY_RE = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<![\w.])\+?\d[\d ().-]{8,16}\d(?![\w.])")

# Keys whose values stay readable in strict mode: identifiers and enumerations
# the platform itself produces, never free text supplied by users or tools.
DEFAULT_PUBLIC_KEYS = frozenset({
    "id", "task_id", "agent_id", "tool_id", "approval_id", "tenant_id", "step_id", "seq",
    "status", "decision", "event_type", "type", "kind", "risk_level", "risk_score", "scope",
    "role", "version", "result", "action", "action_hash", "policy_version_hash", "path",
    "required_approvals", "approvals_received", "count", "cost", "amount", "limit",
})


class _RedactionConfig:
    strict = False
    public_keys: frozenset[str] = DEFAULT_PUBLIC_KEYS
    extra_patterns: frozenset[str] = frozenset()
    detector = None  # callable(str) -> str, e.g. a Presidio or DLP-service wrapper


_cfg = _RedactionConfig()


def configure_redaction(*, strict: bool = False, public_keys: str = "",
                        extra_patterns: str = "", detector: str = "") -> None:
    """Process-wide redaction settings (called once at start-up).

    strict           plaintext sinks (the event log) keep only values under
                     allow-listed keys; everything else becomes a digest.
    public_keys      extra allow-listed key names, comma separated.
    extra_patterns   opt-in value patterns: "email", "phone".
    detector         "package.module:function" taking and returning a string;
                     the hook for an NER/DLP engine. Applied to every string.
    """
    _cfg.strict = strict
    _cfg.public_keys = DEFAULT_PUBLIC_KEYS | {k.strip() for k in public_keys.split(",") if k.strip()}
    _cfg.extra_patterns = frozenset(p.strip().lower() for p in extra_patterns.split(",") if p.strip())
    _cfg.detector = None
    if detector:
        import importlib

        module, _, name = detector.partition(":")
        _cfg.detector = getattr(importlib.import_module(module), name)


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def _mask(kind: str, value: str) -> str:
    return f"<redacted:{kind}:{sha256_hex(value)[:12]}>"


def _scrub_string(s: str) -> str:
    for rx in _SECRET_VALUE_RES:
        s = rx.sub(lambda m: m.group(1) + "<redacted:" + sha256_hex(m.group(0))[:12] + ">", s)
    s = _PEM_RE.sub(lambda m: _mask("private-key", m.group(0)), s)
    s = _JWT_RE.sub(lambda m: _mask("jwt", m.group(0)), s)
    s = _AWS_KEY_RE.sub(lambda m: _mask("aws-key", m.group(0)), s)
    s = _SSN_RE.sub(lambda m: _mask("ssn", m.group(0)), s)
    s = _CARD_RE.sub(lambda m: _mask("pan", m.group(0)) if _luhn(m.group(0)) else m.group(0), s)
    s = _IBAN_RE.sub(lambda m: _mask("iban", m.group(0)), s)
    if "email" in _cfg.extra_patterns:
        s = _EMAIL_RE.sub(lambda m: _mask("email", m.group(0)), s)
    if "phone" in _cfg.extra_patterns:
        s = _PHONE_RE.sub(lambda m: _mask("phone", m.group(0)), s)
    if _cfg.detector is not None:
        s = _cfg.detector(s)
    return s


def sensitive_fields(json_schema: dict | None) -> set[str]:
    """Property names a tool schema declares sensitive (``"x-sensitive": true``).
    Declared classification is the reliable control; the patterns above are a
    backstop for free text."""
    out: set[str] = set()

    def walk(node):
        if not isinstance(node, dict):
            return
        for name, prop in (node.get("properties") or {}).items():
            if isinstance(prop, dict):
                if prop.get("x-sensitive"):
                    out.add(name)
                walk(prop)
        if isinstance(node.get("items"), dict):
            walk(node["items"])

    walk(json_schema or {})
    return out


def _digest_marker(value: Any) -> dict:
    return {"__redacted__": True, "digest": sha256_hex(canonical_json(value))}


def redact(obj: Any, extra_keys: set[str] | frozenset[str] = frozenset(), *,
           plaintext_sink: bool = False, _key: str | None = None) -> Any:
    """Redact-before-write: replace secret/PII values with digests, never raw values.

    Two layers. Declared: keys named sensitive (by pattern, or by a tool
    schema's ``x-sensitive``) are always replaced. Detected: value patterns and
    the optional detector scrub free text, which is best effort by nature.

    ``plaintext_sink=True`` marks a destination stored unencrypted (the event
    log). There, strict mode replaces every value whose key is not on the
    public allow-list, so nothing depends on detection."""
    strict = plaintext_sink and _cfg.strict
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k) in extra_keys or _SECRET_KEY_RE.search(str(k)):
                out[k] = _digest_marker(v)
            else:
                out[k] = redact(v, extra_keys, plaintext_sink=plaintext_sink, _key=str(k))
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v, extra_keys, plaintext_sink=plaintext_sink, _key=_key) for v in obj]
    if strict and obj is not None and not isinstance(obj, bool) and _key not in _cfg.public_keys:
        return _digest_marker(obj)
    if isinstance(obj, str):
        return _scrub_string(obj)
    return obj
