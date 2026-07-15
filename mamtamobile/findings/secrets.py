"""Reusable secret / PII / key-material detectors.

Shared by the passive traffic rules and the on-device forensics scanner so both
recognise the same secret classes. Each detector is (label, severity, cwe, regex).
``scan_text`` runs the catalog over any blob and returns concrete hits with a
redacted excerpt (so evidence never dumps the full secret).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# --- per-service / high-signal key material ------------------------------- #
# (label, severity, cwe, pattern). Ordered most-specific first.
_PATTERNS: list[tuple[str, str, str, re.Pattern]] = [
    ("AWS access key id", "HIGH", "CWE-798", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS secret access key", "CRITICAL", "CWE-798",
     re.compile(r"(?i)aws.{0,20}?(secret|access).{0,20}?['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("Google API key", "HIGH", "CWE-798", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Firebase Cloud Messaging key", "HIGH", "CWE-798", re.compile(r"\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b")),
    ("Google OAuth client secret", "HIGH", "CWE-798", re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b")),
    ("Stripe live secret key", "CRITICAL", "CWE-798", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("Stripe restricted key", "HIGH", "CWE-798", re.compile(r"\brk_live_[0-9a-zA-Z]{20,}\b")),
    ("GitHub token", "HIGH", "CWE-798", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", "HIGH", "CWE-798", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Twilio API key", "HIGH", "CWE-798", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("Mapbox token", "MEDIUM", "CWE-798", re.compile(r"\bpk\.eyJ[0-9A-Za-z_\-]{50,}\b")),
    ("RSA/EC private key", "CRITICAL", "CWE-312",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JWT", "MEDIUM", "CWE-522", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{5,}")),
    ("Generic credential assignment", "MEDIUM", "CWE-798", re.compile(
        r"(?i)\b(api[_-]?key|secret|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
        r"password|passwd|pwd|private[_-]?key|auth[_-]?token|bearer)\b\s*[=:]\s*['\"]?([A-Za-z0-9._\-/+]{8,})")),
]

# --- PII ------------------------------------------------------------------- #
_PII: list[tuple[str, str, str, re.Pattern]] = [
    ("Payment card number", "HIGH", "CWE-312",
     re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6011[0-9]{12})\b")),
    ("Email address", "LOW", "CWE-359", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("US SSN", "HIGH", "CWE-359", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("IPv4 address", "LOW", "CWE-200", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]


@dataclass
class SecretHit:
    label: str
    severity: str
    cwe: str
    excerpt: str          # redacted match, safe to show as evidence
    kind: str             # "secret" | "pii"


def _redact(m: str) -> str:
    m = m.strip().strip("'\"")
    if len(m) <= 12:
        return m[:3] + "…"
    return f"{m[:6]}…{m[-4:]} ({len(m)} chars)"


def scan_text(text: str, *, include_pii: bool = True, max_hits: int = 12) -> list[SecretHit]:
    """Scan a blob for secrets (+ optionally PII). Deduped by (label, excerpt)."""
    if not text:
        return []
    out: list[SecretHit] = []
    seen: set[str] = set()
    catalog = _PATTERNS + (_PII if include_pii else [])
    for label, sev, cwe, pat in catalog:
        for m in pat.finditer(text):
            raw = m.group(0)
            exc = _redact(raw)
            key = f"{label}|{exc}"
            if key in seen:
                continue
            seen.add(key)
            out.append(SecretHit(label=label, severity=sev, cwe=cwe, excerpt=exc,
                                  kind=("pii" if (label, sev, cwe, pat) in _PII else "secret")))
            if len(out) >= max_hits:
                return out
    return out


# --- host scope (noise control) ------------------------------------------- #
# Well-known third-party analytics/SDK hosts — low-value for app-security findings.
_NOISE_HOSTS = (
    "connectivitycheck.gstatic.com", "clients3.google.com", "google-analytics.com",
    "googletagmanager.com", "crashlytics.com", "app-measurement.com", "firebaseinstallations",
    "graph.facebook.com", "settings.crashlytics.com", "in.appcenter.ms", "sentry.io",
    "doubleclick.net", "adservice.google.com", "branch.io", "appsflyer.com", "adjust.com",
)


def is_noise_host(host: str) -> bool:
    """True for well-known third-party analytics/telemetry hosts, so low-value rules
    can skip them and keep the report first-party-focused."""
    h = (host or "").lower()
    return any(n in h for n in _NOISE_HOSTS)
