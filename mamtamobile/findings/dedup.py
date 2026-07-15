"""Finding dedup — a small Python normalizer keyed on the finding's identity.

Mobile analog of Mamta's ``backend/pkg/findingdedup``. Two findings are "the same"
when they share (category, target, param) after normalization — e.g. the same
missing-auth issue seen on many requests to one endpoint, or one exported-activity
finding reported by both the static and validation stages. ``dedup_key`` is
computed once and used by the store to suppress re-inserts; ``merge`` folds a
duplicate's evidence into the kept finding and keeps the higher severity.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .schema import SEVERITIES, Finding

_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # CRITICAL=0 … LOW=3


def _norm_endpoint(url: str) -> str:
    """Normalize an endpoint to its identity: host + path with numeric/uuid path
    segments collapsed, query dropped. So ``/api/users/12`` and ``/api/users/34``
    dedup to one IDOR family."""
    if not url:
        return ""
    parts = urlsplit(url if "://" in url else "//" + url)
    host = parts.netloc
    segs = []
    for seg in parts.path.split("/"):
        if not seg:
            continue
        if seg.isdigit() or re.fullmatch(r"[0-9a-fA-F]{8,}", seg) or re.search(r"\d", seg):
            segs.append("{id}")
        else:
            segs.append(seg.lower())
    return f"{host}/{'/'.join(segs)}"


def dedup_key(f: Finding) -> str:
    """Stable identity key for a finding across pipeline stages."""
    target = _norm_endpoint(f.endpoint) or (f.component or f.title).strip().lower()
    return f"{f.category.strip().lower()}|{target}"


def merge(kept: Finding, dup: Finding) -> Finding:
    """Fold ``dup`` into ``kept``: keep the higher severity, union evidence refs,
    and append distinct evidence text."""
    if _SEV_RANK.get(dup.severity, 3) < _SEV_RANK.get(kept.severity, 3):
        kept.severity = dup.severity
    kept.evidence_refs = {**dup.evidence_refs, **kept.evidence_refs}
    if dup.evidence and dup.evidence not in kept.evidence:
        kept.evidence = (kept.evidence + "\n---\n" + dup.evidence).strip("\n-")
    return kept
