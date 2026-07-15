"""Turn collected on-device storage into ``Finding``s (source ``forensics``).

Rules: secrets/PII/private-keys in shared_prefs (worst — often plaintext session
tokens), unencrypted sensitive data in SQLite DBs, secrets in files / external
storage, secrets leaked to logcat, and ``android:allowBackup`` enabled.
"""
from __future__ import annotations

import logging
from pathlib import Path

from ..config import Config
from ..findings.schema import Finding
from ..findings.secrets import scan_text
from .collect import Artifact, Collection, Collector

logger = logging.getLogger("mamtamobile.forensics")

# Where a hit is worse because the store is app-private and expected to be safe.
_KIND_CTX = {
    "prefs": ("Insecure Data Storage", "shared_prefs (world-private, but plaintext)"),
    "db": ("Insecure Data Storage", "SQLite database (unencrypted)"),
    "file": ("Insecure Data Storage", "app files directory"),
    "external": ("Insecure Data Storage", "EXTERNAL storage (world-readable on old Android)"),
    "logcat": ("Sensitive Information in Logs", "logcat"),
}
# External storage + prefs storing secrets is a bump-up in severity.
_BUMP = {"prefs", "external"}


def _finding_for(art: Artifact, hit) -> Finding:
    cat, where = _KIND_CTX.get(art.kind, ("Insecure Data Storage", art.kind))
    sev = hit.severity
    if art.kind == "external" and sev in ("MEDIUM", "LOW"):
        sev = "HIGH"  # anything sensitive on external storage is worse
    title = f"{hit.label} in {where}"
    return Finding(
        severity=sev, title=title, category=cat, cwe=hit.cwe, confidence="high",
        source="forensics", component=art.path,
        description=(f"A {hit.label.lower()} was found in on-device storage at "
                     f"{art.path}. App-private stores must not hold plaintext secrets or PII; "
                     f"use the Android Keystore / EncryptedSharedPreferences."),
        evidence=f"{art.path}\n{hit.kind}: {hit.excerpt}",
        remediation=("Store secrets in the Android Keystore; use EncryptedSharedPreferences / "
                     "SQLCipher for sensitive data; never write secrets to external storage or logs."),
        evidence_refs={"path": art.path, "store": art.kind, "label": hit.label},
    )


def _scan_artifacts(arts: list[Artifact], store) -> int:
    added = 0
    for art in arts:
        for hit in scan_text(art.text, include_pii=(art.kind != "file")):
            f = _finding_for(art, hit)
            key = f"forensics|{art.kind}|{hit.label}|{Path(art.path).name}"
            if store.has_dedup_key(key):
                continue
            store.add_finding(f, dedup_key=key)
            added += 1
    return added


def run_forensics(cfg: Config, store, package: str, portal=None,
                  static_findings=None, on_event=None) -> int:
    """Collect + scan on-device storage. Returns findings added. Never raises for a
    missing/non-debuggable device — records a note-finding and returns 0."""
    if portal is None:
        from ..device.portal import PortalClient
        portal = PortalClient()

    if not portal.device_serials():
        return 0

    def shell(cmd: str) -> str:
        return portal.adb_shell(cmd).get("output", "") or ""

    col: Collection = Collector(shell, package).collect()
    if on_event:
        _safe(on_event, {"type": "forensics", "access": col.access,
                         "artifacts": len(col.artifacts)})

    added = _scan_artifacts(col.artifacts, store)

    # logcat secrets (best-effort — the app may have logged tokens).
    try:
        logs = portal.logcat(lines=400)
        added += _scan_artifacts([Artifact(path="logcat", kind="logcat", text=logs)], store)
    except Exception:  # noqa: BLE001
        pass

    # android:allowBackup — from the Scout static report if present.
    added += _check_allow_backup(store, package, static_findings)

    if col.access == "none" and added == 0:
        store.add_finding(Finding(
            severity="LOW", title="On-device storage not inspected", category="Coverage",
            source="forensics", confidence="low",
            description="; ".join(col.notes) or "app data dir unreadable",
            component=package), dedup_key="forensics|no-access")
    return added


def _check_allow_backup(store, package: str, static_findings) -> int:
    for f in (static_findings or []):
        blob = f"{f.title} {f.description} {f.category}".lower()
        if "allowbackup" in blob or "allow_backup" in blob or "backup" in f.category.lower():
            fin = Finding(
                severity="MEDIUM", title="android:allowBackup enabled",
                category="Insecure Data Storage", cwe="CWE-530", source="forensics", confidence="medium",
                description=("The app allows ADB/cloud backup of its private data, so an attacker "
                             "with adb access can extract stored secrets and files."),
                component=package,
                remediation="Set android:allowBackup=false or configure a strict fullBackupContent.")
            store.add_finding(fin, dedup_key="forensics|allowBackup")
            return 1
    return 0


def _safe(on_event, d):
    try:
        on_event(d)
    except Exception:  # noqa: BLE001
        pass
