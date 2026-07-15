"""On-device storage forensics — the insecure-data-storage detector.

mamtamobile's other phases only see HTTP traffic. This phase inspects what the app
persists on the device — the OWASP MASVS "Insecure Data Storage" class, where a huge
fraction of real mobile bugs live: plaintext credentials/tokens in shared_prefs,
unencrypted sensitive data in SQLite DBs, secrets in files / external storage, secrets
leaked to logcat, and ``android:allowBackup``.

Access to ``/data/data/<pkg>`` uses ``run-as <pkg>`` (works on debuggable apps) or a
rooted shell; it degrades gracefully (a ``forensics`` info finding) when neither is
available. All reads go through the injected ``PortalClient`` (raw ADB), so the
collection is unit-testable with a fake runner.
"""
from .scan import run_forensics

__all__ = ["run_forensics"]
