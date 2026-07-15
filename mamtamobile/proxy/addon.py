"""mitmproxy addon — persists intercepted traffic into the per-scan store.

Loaded by ``mitmdump -s addon.py``. Runs in mitmproxy's own process, so it reads
the scan identity from the environment (``MM_SCAN_ID`` + ``MM_REPORT_DIR``, set by
``proxy.setup.start_capture``) and opens the same SQLite the passive workers read
(SQLite WAL + busy-timeout handle the cross-process access).

Each response is turned into a ``TrafficEntry`` tagged with ``screen`` — the subgoal
that was active when the request fired, read from a marker file the orchestrator
updates from MobileRun's event stream. That gives the mobile equivalent of
Playwright's request→page correlation without any MobileRun source change.
"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from mamtamobile.config import load_config
from mamtamobile.findings.schema import TrafficEntry
from mamtamobile.findings.store import FindingsStore

# Cap stored bodies so a large download doesn't bloat the DB; scanners only need a
# representative slice.
_MAX_BODY = 200_000


def _text(data: bytes | None) -> str:
    if not data:
        return ""
    return data[:_MAX_BODY].decode("utf-8", "replace")


class TrafficCapture:
    def __init__(self) -> None:
        cfg = load_config()
        self.scan_id = os.environ.get("MM_SCAN_ID") or cfg.pinned_scan_id or "adhoc"
        self.report_dir = cfg.report_dir
        self.store = FindingsStore.for_scan(self.report_dir, self.scan_id)
        self._marker = Path(self.report_dir) / self.scan_id / ".current_screen"
        self._identity_marker = Path(self.report_dir) / self.scan_id / ".current_identity"
        # UI in-flight tampering: only apply armed rewrite rules when explicitly on.
        self.rewrite_on = os.environ.get("MM_PROXY_REWRITE", "0").lower() in ("1", "true", "yes", "on")

    def _screen(self) -> str:
        try:
            return self._marker.read_text(encoding="utf-8").strip()[:200]
        except OSError:
            return ""

    def _identity(self) -> str:
        try:
            return self._identity_marker.read_text(encoding="utf-8").strip()[:80]
        except OSError:
            return ""

    def request(self, flow) -> None:  # mitmproxy hook — mutate the OUTBOUND request
        """Apply armed rewrite rules to a matching outbound request before it is
        forwarded — the client-side-validation-bypass primitive for bizlogic tests."""
        if not self.rewrite_on:
            return
        try:
            from mamtamobile.bizlogic.rewrite import apply_rules, load_rules
        except ImportError:
            # In-flight rewrite is a full-Hunt-Droid feature; the standalone mobile-MCP
            # build does not ship bizlogic, so this is a no-op here.
            return

        rules = load_rules(self.report_dir, self.scan_id)
        if not rules:
            return
        req = flow.request
        url, headers, body, applied = apply_rules(
            rules, req.method, req.pretty_url,
            {k: v for k, v in req.headers.items()}, _text(req.raw_content))
        if not applied:
            return
        # Write the mutation back onto the flow.
        new = urlsplit(url)
        req.path = new.path + (("?" + new.query) if new.query else "")
        for k, v in headers.items():
            req.headers[k] = v
        if body:
            req.set_content(body.encode("utf-8"))

    def response(self, flow) -> None:  # mitmproxy hook — flow: http.HTTPFlow
        req = flow.request
        resp = flow.response
        entry = TrafficEntry(
            scan_id=self.scan_id,
            screen=self._screen(),
            identity=self._identity(),
            method=req.method,
            url=req.pretty_url,
            host=req.pretty_host,
            scheme=req.scheme,
            req_headers={k: v for k, v in req.headers.items()},
            req_body=_text(req.raw_content),
            status=resp.status_code if resp else 0,
            resp_headers={k: v for k, v in (resp.headers.items() if resp else [])},
            resp_body=_text(resp.raw_content) if resp else "",
            tls=req.scheme == "https",
        )
        self.store.add_traffic(entry)


addons = [TrafficCapture()]
