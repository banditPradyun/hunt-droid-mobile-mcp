"""Traffic capture — mitmproxy addon + device routing.

The device is routed through mitmproxy (``settings put global http_proxy``); the
addon writes each request/response into the per-scan traffic store, tagged with the
subgoal that was active when it fired (the mobile analog of Playwright's
request→page correlation). The passive scanner then consumes that store.
"""
from .setup import (
    ProxyHandle,
    install_ca_hint,
    preflight,
    route_device,
    start_capture,
    unroute_device,
    write_identity_marker,
    write_screen_marker,
)

__all__ = [
    "ProxyHandle",
    "start_capture",
    "route_device",
    "unroute_device",
    "install_ca_hint",
    "preflight",
    "write_screen_marker",
    "write_identity_marker",
]
