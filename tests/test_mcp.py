"""Mobile MCP server — tool registration + dispatch against an injected fake session.

Deterministic: no device, no mitmproxy, no LLM. Session lifecycle (which needs real
hardware) is exercised only through an injected ``MobileSession`` holding a real
FindingsStore + a MockTransport httpx client + fake device tools.
"""
from __future__ import annotations

import asyncio
import json
import os
import tempfile

import httpx
import pytest

from mamtamobile.findings import FindingsStore, TrafficEntry
from mamtamobile.mcp import server as mcp


class _FakeTool:
    def __init__(self, ret):
        self._ret = ret

    async def ainvoke(self, _args):
        return self._ret


_DUMPSYS_SAMPLE = """
  Activity Resolver Table:
    Schemes:
      Scheme: "myapp"
        com.x/.DeepLinkActivity filter a1
      Scheme: "https"
        com.x/.WebActivity filter a2
  ContentProvider Authorities:
    Authority: com.x.fileprovider
"""


class _FakePortal:
    def launch_activity(self, **kw):
        return {"ok": True, "output": "Starting: Intent"}

    def send_broadcast(self, **kw):
        return {"ok": True}

    def start_service(self, component, extras=None):
        return {"ok": True}

    def query_provider(self, uri, projection=None, where=None):
        return {"ok": True, "output": "Row: 0 id=1"}

    def logcat(self, tag_filter=None, lines=200):
        return "E/App: leaked token=abc123"

    def current_focus(self):
        return "com.x/.MainActivity"

    def adb_shell(self, command):
        if command.startswith("dumpsys package"):
            return {"ok": True, "output": _DUMPSYS_SAMPLE}
        return {"ok": True, "rc": 0, "output": "shell-ran"}


class _FakeDriver:
    async def list_packages(self, include_system=False):
        return ["com.x", "com.y"]


_ELEMENTS = [
    {"index": 0, "text": "Login", "className": "android.widget.Button", "bounds": "0,0,100,50", "children": []},
    {"index": 1, "text": "", "resourceId": "com.x:id/email", "className": "EditText",
     "bounds": "0,60,200,90", "children": []},
]
_FORMATTED = "[0] Button 'Login'\n[1] EditText com.x:id/email"


class _FakeUI:
    def __init__(self, elements, formatted_text):
        self.elements = elements
        self.formatted_text = formatted_text

    def get_element_coords(self, index):
        return (10, 10)


class _FakeHarness:
    def __init__(self):
        self.driver = _FakeDriver()
        self.ui = _FakeUI(_ELEMENTS, _FORMATTED)

    async def refresh(self):
        return self.ui


def _mock_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _session(tmp, handler=None):
    store = FindingsStore(os.path.join(tmp, "mcp.db"))
    store.add_traffic(TrafficEntry(scan_id="s", identity="user-a", method="GET",
        url="https://api.x/v1/orders/42", host="api.x", status=200,
        req_headers={"Authorization": "Bearer t"}, resp_body='{"id":42}'))
    client = _mock_client(handler) if handler else None
    return mcp.MobileSession(
        cfg=type("C", (), {"device_serial": "dev1"})(), scan_id="mcp-test", package="com.x",
        store=store, client=client, portal=_FakePortal(), harness=_FakeHarness(),
        device_tools={"get_ui": _FakeTool("1: Button 'Login'"), "tap": _FakeTool("Tapped 1")})


def _run(coro):
    return asyncio.run(coro)


def teardown_function(_):
    mcp._session = None


def test_all_tools_registered():
    srv = mcp.build_server()
    names = {t.name for t in _run(srv.list_tools())}
    for expected in ("mobile_start_session", "mobile_stop_session", "mobile_get_ui",
                     "mobile_tap", "mobile_input_text", "mobile_scroll", "mobile_press_back",
                     "mobile_open_app", "mobile_screenshot", "mobile_reset_app",
                     "mobile_list_traffic", "mobile_get_traffic", "mobile_send_request",
                     "mobile_forensics", "mobile_session_status"):
        assert expected in names
    # the resend primitive exposes the right schema
    sr = next(t for t in _run(srv.list_tools()) if t.name == "mobile_send_request")
    assert set(sr.inputSchema["properties"]) >= {"method", "url", "headers", "body"}


def test_list_devices_without_session(monkeypatch):
    import mamtamobile.device.portal as portal

    class _FakeAdb:
        def devices(self):
            return ["emulator-5554", "ABC123"]

    monkeypatch.setattr(portal, "Adb", _FakeAdb)
    mcp._session = None  # works with no active session
    out = json.loads(_run(mcp.mobile_list_devices()))
    assert out["count"] == 2 and "emulator-5554" in out["devices"]


def test_tools_require_session():
    mcp._session = None
    assert _run(mcp.mobile_get_ui()) == mcp._NO_SESSION
    assert _run(mcp.mobile_list_traffic()) == mcp._NO_SESSION
    assert _run(mcp.mobile_send_request("GET", "https://api.x/")) == mcp._NO_SESSION
    assert json.loads(_run(mcp.mobile_session_status()))["active"] is False


def test_drive_dispatch():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        assert "Login" in _run(mcp.mobile_get_ui())
        assert _run(mcp.mobile_tap(1)) == "Tapped 1"
        # a device tool that isn't wired returns a clear message, never raises
        assert "unavailable" in _run(mcp.mobile_scroll("down"))
        mcp._session.store.close()


def test_traffic_tools():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        rows = json.loads(_run(mcp.mobile_list_traffic()))
        assert rows[0]["url"].endswith("/orders/42") and rows[0]["identity"] == "user-a"
        tid = rows[0]["id"]
        full = _run(mcp.mobile_get_traffic(tid))
        assert '"req_headers"' in full and "Authorization" in full
        assert "No traffic with id" in _run(mcp.mobile_get_traffic("nope"))
        st = json.loads(_run(mcp.mobile_session_status()))
        assert st["active"] and st["captured_requests"] == 1
        mcp._session.store.close()


def test_send_request_replay():
    def handler(request: httpx.Request) -> httpx.Response:
        # echo whether the auth header survived — the IDOR/BOLA test primitive
        auth = request.headers.get("authorization", "none")
        return httpx.Response(200, text=json.dumps({"auth": auth}))

    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d, handler)
        out = json.loads(_run(mcp.mobile_send_request(
            "GET", "https://api.x/v1/orders/99", headers={"Authorization": "Bearer other"})))
        assert out["status"] == 200 and json.loads(out["body"])["auth"] == "Bearer other"
        _run(mcp._session.client.aclose())
        mcp._session.store.close()


def test_attack_surface_action_tools():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        # deeplink fires a VIEW intent AND marks a state-changing action
        out = json.loads(_run(mcp.mobile_open_deeplink("myapp://profile/42")))
        assert out["ok"] is True and mcp._session.last_action_ts > 0
        assert json.loads(_run(mcp.mobile_start_activity(component="com.x/.Admin")))["ok"]
        assert json.loads(_run(mcp.mobile_send_broadcast(action="com.x.PING")))["ok"]
        assert "Row" in _run(mcp.mobile_query_provider("content://com.x.fileprovider/f"))
        assert "leaked token" in _run(mcp.mobile_logcat())
        assert "MainActivity" in _run(mcp.mobile_current_activity())
        assert "com.x" in _run(mcp.mobile_list_apps())
        mcp._session.store.close()


def test_attack_surface_parse():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        surf = json.loads(_run(mcp.mobile_attack_surface()))
        assert "myapp" in surf["deeplink_schemes"]
        assert "https" not in surf["deeplink_schemes"]  # noise schemes filtered
        assert any("DeepLinkActivity" in c for c in surf["exported_components"])
        assert "com.x.fileprovider" in surf["content_authorities"]
        mcp._session.store.close()


def test_adb_shell_gated(monkeypatch):
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        monkeypatch.delenv("MM_MCP_ALLOW_SHELL", raising=False)
        assert "disabled" in _run(mcp.mobile_adb_shell("id"))
        monkeypatch.setenv("MM_MCP_ALLOW_SHELL", "1")
        assert "shell-ran" in _run(mcp.mobile_adb_shell("id"))
        mcp._session.store.close()


def test_action_traffic_since_last_action():
    import time
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        now = time.time()
        mcp._session.last_action_ts = now
        mcp._session.store.add_traffic(TrafficEntry(scan_id="s", ts=now + 0.1, method="POST",
            url="https://api.x/login", host="api.x", status=200))
        rows = json.loads(_run(mcp.mobile_action_traffic(settle_seconds=0)))
        assert len(rows) == 1 and rows[0]["url"].endswith("/login")  # only post-action traffic
        mcp._session.store.close()


def test_semantic_find_and_tap():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        found = json.loads(_run(mcp.mobile_find("Login")))
        assert any(m["text"] == "Login" and m["index"] == 0 for m in found)
        # tap by content → resolves to index 0 → dispatches the tap tool
        assert "Tapped" in _run(mcp.mobile_tap_on("Login"))
        # find by resource-id
        byid = json.loads(_run(mcp.mobile_find("email", by="id")))
        assert byid and byid[0]["resource_id"].endswith("email")
        # no match → helpful message, never raises
        assert "no tappable element" in _run(mcp.mobile_tap_on("Nonexistent"))
        mcp._session.store.close()


def test_type_into_field():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        mcp._session.device_tools["input_text"] = _FakeTool("Typed into element 1")
        out = _run(mcp.mobile_type_into("hello@x.com", query="email", by="id"))
        assert "Typed" in out
        mcp._session.store.close()


def test_wait_for_and_scroll_to():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        mcp._session.device_tools["scroll"] = _FakeTool("Scrolled down")
        assert json.loads(_run(mcp.mobile_wait_for("Login", timeout=1)))["ok"] is True
        assert json.loads(_run(mcp.mobile_wait_for("Nope", timeout=1)))["ok"] is False
        assert json.loads(_run(mcp.mobile_scroll_to("Login")))["ok"] is True
        # unreachable text → ok False after swiping
        assert json.loads(_run(mcp.mobile_scroll_to("Nope", max_swipes=2)))["ok"] is False
        mcp._session.store.close()


def test_stop_session_clears_state():
    with tempfile.TemporaryDirectory() as d:
        mcp._session = _session(d)
        msg = _run(mcp.mobile_stop_session())
        assert "Stopped session" in msg
        assert mcp._session is None
        assert _run(mcp.mobile_stop_session()) == "No active session."
