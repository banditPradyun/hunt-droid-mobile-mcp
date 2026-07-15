"""Mobile MCP server — the mobile analogue of the Playwright MCP.

An external agent (mamta's pentester, or any MCP client) connects over HTTP and gets a
set of ``mobile_*`` tools: open a live device session (device driving via MobileRun's
accessibility layer + mitmproxy capture + Frida SSL-unpinning), drive the app's UI,
read the API traffic the app produced, and replay/modify requests. That is exactly the
surface mamta's existing API-security skills (BOLA/BFLA/injection/mass-assignment/…)
operate on — only sourced from a phone instead of a browser.

Design notes
------------
* **HTTP transport.** The physical device is attached to THIS host, so the agent
  connects over the network (streamable-http by default, or SSE). This differs from the
  Playwright MCP, which mamta runs in-container.
* **One session per server.** A physical device is a single resource; ``mobile_start_session``
  (re)opens it. Scale to many devices by running one server per device (the device-fabric
  plan). All tools operate on the current session.
* **Reuse, don't reinvent.** Sessions are built from the same primitives the scanner
  uses: ``build_harness`` + ``build_device_tools`` (MobileRun), ``start_capture``
  (mitmproxy), ``start_pinning_bypass`` (Frida), ``run_forensics``, and the per-scan
  ``FindingsStore``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("mamtamobile.mcp")

# One active device session per server process (one physical device).
_session: "MobileSession | None" = None
_lock = asyncio.Lock()

_NO_SESSION = ("No active device session. Call mobile_start_session(package=…) first to "
               "open the device, start traffic capture, and launch the app.")

# Hop-by-hop / auto-managed headers to strip when replaying a captured request so httpx
# recomputes them (mirrors the full Hunt-Droid replay helper).
_HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}


def _clean_headers(headers: dict) -> dict:
    return {k: v for k, v in (headers or {}).items() if k.lower() not in _HOP}


@dataclass
class MobileSession:
    """A live device session: MobileRun harness + mitm capture + Frida + traffic store."""
    cfg: Any
    scan_id: str
    package: str
    harness: Any = None
    proxy: Any = None
    frida: Any = None
    store: Any = None
    device_tools: dict = field(default_factory=dict)
    client: Any = None  # httpx.AsyncClient for mobile_send_request
    portal: Any = None  # PortalClient (adb) for IPC / provider / logcat / deeplink actions
    last_action_ts: float = 0.0  # start time of the last state-changing UI action

    async def close(self) -> None:
        for label, obj, meth in (("frida", self.frida, "stop"), ("proxy", self.proxy, "stop")):
            try:
                if obj is not None:
                    getattr(obj, meth)()
            except Exception:  # noqa: BLE001 — best-effort teardown
                logger.debug("%s teardown failed", label, exc_info=True)
        if self.harness is not None:
            try:
                await self.harness.close()
            except Exception:  # noqa: BLE001
                logger.debug("harness close failed", exc_info=True)
        if self.client is not None:
            try:
                await self.client.aclose()
            except Exception:  # noqa: BLE001
                pass
        if self.store is not None:
            try:
                self.store.close()
            except Exception:  # noqa: BLE001
                pass


# --------------------------------------------------------------------------- #
# Session lifecycle
# --------------------------------------------------------------------------- #
async def mobile_start_session(package: str, device: str = "") -> str:
    """Open a device session and prepare it for testing. Spawns the target app under
    Frida (SSL-unpinning), starts mitmproxy capture routed through the device, and
    connects the accessibility driver. Call this FIRST. Returns a JSON status.

    package: the Android package name to test (e.g. com.example.app).
    device:  optional adb serial; defaults to the configured / only connected device."""
    global _session
    async with _lock:
        if _session is not None:
            await _session.close()
            _session = None

        from ..config import load_config
        cfg = load_config()
        if device:
            cfg.device_serial = device
        scan_id = f"mcp-{int(time.time())}-{os.urandom(3).hex()}"

        from ..findings.store import FindingsStore
        store = FindingsStore.for_scan(cfg.report_dir, scan_id)

        proxy = frida = harness = client = None
        try:
            try:
                from ..proxy import start_capture
                proxy = start_capture(cfg, scan_id)
            except Exception as e:  # noqa: BLE001 — capture optional; drive without it
                logger.warning("traffic capture unavailable: %s", e)
            if cfg.frida_enabled:
                try:
                    from ..instrument import start_pinning_bypass
                    frida = start_pinning_bypass(cfg, package)
                except Exception as e:  # noqa: BLE001
                    logger.warning("Frida SSL-unpinning unavailable: %s", e)

            from ..explorer.mobile_tools import build_device_tools, build_harness
            harness = await build_harness(cfg, package)
            device_tools = {t.name: t for t in build_device_tools(harness)}

            from ..device.portal import Adb, PortalClient
            portal = PortalClient(Adb(serial=cfg.device_serial))

            import httpx
            client = httpx.AsyncClient(verify=False, timeout=20, follow_redirects=False)
        except Exception as e:  # noqa: BLE001 — device setup failed → clean up partial state
            for obj, meth in ((frida, "stop"), (proxy, "stop")):
                try:
                    if obj is not None:
                        getattr(obj, meth)()
                except Exception:  # noqa: BLE001
                    pass
            store.close()
            return json.dumps({"error": f"could not open device session: {e}"})

        _session = MobileSession(cfg=cfg, scan_id=scan_id, package=package, harness=harness,
                                 proxy=proxy, frida=frida, store=store,
                                 device_tools=device_tools, client=client, portal=portal)
        return json.dumps({"session": scan_id, "package": package,
                           "capture": proxy is not None,
                           "ssl_unpinning": frida is not None,
                           "device": cfg.device_serial or "(auto)"})


async def mobile_stop_session() -> str:
    """Close the current device session: stop capture + Frida and disconnect the device.
    The captured traffic remains on disk under the session id."""
    global _session
    async with _lock:
        if _session is None:
            return "No active session."
        sid = _session.scan_id
        await _session.close()
        _session = None
        return f"Stopped session {sid}."


async def mobile_list_devices() -> str:
    """List the Android devices/emulators currently connected via adb (their serials).
    Works WITHOUT an active session — call it first to discover devices, then pass a
    serial as the `device` argument to mobile_start_session. Empty list = no device
    reachable (check the USB/adb connection on the server host)."""
    from ..device.portal import Adb
    try:
        serials = await asyncio.to_thread(lambda: Adb().devices())
        return json.dumps({"devices": serials, "count": len(serials)})
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e), "devices": []})


async def mobile_session_status() -> str:
    """Report whether a device session is active, its package, and how many requests
    have been captured so far. Cheap — call it to orient before other tools."""
    s = _session
    if s is None:
        return json.dumps({"active": False})
    return json.dumps({"active": True, "session": s.scan_id, "package": s.package,
                       "device": s.cfg.device_serial or "(auto)",
                       "captured_requests": s.store.traffic_count()})


# --------------------------------------------------------------------------- #
# Device driving (delegates to the shared MobileRun device tools)
# --------------------------------------------------------------------------- #
# Actions that can trigger app network traffic — mark them so mobile_action_traffic can
# return "the requests my last action produced". Read-only get_ui is excluded.
_STATE_CHANGING = {"tap", "input_text", "scroll", "press_back", "open_app"}


def _mark_action() -> None:
    if _session is not None:
        _session.last_action_ts = time.time()


async def _drive(tool: str, args: dict) -> str:
    s = _session
    if s is None:
        return _NO_SESSION
    fn = s.device_tools.get(tool)
    if fn is None:
        return f"device tool '{tool}' unavailable"
    if tool in _STATE_CHANGING:
        _mark_action()
    try:
        return str(await fn.ainvoke(args))
    except Exception as e:  # noqa: BLE001 — a bad action must not kill the server
        return f"{tool} failed: {e}"


async def mobile_get_ui() -> str:
    """Read the current screen: a numbered list of the tappable/typable UI elements
    (index, class, resource-id, text, bounds). ALWAYS call this before tapping or typing
    so element indices are current — it is the mobile analogue of an accessibility snapshot."""
    return await _drive("get_ui", {})


async def mobile_tap(index: int) -> str:
    """Tap the UI element with this index (from the most recent mobile_get_ui)."""
    return await _drive("tap", {"index": index})


async def mobile_input_text(text: str, index: int = -1) -> str:
    """Type text into an input field. If index >= 0, tap that field (from mobile_get_ui)
    first, then type; otherwise type into the currently focused field. Replaces existing text."""
    return await _drive("input_text", {"text": text, "index": index})


async def mobile_scroll(direction: str = "down") -> str:
    """Scroll the screen to reveal off-screen content. direction: down, up, left, right."""
    return await _drive("scroll", {"direction": direction})


async def mobile_press_back() -> str:
    """Press the Android back button (leave a screen, dismiss a dialog)."""
    return await _drive("press_back", {})


async def mobile_open_app(package: str = "") -> str:
    """Launch or foreground an app by package name (defaults to the session's target)."""
    return await _drive("open_app", {"package": package})


async def mobile_screenshot():
    """Capture the current screen as a PNG image (visual context / evidence)."""
    s = _session
    if s is None:
        return _NO_SESSION
    from ..device.portal import capture_png
    try:
        png = await asyncio.to_thread(capture_png, s.cfg.device_serial)
    except Exception as e:  # noqa: BLE001
        return f"Screenshot failed: {e}"
    try:
        from mcp.server.fastmcp import Image
        return Image(data=png, format="png")
    except Exception:  # noqa: BLE001 — older SDK without Image helper
        import base64
        return json.dumps({"format": "png", "base64": base64.b64encode(png).decode()})


async def mobile_reset_app(package: str = "") -> str:
    """Wipe the target app's data (adb pm clear) — a deterministic logout / clean-slate
    reset, e.g. before logging in as a different account. Defaults to the session target."""
    s = _session
    if s is None:
        return _NO_SESSION
    pkg = (package or s.package).strip()
    from ..device.portal import Adb
    try:
        rc, _out, _err = await asyncio.to_thread(lambda: Adb(serial=s.cfg.device_serial).shell(f"pm clear {pkg}"))
        return f"Reset {pkg}: {'ok' if rc == 0 else 'failed'}."
    except Exception as e:  # noqa: BLE001
        return f"Reset failed: {e}"


# --------------------------------------------------------------------------- #
# Traffic — what mamta's API skills consume
# --------------------------------------------------------------------------- #
async def mobile_list_traffic(limit: int = 100, method: str = "", host: str = "") -> str:
    """List the distinct API requests the app has produced (id, method, url, status,
    host, identity). Optionally filter by HTTP method or host substring. This is the
    attack surface — pick ids to inspect with mobile_get_traffic."""
    s = _session
    if s is None:
        return _NO_SESSION
    seen: set[str] = set()
    rows: list[dict] = []
    for e in s.store.iter_traffic():
        if method and e.method != method.upper():
            continue
        if host and host.lower() not in (e.host or "").lower():
            continue
        key = f"{e.method} {e.url.split('?')[0]}"
        if key in seen:
            continue
        seen.add(key)
        rows.append({"id": e.id, "method": e.method, "url": e.url, "status": e.status,
                     "host": e.host, "identity": e.identity})
        if len(rows) >= max(1, limit):
            break
    return json.dumps(rows, indent=2) if rows else "No traffic captured yet. Drive the app first."


async def mobile_get_traffic(traffic_id: str) -> str:
    """Get the full request + response (headers, body, status) for one captured entry by
    its id — the detail needed to craft a modified replay."""
    s = _session
    if s is None:
        return _NO_SESSION
    for e in s.store.iter_traffic():
        if e.id == traffic_id:
            return e.model_dump_json(indent=2)
    return f"No traffic with id {traffic_id}."


async def mobile_send_request(method: str, url: str, headers: dict | None = None,
                              body: str | None = None) -> str:
    """Send an arbitrary (usually MODIFIED) HTTP request to the app's live API and return
    status + headers + body. This is the resend primitive for testing IDOR/BOLA/injection
    /auth bypass: take a captured request, change one thing (drop the token, swap an id,
    inject a payload), send it, and compare the response."""
    s = _session
    if s is None:
        return _NO_SESSION
    try:
        r = await s.client.request(method, url, headers=_clean_headers(headers or {}),
                                   content=(body.encode("utf-8") if body else None))
        return json.dumps({"status": r.status_code, "len": len(r.text),
                           "headers": dict(r.headers), "body": r.text[:8000]})
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e)})


async def mobile_forensics() -> str:
    """Collect + scan the app's on-device storage (shared_prefs, databases, files) for
    secrets and sensitive data. Read-only. Returns the number of findings added; inspect
    them via the captured store / report."""
    s = _session
    if s is None:
        return _NO_SESSION
    from ..forensics import run_forensics
    try:
        n = await asyncio.to_thread(run_forensics, s.cfg, s.store, s.package)
        return json.dumps({"findings_added": n})
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e)})


# --------------------------------------------------------------------------- #
# Attack surface — the mobile-specific actions a generic automation tool lacks.
# These drive the app's IPC / intent / provider surface via the on-device Portal (adb).
# --------------------------------------------------------------------------- #
async def _portal_call(fn, *args, mark: bool = False, **kwargs) -> str:
    s = _session
    if s is None or s.portal is None:
        return _NO_SESSION
    if mark:
        _mark_action()
    try:
        res = await asyncio.to_thread(lambda: fn(s.portal, *args, **kwargs))
        return json.dumps(res) if isinstance(res, (dict, list)) else str(res)
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e)})


async def mobile_open_deeplink(uri: str) -> str:
    """Fire a deeplink / custom-scheme URL at the app (VIEW intent), e.g.
    myapp://profile/42 or https://app.example.com/x. This is the primary exported
    attack surface — test unauthenticated access, parameter injection, and intent
    redirection. Then read what it triggered with mobile_action_traffic / mobile_get_ui."""
    return await _portal_call(lambda p, u: p.launch_activity(action="android.intent.action.VIEW", data=u),
                              uri, mark=True)


async def mobile_start_activity(component: str = "", action: str = "", data: str = "",
                                extras: dict | None = None) -> str:
    """Launch an Activity via an intent (exported-activity / intent-redirection testing).
    component: 'pkg/.FullActivityName'; action: e.g. android.intent.action.VIEW; data: a
    URI; extras: intent extras {key: value}. Crafted extras test trust in caller input."""
    return await _portal_call(
        lambda p: p.launch_activity(component=component or None, action=action or None,
                                    data=data or None, extras=extras or None), mark=True)


async def mobile_send_broadcast(action: str = "", component: str = "",
                                extras: dict | None = None) -> str:
    """Send a broadcast Intent to an exported receiver (BroadcastReceiver PoCs / IPC
    fuzzing). Provide an action and/or an explicit component, plus optional extras."""
    return await _portal_call(
        lambda p: p.send_broadcast(action=action or None, component=component or None,
                                   extras=extras or None), mark=True)


async def mobile_start_service(component: str, extras: dict | None = None) -> str:
    """Start an exported Service by component ('pkg/.ServiceName') with optional extras —
    exported-service authorization testing."""
    return await _portal_call(lambda p: p.start_service(component, extras=extras or None), mark=True)


async def mobile_query_provider(uri: str, projection: str = "", where: str = "") -> str:
    """Query a content:// provider (content provider access-control, SQL injection in
    'where', path traversal in the uri). uri e.g. content://<authority>/<path>."""
    return await _portal_call(
        lambda p: p.query_provider(uri, projection=projection or None, where=where or None))


async def mobile_logcat(tag_filter: str = "", lines: int = 200) -> str:
    """Read recent device logcat (optionally filtered) — runtime evidence: leaked tokens,
    PII, stack traces, and confirmation after firing a PoC."""
    return await _portal_call(lambda p: p.logcat(tag_filter=tag_filter or None, lines=lines))


async def mobile_current_activity() -> str:
    """Return the current foreground activity/window — cheap 'where am I' orientation."""
    return await _portal_call(lambda p: p.current_focus())


async def mobile_list_apps(include_system: bool = False) -> str:
    """List installed packages on the device (target enumeration / pivoting)."""
    s = _session
    if s is None:
        return _NO_SESSION
    try:
        pkgs = await s.harness.driver.list_packages(include_system)
        return json.dumps(pkgs)
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e)})


async def mobile_adb_shell(command: str) -> str:
    """Run an arbitrary adb shell command on the device — a PoC escape hatch. DISABLED by
    default; set MM_MCP_ALLOW_SHELL=1 on the server to enable (powerful, use only on an
    authorized device)."""
    if os.environ.get("MM_MCP_ALLOW_SHELL", "0").lower() not in ("1", "true", "yes", "on"):
        return "mobile_adb_shell is disabled. Set MM_MCP_ALLOW_SHELL=1 on the server to enable it."
    return await _portal_call(lambda p, c: p.adb_shell(c), command, mark=True)


async def mobile_attack_surface() -> str:
    """Enumerate the app's exported attack surface at runtime: deeplink schemes, exported
    activities/receivers, and content-provider authorities (parsed from `dumpsys package`).
    Use this to decide what to test with mobile_open_deeplink / mobile_start_activity /
    mobile_send_broadcast / mobile_query_provider."""
    s = _session
    if s is None or s.portal is None:
        return _NO_SESSION
    pkg = s.package
    try:
        dump = await asyncio.to_thread(lambda: s.portal.adb_shell(f"dumpsys package {pkg}"))
        text = dump.get("output", "") if isinstance(dump, dict) else str(dump)
    except Exception as e:  # noqa: BLE001
        return json.dumps({"error": str(e)})
    import re as _re
    schemes = sorted(set(_re.findall(r'(?:Scheme:\s*"?|scheme=")([a-zA-Z][\w.+-]{1,40})', text)))
    components = sorted(set(_re.findall(rf'{_re.escape(pkg)}/[\w.$]+', text)))
    authorities = sorted(set(_re.findall(r'(?:Authority|authority)[=:]\s*([\w.]+)', text)))
    return json.dumps({
        "package": pkg,
        "deeplink_schemes": [x for x in schemes if x.lower() not in ("android", "http", "https")][:40],
        "exported_components": components[:80],
        "content_authorities": authorities[:40],
        "note": "runtime-derived from dumpsys; fire deeplinks/activities/providers to test.",
    }, indent=2)


async def mobile_action_traffic(settle_seconds: float = 1.0) -> str:
    """Return the API requests triggered since your last UI action (tap/type/scroll/back/
    open/deeplink/…) — the mobile 'what did that button call?' correlation. Call it right
    after an action; it waits briefly for traffic to settle."""
    s = _session
    if s is None:
        return _NO_SESSION
    if settle_seconds > 0:
        await asyncio.sleep(min(settle_seconds, 5.0))
    since = s.last_action_ts or 0.0
    rows = [{"id": e.id, "method": e.method, "url": e.url, "status": e.status, "host": e.host}
            for e in s.store.iter_traffic(since_ts=since)]
    return json.dumps(rows, indent=2) if rows else "No requests since the last action."


# --------------------------------------------------------------------------- #
# Semantic locators + waiting (Tier 1) — drive by WHAT an element is, not a fragile
# index, and wait for async UI. Operates on the accessibility tree (no vision model).
# --------------------------------------------------------------------------- #
def _flatten(nodes) -> list[dict]:
    out: list[dict] = []
    for n in nodes or []:
        if isinstance(n, dict):
            out.append(n)
            out.extend(_flatten(n.get("children")))
    return out


def _node_fields(n: dict) -> dict:
    def g(*keys) -> str:
        for k in keys:
            if n.get(k):
                return str(n[k])
        return ""
    return {
        "index": n.get("index"),
        "text": g("text"),
        "resource_id": g("resourceId", "resource_id", "resource-id"),
        "content_desc": g("contentDescription", "content_desc", "content-desc"),
        "class": g("className", "class", "type"),
        "bounds": g("bounds"),
    }


def _matches(nf: dict, query: str, by: str) -> bool:
    q = query.lower()
    fields = {
        "text": [nf["text"]],
        "id": [nf["resource_id"]],
        "desc": [nf["content_desc"]],
        "class": [nf["class"]],
    }.get(by, [nf["text"], nf["resource_id"], nf["content_desc"]])  # "auto"
    return any(q in (f or "").lower() for f in fields)


async def _resolve(query: str, by: str) -> list[dict]:
    s = _session
    await s.harness.refresh()
    return [nf for nf in (_node_fields(n) for n in _flatten(s.harness.ui.elements))
            if _matches(nf, query, by)]


def _best(matches: list[dict], query: str) -> dict | None:
    q = query.lower()
    tappable = [m for m in matches if m["index"] is not None]
    exact = [m for m in tappable if m["text"].lower() == q]
    if exact:
        return exact[0]
    return tappable[0] if tappable else (matches[0] if matches else None)


def _has_text(text: str) -> bool:
    return text.lower() in (_session.harness.ui.formatted_text or "").lower()


async def mobile_find(query: str, by: str = "auto", limit: int = 10) -> str:
    """Find on-screen elements by content (robust alternative to raw indices). by:
    auto (text/id/desc), text, id (resource-id), desc (content-description), class.
    Returns matches with index/text/resource_id/content_desc/class/bounds."""
    s = _session
    if s is None:
        return _NO_SESSION
    try:
        matches = await _resolve(query, by)
    except Exception as e:  # noqa: BLE001
        return f"find failed: {e}"
    return json.dumps(matches[:max(1, limit)], indent=2) if matches else f"no elements match {query!r}"


async def mobile_tap_on(query: str, by: str = "auto") -> str:
    """Tap the element matching `query` (by text/resource-id/content-desc) — no need to
    read indices first. Prefers an exact text match. Use `by` to disambiguate."""
    s = _session
    if s is None:
        return _NO_SESSION
    try:
        matches = await _resolve(query, by)
    except Exception as e:  # noqa: BLE001
        return f"tap_on failed: {e}"
    best = _best(matches, query)
    if best is None or best["index"] is None:
        hint = f"; nearby: {[m['text'] for m in matches if m['text']][:5]}" if matches else ""
        return f"no tappable element matches {query!r}{hint}. Try mobile_find or mobile_get_ui."
    return await _drive("tap", {"index": best["index"]})


async def mobile_type_into(text: str, query: str = "", by: str = "auto") -> str:
    """Type `text` into a field identified by `query` (text/resource-id/content-desc). If
    `query` is empty, types into the currently focused field. Replaces existing text."""
    s = _session
    if s is None:
        return _NO_SESSION
    if query:
        try:
            best = _best(await _resolve(query, by), query)
        except Exception as e:  # noqa: BLE001
            return f"type_into failed: {e}"
        if best is None or best["index"] is None:
            return f"no input field matches {query!r}. Try mobile_find."
        return await _drive("input_text", {"text": text, "index": best["index"]})
    return await _drive("input_text", {"text": text, "index": -1})


async def mobile_wait_for(text: str, timeout: float = 8.0, gone: bool = False) -> str:
    """Wait (auto-poll) until `text` appears on screen — or disappears if gone=True.
    Use after an action that loads async content instead of spamming mobile_get_ui."""
    s = _session
    if s is None:
        return _NO_SESSION
    end = time.time() + min(max(timeout, 0.5), 60.0)
    while True:
        try:
            await s.harness.refresh()
            present = _has_text(text)
        except Exception:  # noqa: BLE001
            present = False
        if present != gone:  # appeared (gone=False) or vanished (gone=True)
            return json.dumps({"ok": True, "text": text, "gone": gone})
        if time.time() >= end:
            return json.dumps({"ok": False, "text": text, "timeout": timeout})
        await asyncio.sleep(0.5)


async def mobile_scroll_to(text: str, direction: str = "down", max_swipes: int = 8) -> str:
    """Scroll (default down) until `text` is on screen or max_swipes is reached — reach
    off-screen elements deterministically instead of guessing scroll counts."""
    s = _session
    if s is None:
        return _NO_SESSION
    swipes = max(1, min(max_swipes, 20))
    for i in range(swipes):
        try:
            await s.harness.refresh()
            if _has_text(text):
                return json.dumps({"ok": True, "text": text, "swipes": i})
        except Exception:  # noqa: BLE001
            pass
        await _drive("scroll", {"direction": direction})
    try:
        await s.harness.refresh()
        found = _has_text(text)
    except Exception:  # noqa: BLE001
        found = False
    return json.dumps({"ok": found, "text": text, "swipes": swipes})


# --------------------------------------------------------------------------- #
# Server assembly
# --------------------------------------------------------------------------- #
_TOOLS = [
    mobile_list_devices, mobile_start_session, mobile_stop_session, mobile_session_status,
    mobile_get_ui, mobile_tap, mobile_input_text, mobile_scroll, mobile_press_back,
    mobile_open_app, mobile_screenshot, mobile_reset_app,
    # semantic locators + waiting (robust driving)
    mobile_find, mobile_tap_on, mobile_type_into, mobile_wait_for, mobile_scroll_to,
    mobile_list_traffic, mobile_get_traffic, mobile_send_request, mobile_action_traffic,
    mobile_forensics,
    # attack surface (mobile-specific)
    mobile_open_deeplink, mobile_start_activity, mobile_send_broadcast, mobile_start_service,
    mobile_query_provider, mobile_logcat, mobile_current_activity, mobile_list_apps,
    mobile_attack_surface, mobile_adb_shell,
]


def build_server(name: str = "hunt-droid-mobile"):
    """Construct the FastMCP server with all ``mobile_*`` tools registered.

    Host/port come from ``MM_MCP_HOST`` (default 0.0.0.0) / ``MM_MCP_PORT`` (default 8765).
    Returned without being run, so tests can introspect the tool set."""
    from mcp.server.fastmcp import FastMCP

    host = os.environ.get("MM_MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MM_MCP_PORT", "8765"))
    server = FastMCP(name, host=host, port=port)
    for fn in _TOOLS:
        server.add_tool(fn, name=fn.__name__, description=(fn.__doc__ or "").strip())
    return server


def main() -> None:
    """Run the mobile MCP server. Transport: ``MM_MCP_TRANSPORT`` = streamable-http
    (default) or sse."""
    logging.basicConfig(level=os.environ.get("MM_MCP_LOGLEVEL", "INFO"))
    transport = os.environ.get("MM_MCP_TRANSPORT", "streamable-http")
    server = build_server()
    logger.info("mobile MCP server starting: transport=%s host=%s port=%s",
                transport, server.settings.host, server.settings.port)
    server.run(transport=transport)
