"""Device-driving tools for the DeepAgents explorer — MobileRun's device layer,
wrapped as langchain tools.

This reuses MobileRun's mature device substrate — the ``AndroidDriver``
(``mobilerun_core_local``) and its a11y UI-state indexing
(``AndroidStateProvider`` → ``UIState`` with an ``IndexedFormatter`` element list) —
but drops MobileRun's own llama_index Manager/Executor agent loop. The device actions
are exposed as ``langchain`` tools so a **deepagents** agent, driven by the same
``ChatAnthropic`` stack as the rest of mamtamobile, can drive the app.

``build_harness`` opens ONE device session (reused across coverage rounds);
``build_device_tools`` binds that session's driver + last UI snapshot into the tool
closures. Every tool is defensive — it returns an error string rather than raising, so
a bad index or a transient device hiccup lets the agent recover instead of aborting the
crawl.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from langchain_core.tools import BaseTool, tool

from ..config import Config

logger = logging.getLogger("mamtamobile.explorer.tools")


@dataclass
class MobileHarness:
    """A live device session: MobileRun driver + state provider + last UI snapshot."""

    cfg: Config
    driver: Any
    provider: Any
    package: str = ""
    ui: Any = None            # last UIState (set by refresh())
    screen_w: int = 0
    screen_h: int = 0

    async def refresh(self) -> Any:
        """Fetch a fresh UI snapshot (indexed a11y tree) and cache it."""
        self.ui = await self.provider.get_state()
        self.screen_w = int(getattr(self.ui, "screen_width", 0) or self.screen_w)
        self.screen_h = int(getattr(self.ui, "screen_height", 0) or self.screen_h)
        return self.ui

    async def coords(self, index: int) -> tuple[int, int]:
        if self.ui is None:
            await self.refresh()
        return self.ui.get_element_coords(index)

    async def close(self) -> None:
        for name in ("disconnect", "close", "stop"):
            fn = getattr(self.driver, name, None)
            if fn is None:
                continue
            try:
                r = fn()
                if asyncio.iscoroutine(r):
                    await r
            except Exception:  # noqa: BLE001 — best-effort teardown
                logger.debug("driver.%s failed", name, exc_info=True)
            break


@dataclass
class ActionAttributor:
    """Maps each UI action to the HTTP requests it triggered.

    ``begin(action)`` opens a window: it marks the active screen/action (so the proxy
    stamps ``TrafficEntry.screen``) and records a start timestamp. ``close()`` waits for
    device traffic to settle, then the requests captured since that start — the delta —
    are recorded as *that action's* requests. This turns the coarse "screen active at
    capture time" tag into a real "this tap → these requests" attribution.

    All I/O is injected as callables (no direct store/path coupling): ``on_screen`` writes
    the ``.current_screen`` marker, ``traffic_since(ts)`` returns the traffic rows newer
    than ``ts``, and ``record(window)`` persists/streams one action's attribution.
    """

    on_screen: Callable[[str], None] | None = None
    traffic_since: Callable[[float], list[dict]] | None = None
    record: Callable[[dict], None] | None = None
    settle_quiet: float = 0.8
    settle_timeout: float = 6.0
    settle_poll: float = 0.25
    screen_label: str = ""
    _seq: int = 0
    _open: dict | None = field(default=None, repr=False)

    def set_screen(self, name: str) -> None:
        """Update the current screen label (fed by the explorer's note_discovery)."""
        if name:
            self.screen_label = str(name)[:80]

    def begin(self, action: str, detail: str = "") -> None:
        self._seq += 1
        label = f"{self._seq}. {self.screen_label or '?'} · {action}"
        if detail:
            label += f"({detail})"
        if self.on_screen:
            try:
                self.on_screen(label[:200])
            except Exception:  # noqa: BLE001
                logger.debug("on_screen sink raised", exc_info=True)
        self._open = {"seq": self._seq, "action": action, "detail": detail,
                      "screen": self.screen_label, "label": label, "ts": time.time()}

    async def close(self) -> None:
        if self._open is None:
            return
        w, self._open = self._open, None
        await self._settle(w["ts"])
        reqs: list[dict] = []
        if self.traffic_since:
            try:
                reqs = list(self.traffic_since(w["ts"]))
            except Exception:  # noqa: BLE001
                reqs = []
        w["requests"] = reqs
        w["request_count"] = len(reqs)
        if self.record:
            try:
                self.record(w)
            except Exception:  # noqa: BLE001
                logger.debug("attribution record sink raised", exc_info=True)

    async def _settle(self, since_ts: float) -> None:
        """Wait until traffic triggered since ``since_ts`` stops growing (bounded)."""
        if not self.traffic_since:
            return

        def count() -> int:
            try:
                return len(self.traffic_since(since_ts))
            except Exception:  # noqa: BLE001
                return 0

        start = time.time()
        last, changed = count(), start
        while True:
            await asyncio.sleep(self.settle_poll)
            now, cur = time.time(), count()
            if cur != last:
                last, changed = cur, now
            if now - changed >= self.settle_quiet or now - start >= self.settle_timeout:
                return


async def build_harness(cfg: Config, package: str = "") -> MobileHarness:
    """Open a MobileRun device session bound to ``cfg.device_serial``.

    Constructs the driver + Android a11y state provider WITHOUT MobileRun's agent
    loop. ``driver.connect()`` probes/sets up the Portal accessibility service itself.
    """
    from mobilerun_core_local.driver.android import AndroidDriver
    from mobilerun.tools.filters import DetailedFilter
    from mobilerun.tools.formatters import IndexedFormatter
    from mobilerun.tools.ui.provider import AndroidStateProvider

    driver = AndroidDriver(serial=cfg.device_serial)
    await driver.connect()
    provider = AndroidStateProvider(
        driver, tree_filter=DetailedFilter(), tree_formatter=IndexedFormatter(),
        use_normalized=False,
    )
    h = MobileHarness(cfg=cfg, driver=driver, provider=provider, package=package)
    await h.refresh()
    return h


def build_device_tools(h: MobileHarness, on_action: Callable[[dict], None] | None = None,
                       attributor: "ActionAttributor | None" = None) -> list[BaseTool]:
    """Wrap the harness's device actions as langchain tools for a deepagents agent.

    When ``attributor`` is given, each state-changing action (tap/input/scroll/back/open)
    is bracketed so the HTTP requests it triggers are attributed to it. Read-only
    ``get_ui`` is not bracketed (it triggers no app traffic).
    """

    def emit(action: str, detail: str = "", success: bool = True) -> None:
        if on_action is None:
            return
        try:
            on_action({"action": action, "detail": str(detail)[:200], "success": success})
        except Exception:  # noqa: BLE001 — a UI sink must never break the crawl
            logger.debug("on_action sink raised", exc_info=True)

    async def _attributed(action: str, detail: str, do: Callable):
        """Run a state-changing action inside an attribution window (delta of triggered
        requests). Attribution never breaks the action itself."""
        if attributor is not None:
            attributor.begin(action, detail)
        try:
            return await do()
        finally:
            if attributor is not None:
                try:
                    await attributor.close()
                except Exception:  # noqa: BLE001
                    logger.debug("attribution close raised", exc_info=True)

    @tool
    async def get_ui() -> str:
        """Read the current screen. Returns the phone state plus a numbered list of the
        tappable/typable UI elements (index, class, resource-id, text, bounds). ALWAYS
        call this before tapping or typing so the element indices are current."""
        try:
            await h.refresh()
        except Exception as e:  # noqa: BLE001
            emit("get_ui", str(e), False)
            return f"Could not read the screen: {e}"
        emit("get_ui", f"{len(h.ui.elements)} elements")
        return h.ui.formatted_text or "(no visible elements)"

    @tool
    async def tap(index: int) -> str:
        """Tap the element with this index (from the most recent get_ui)."""
        try:
            x, y = await h.coords(index)
        except Exception as e:  # noqa: BLE001 — surfaces the "available indices" hint
            emit("tap", f"index {index} unresolved", False)
            return f"Could not tap index {index}: {e}. Call get_ui for current indices."

        async def do():
            try:
                await h.driver.tap(x, y)
            except Exception as e:  # noqa: BLE001
                emit("tap", str(e), False)
                return f"Tap failed: {e}"
            emit("tap", f"index {index} @ ({x},{y})")
            return f"Tapped element {index} at ({x},{y}). Call get_ui to see the new screen."

        return await _attributed("tap", f"index {index}", do)

    @tool
    async def input_text(text: str, index: int = -1) -> str:
        """Type text into an input field. If ``index`` >= 0, tap that field first
        (from get_ui), then type; otherwise type into the currently focused field.
        Replaces any existing text."""
        async def do():
            try:
                if index is not None and index >= 0:
                    x, y = await h.coords(index)
                    await h.driver.tap(x, y)
                ok = await h.driver.input_text(text, clear=True)
            except Exception as e:  # noqa: BLE001
                emit("input_text", str(e), False)
                return f"Could not type text: {e}"
            emit("input_text", f"'{text[:24]}' -> index {index}", bool(ok))
            return f"Typed into element {index}." if index >= 0 else "Typed into focused field."

        return await _attributed("input_text", f"index {index}", do)

    @tool
    async def scroll(direction: str = "down") -> str:
        """Scroll the screen to reveal off-screen content. direction: down, up, left, right."""
        w = h.screen_w or 1080
        ht = h.screen_h or 2000
        cx, cy = w // 2, ht // 2
        moves = {
            "down": (cx, int(ht * 0.72), cx, int(ht * 0.28)),
            "up": (cx, int(ht * 0.28), cx, int(ht * 0.72)),
            "left": (int(w * 0.72), cy, int(w * 0.28), cy),
            "right": (int(w * 0.28), cy, int(w * 0.72), cy),
        }
        d = (direction or "down").lower().strip()
        x1, y1, x2, y2 = moves.get(d, moves["down"])

        async def do():
            try:
                await h.driver.swipe(x1, y1, x2, y2)
            except Exception as e:  # noqa: BLE001
                emit("scroll", str(e), False)
                return f"Scroll failed: {e}"
            emit("scroll", d)
            return f"Scrolled {d}. Call get_ui to see new content."

        return await _attributed("scroll", d, do)

    @tool
    async def press_back() -> str:
        """Press the Android back button (e.g. to leave a screen or dismiss a dialog)."""
        async def do():
            try:
                await h.driver.press_button("back")
            except Exception as e:  # noqa: BLE001
                emit("press_back", str(e), False)
                return f"Back failed: {e}"
            emit("press_back")
            return "Pressed back. Call get_ui to see the current screen."

        return await _attributed("press_back", "", do)

    @tool
    async def open_app(package: str = "") -> str:
        """Launch or foreground the target app by package name (defaults to the scan target)."""
        pkg = (package or h.package or "").strip()
        if not pkg:
            return "No package to open."

        async def do():
            try:
                res = await h.driver.start_app(pkg)
            except Exception as e:  # noqa: BLE001
                emit("open_app", str(e), False)
                return f"Could not open {pkg}: {e}"
            emit("open_app", pkg)
            return f"Opened {pkg}. {res or ''}".strip() + " Call get_ui to see the screen."

        return await _attributed("open_app", pkg, do)

    return [get_ui, tap, input_text, scroll, press_back, open_app]
