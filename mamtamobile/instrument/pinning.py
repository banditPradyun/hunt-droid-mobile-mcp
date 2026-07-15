"""Attach a Frida SSL-pinning bypass to the target app.

Uses frida-python (the ``frida`` package — imported lazily so this module loads
without it). Prefers **spawn** (inject before the app makes its first TLS
connection, so per-connection pinning checks are already hooked); falls back to
**attach** for an already-running app. The bundled script
(``instrument/ssl-bypass.js``) is a universal unpinning script that no-ops on apps
without pinning, so it is safe to attach on every scan.

frida-server must be running on the device; ``start_pinning_bypass`` degrades to
``None`` (with a logged warning + a sink event) if Frida or the script is
unavailable — capture then only sees cleartext / unpinned traffic.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("mamtamobile.frida")


@dataclass
class FridaSession:
    """A live Frida session holding the app under instrumentation."""
    device: Any
    session: Any
    script: Any
    pid: int | None
    package: str
    spawned: bool

    def stop(self) -> None:
        for step in (
            lambda: self.script.unload(),
            lambda: self.session.detach(),
            lambda: self.device.kill(self.pid) if (self.spawned and self.pid) else None,
        ):
            try:
                step()
            except Exception:  # noqa: BLE001 — teardown is best-effort
                logger.debug("frida teardown step failed", exc_info=True)

    def __enter__(self) -> "FridaSession":
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


def _get_device(serial: str | None):
    import frida  # lazy

    if serial:
        return frida.get_device(serial, timeout=10)
    return frida.get_usb_device(timeout=10)


def start_pinning_bypass(
    cfg,
    package: str,
    on_message: Callable[[dict], None] | None = None,
) -> FridaSession | None:
    """Inject the unpinning script into ``package``. Returns a live session, or None
    if disabled / Frida missing / script missing / attach failed."""
    if not cfg.frida_enabled:
        return None
    script_path = Path(cfg.frida_script)
    if not script_path.exists():
        logger.warning("frida script not found: %s — skipping unpinning", script_path)
        return None
    try:
        import frida  # noqa: F401 — presence check
    except ImportError:
        logger.warning("frida-python not installed — skipping unpinning; capture sees only unpinned traffic")
        return None

    source = script_path.read_text(encoding="utf-8")

    def _dispatch(message: dict, _data) -> None:
        # Bypass hooks log via send()/console.log; surface them if a sink wants them.
        if on_message:
            try:
                on_message(message)
            except Exception:  # noqa: BLE001
                logger.debug("frida on_message sink raised", exc_info=True)
        if message.get("type") == "error":
            logger.debug("frida script error: %s", message.get("description"))

    try:
        device = _get_device(cfg.device_serial)
        pid: int | None
        spawned = False
        if cfg.frida_spawn:
            pid = device.spawn([package])
            session = device.attach(pid)
            spawned = True
        else:
            # Attach to the running app (resolve name -> pid).
            pid = None
            session = device.attach(package)
        script = session.create_script(source)
        script.on("message", _dispatch)
        script.load()
        if spawned and pid is not None:
            device.resume(pid)
        logger.info("frida unpinning attached to %s (spawn=%s)", package, spawned)
        return FridaSession(device=device, session=session, script=script,
                            pid=pid, package=package, spawned=spawned)
    except Exception as e:  # noqa: BLE001 — no frida-server / app not found / etc.
        logger.warning("frida unpinning failed for %s: %s", package, e)
        return None
