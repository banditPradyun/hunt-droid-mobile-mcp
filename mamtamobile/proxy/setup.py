"""Launch mitmproxy, route the device through it, and manage teardown.

Routing uses ``adb shell settings put global http_proxy <host>:<port>`` (cleared on
teardown). TLS interception needs the mitmproxy CA trusted on the device — the hard
part; ``install_ca_hint`` documents the two supported paths (emulator system cert /
Frida unpinning) and ``preflight`` gates a scan on the device being reachable.
"""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from ..config import Config
from ..device.portal import Adb

_ADDON = str(Path(__file__).with_name("addon.py"))


@dataclass
class ProxyHandle:
    """A running mitmdump process + the device it routed, for clean teardown."""
    proc: subprocess.Popen
    cfg: Config

    def stop(self) -> None:
        unroute_device(self.cfg)
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def __enter__(self) -> "ProxyHandle":
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


def start_capture(cfg: Config, scan_id: str) -> ProxyHandle:
    """Start ``mitmdump`` with our addon and route the device through it.

    The addon reads ``MM_SCAN_ID`` + ``MM_REPORT_DIR`` from the child env to open the
    right per-scan store. ``mamtamobile`` must be importable in the child (PYTHONPATH
    is propagated).
    """
    env = {**os.environ, "MM_SCAN_ID": scan_id, "MM_REPORT_DIR": cfg.report_dir}
    # Enable the addon's in-flight rewrite capability when bizlogic may arm rules
    # (rules only exist while armed, so this is harmless otherwise).
    if cfg.proxy_rewrite or cfg.bizlogic_enabled:
        env["MM_PROXY_REWRITE"] = "1"
    # Ensure the addon can import mamtamobile even from a source checkout.
    pkg_root = str(Path(__file__).resolve().parents[2])
    env["PYTHONPATH"] = pkg_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    proc = subprocess.Popen(
        ["mitmdump", "-q", "--listen-port", str(cfg.proxy_port), "-s", _ADDON],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    route_device(cfg)
    return ProxyHandle(proc=proc, cfg=cfg)


def _is_local(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def route_device(cfg: Config) -> bool:
    """Point the device's global HTTP proxy at mitmproxy.

    When ``proxy_host`` is localhost (the right choice for a **USB** device), set up
    ``adb reverse`` so the device's ``127.0.0.1:<port>`` tunnels to the host's mitmproxy
    over the USB cable — no LAN routing needed. Otherwise the device uses ``host:port``
    directly (LAN / emulator ``10.0.2.2``).
    """
    adb = Adb(serial=cfg.device_serial)
    if _is_local(cfg.proxy_host):
        adb.raw("reverse", f"tcp:{cfg.proxy_port}", f"tcp:{cfg.proxy_port}")
        target = f"127.0.0.1:{cfg.proxy_port}"
    else:
        target = f"{cfg.proxy_host}:{cfg.proxy_port}"
    rc, _, _ = adb.shell(f"settings put global http_proxy {target}")
    return rc == 0


def unroute_device(cfg: Config) -> bool:
    """Clear the device's global HTTP proxy (teardown), and remove the adb reverse."""
    adb = Adb(serial=cfg.device_serial)
    rc, _, _ = adb.shell("settings put global http_proxy :0")
    if _is_local(cfg.proxy_host):
        adb.raw("reverse", "--remove", f"tcp:{cfg.proxy_port}")
    return rc == 0


def write_screen_marker(cfg: Config, scan_id: str, screen: str) -> None:
    """Record the currently-active subgoal so the addon can tag traffic with it.

    Called by the orchestrator on each MobileRun explorer event.
    """
    p = Path(cfg.report_dir) / scan_id
    p.mkdir(parents=True, exist_ok=True)
    (p / ".current_screen").write_text(screen or "", encoding="utf-8")


def write_identity_marker(cfg: Config, scan_id: str, identity: str) -> None:
    """Record the currently-active account so the addon tags each request with the
    identity that produced it (multi-account AuthN/AuthZ testing). Set before a
    per-identity explore round and cleared to '' after; empty for single-account scans.
    """
    p = Path(cfg.report_dir) / scan_id
    p.mkdir(parents=True, exist_ok=True)
    (p / ".current_identity").write_text(identity or "", encoding="utf-8")


def install_ca_hint(cfg: Config) -> str:
    """Return human-readable guidance for trusting the mitmproxy CA on the device.

    We do NOT silently root/remount the device. Two supported paths:

    * **Emulator with a writable system partition** (recommended default): push the
      CA as a *system* cert so all apps trust it —
      ``adb root && adb remount`` then copy the hashed cert into
      ``/system/etc/security/cacerts/``.
    * **Cert-pinning bypass**: when an app pins, install a user cert and disable
      pinning at runtime with a Frida/objection unpinning script via ``adb_shell``.

    Passive scan still runs on whatever cleartext/uninpinned traffic is captured.
    """
    ca = cfg.mitm_ca_path
    exists = Path(ca).exists()
    status = "found" if exists else "NOT found (run mitmdump once to generate it)"
    frida = "on" if cfg.frida_enabled else "off"
    return (
        f"mitmproxy CA: {ca} ({status}).\n"
        "Install the CA on the device (user cert is enough when Frida unpinning is on): "
        "push it to the device and add it via Settings, or on an emulator install it as a "
        "system cert (`adb root && adb remount`, copy the hashed cert into "
        "/system/etc/security/cacerts/).\n"
        f"Frida SSL-unpinning: {frida} (script: {cfg.frida_script}). With it on, pinned "
        "Java/Kotlin apps are intercepted automatically; needs frida-server on the device."
    )


def preflight(cfg: Config) -> dict:
    """Check the prerequisites for a capture run. Returns a dict of checks."""
    adb = Adb(serial=cfg.device_serial)
    serials = adb.devices()
    device_ok = bool(serials) and (cfg.device_serial in serials if cfg.device_serial else True)
    return {
        "adb_devices": serials,
        "device_ok": device_ok,
        "target_serial": cfg.device_serial,
        "mitmdump_on_path": _which("mitmdump"),
        "ca_present": Path(cfg.mitm_ca_path).exists(),
        "proxy": f"{cfg.proxy_host}:{cfg.proxy_port}",
        "frida_enabled": cfg.frida_enabled,
        "frida_python": _has_frida(),
        "frida_script_present": Path(cfg.frida_script).exists(),
    }


def _has_frida() -> bool:
    try:
        import frida  # noqa: F401
        return True
    except ImportError:
        return False


def _which(name: str) -> bool:
    from shutil import which
    return which(name) is not None


if __name__ == "__main__":  # `python -m mamtamobile.proxy.setup` → print preflight
    from ..config import load_config
    import json
    print(json.dumps(preflight(load_config()), indent=2))
    print(install_ca_hint(load_config()), file=sys.stderr)
