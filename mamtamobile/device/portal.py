"""Android device control — ADB transport + MobileRun Portal client.

Vendored from ``scout/scout/device/portal.py`` (env vars generalized to
``MM_DEVICE_SERIAL``). Two layers, both over a single ``adb`` connection:

* **Observe / UI-act via the MobileRun Portal** (the on-device AccessibilityService
  from github.com/droidrun/mobilerun-portal). Reached over its ContentProvider
  (`content://com.mobilerun.portal/…`) — no ports/tokens, pure ADB. Gives a rich
  a11y tree (elements + overlay indices + bounds), phone state, and reliable text
  injection that `adb shell input text` can't do.

* **Security actions via raw ADB** — `am start`, `am broadcast`, `content query`,
  `pm`, arbitrary `adb shell`. This fires a finding's PoC (exported-activity
  launch, deeplink, broadcast, provider query) and is the substrate the dynamic
  pipeline extends (proxy routing, frida, logcat, dumpsys).

The ADB runner is injectable so command construction is unit-testable without a
device.
"""
from __future__ import annotations

import base64
import json
import os
import shlex
import subprocess
from dataclasses import dataclass
from typing import Callable

PORTAL_AUTHORITY = "com.mobilerun.portal"
_CP = f"content://{PORTAL_AUTHORITY}"

# (returncode, stdout, stderr)
Runner = Callable[[list[str]], "tuple[int, str, str]"]


def _env_serial() -> str | None:
    return os.environ.get("MM_DEVICE_SERIAL") or os.environ.get("ANDROID_SERIAL") or None


def _subprocess_runner(argv: list[str]) -> tuple[int, str, str]:
    try:
        # Capture BYTES and decode with errors="replace" rather than text=True:
        # adb shell can return non-UTF-8 output (e.g. forensics `cat`-ing a binary
        # file under root), and text=True would raise UnicodeDecodeError and abort
        # the whole call. Replacement keeps the pipeline crash-proof.
        p = subprocess.run(argv, capture_output=True, timeout=60)
        return (p.returncode,
                p.stdout.decode("utf-8", "replace"),
                p.stderr.decode("utf-8", "replace"))
    except subprocess.TimeoutExpired:
        return 124, "", "adb command timed out"
    except FileNotFoundError:
        return 127, "", "adb not found on PATH"


def capture_png(serial: str | None = None, timeout: int = 25) -> bytes:
    """Capture the device screen as PNG bytes via ``adb exec-out screencap -p``.

    Binary-safe — the text runner used elsewhere would corrupt the PNG, so this
    grabs raw stdout. Used for screenshot evidence + the vision screen-verdict.
    """
    serial = serial or _env_serial()
    argv = ["adb", *(["-s", serial] if serial else []), "exec-out", "screencap", "-p"]
    p = subprocess.run(argv, capture_output=True, timeout=timeout)  # bytes (no text=True)
    if p.returncode != 0 or not p.stdout:
        err = (p.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(err[:200] or f"screencap failed (rc={p.returncode})")
    return p.stdout


@dataclass
class Adb:
    """Thin adb wrapper. ``serial`` targets a specific device; ``runner`` is
    injectable for testing."""

    serial: str | None = None
    runner: Runner = _subprocess_runner

    def __post_init__(self) -> None:
        if self.serial is None:
            self.serial = _env_serial()

    def _base(self) -> list[str]:
        return ["adb", "-s", self.serial] if self.serial else ["adb"]

    def raw(self, *args: str) -> tuple[int, str, str]:
        return self.runner([*self._base(), *args])

    def shell(self, command: str) -> tuple[int, str, str]:
        return self.runner([*self._base(), "shell", command])

    def devices(self) -> list[str]:
        rc, out, _ = self.raw("devices")
        if rc != 0:
            return []
        serials = []
        for line in out.splitlines()[1:]:
            line = line.strip()
            if line and "\t" in line and line.endswith("device"):
                serials.append(line.split("\t", 1)[0])
        return serials


def _q(value: str) -> str:
    """Quote a value for an `adb shell` command line."""
    return shlex.quote(str(value))


def _parse_cp_query(out: str) -> object:
    """Parse `adb shell content query` output → the Portal's JSON payload.

    The Portal returns a one-row cursor with a ``result`` column holding a JSON
    string (envelope: ``{"status":"success","result":<payload>}``). adb prints it
    as ``Row: 0 result=<json>``. Extract and decode, returning the inner
    ``result`` when the envelope is present.
    """
    text = out.strip()
    if not text:
        return None
    idx = text.find("result=")
    raw = text[idx + len("result="):].strip() if idx >= 0 else text
    try:
        decoded = json.loads(raw)
    except (ValueError, TypeError):
        return raw  # not JSON — return as-is
    if isinstance(decoded, dict) and "result" in decoded and set(decoded.keys()) <= {"status", "result", "error"}:
        return decoded["result"]
    return decoded


class PortalClient:
    """Host-side client for the MobileRun Portal + raw-ADB security actions."""

    def __init__(self, adb: Adb | None = None) -> None:
        self.adb = adb or Adb()

    # -- connection / device ------------------------------------------------
    def device_serials(self) -> list[str]:
        return self.adb.devices()

    def ping(self) -> bool:
        rc, out, _ = self.adb.shell(f"content query --uri {_CP}/ping")
        return rc == 0 and "result" in out

    # -- OBSERVE (Portal) ---------------------------------------------------
    def ui_state(self, full: bool = False, filter_small: bool = True) -> object:
        """Combined accessibility tree + phone state. ``full`` adds device context;
        ``filter_small=False`` includes elements < 1% visibility."""
        path = "state_full" if full else "state"
        uri = f"{_CP}/{path}"
        if not filter_small:
            uri += "?filter=false"
        rc, out, err = self.adb.shell(f"content query --uri {uri}")
        if rc != 0:
            return {"error": f"ui_state failed: {err.strip() or out.strip()}"}
        return _parse_cp_query(out)

    def phone_state(self) -> object:
        rc, out, err = self.adb.shell(f"content query --uri {_CP}/phone_state")
        return _parse_cp_query(out) if rc == 0 else {"error": err.strip()}

    def packages(self) -> object:
        rc, out, err = self.adb.shell(f"content query --uri {_CP}/packages")
        return _parse_cp_query(out) if rc == 0 else {"error": err.strip()}

    # -- ACT: UI (Portal where it adds value, else raw input) ---------------
    def type_text(self, text: str, clear: bool = True) -> bool:
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        cmd = (f"content insert --uri {_CP}/keyboard/input "
               f"--bind base64_text:s:{_q(b64)} --bind clear:b:{'true' if clear else 'false'}")
        rc, _, _ = self.adb.shell(cmd)
        return rc == 0

    def press_key(self, key_code: int) -> bool:
        rc, _, _ = self.adb.shell(
            f"content insert --uri {_CP}/keyboard/key --bind key_code:i:{int(key_code)}")
        return rc == 0

    def clear_text(self) -> bool:
        rc, _, _ = self.adb.shell(f"content insert --uri {_CP}/keyboard/clear")
        return rc == 0

    def tap(self, x: int, y: int) -> bool:
        rc, _, _ = self.adb.shell(f"input tap {int(x)} {int(y)}")
        return rc == 0

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> bool:
        rc, _, _ = self.adb.shell(
            f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {int(duration_ms)}")
        return rc == 0

    # -- ACT: SECURITY (raw adb — fire a finding's PoC) ---------------------
    def launch_activity(self, component: str | None = None, action: str | None = None,
                        data: str | None = None, extras: dict | None = None,
                        flags: str | None = None) -> dict:
        """`am start` — exported-activity / deeplink / intent-redirection PoCs."""
        parts = ["am start"]
        if action:
            parts.append(f"-a {_q(action)}")
        if data:
            parts.append(f"-d {_q(data)}")
        if component:
            parts.append(f"-n {_q(component)}")
        parts += _extras_args(extras)
        if flags:
            parts.append(f"-f {_q(flags)}")
        return self._run_intent(" ".join(parts))

    def send_broadcast(self, action: str | None = None, component: str | None = None,
                       extras: dict | None = None) -> dict:
        """`am broadcast` — broadcast-receiver PoCs."""
        parts = ["am broadcast"]
        if action:
            parts.append(f"-a {_q(action)}")
        if component:
            parts.append(f"-n {_q(component)}")
        parts += _extras_args(extras)
        return self._run_intent(" ".join(parts))

    def start_service(self, component: str, extras: dict | None = None) -> dict:
        """`am start-service` — exported-service PoCs."""
        parts = ["am start-service", f"-n {_q(component)}", *_extras_args(extras)]
        return self._run_intent(" ".join(parts))

    def query_provider(self, uri: str, projection: str | None = None,
                       where: str | None = None) -> dict:
        """`content query` against an app provider — provider SQLi/traversal PoCs."""
        cmd = f"content query --uri {_q(uri)}"
        if projection:
            cmd += f" --projection {_q(projection)}"
        if where:
            cmd += f" --where {_q(where)}"
        rc, out, err = self.adb.shell(cmd)
        return {"ok": rc == 0, "output": out.strip(), "error": err.strip()}

    def adb_shell(self, command: str) -> dict:
        """Arbitrary `adb shell` — PoC escape hatch + dynamic-tooling substrate."""
        rc, out, err = self.adb.shell(command)
        return {"ok": rc == 0, "rc": rc, "output": out.strip(), "error": err.strip()}

    def logcat(self, tag_filter: str | None = None, lines: int = 200,
               clear_first: bool = False) -> str:
        """Dump recent logcat — runtime evidence after firing a PoC."""
        if clear_first:
            self.adb.raw("logcat", "-c")
            return "(logcat cleared)"
        args = ["logcat", "-d", "-t", str(int(lines))]
        if tag_filter:
            args += ["-e", tag_filter]
        rc, out, err = self.adb.raw(*args)
        return out.strip() if rc == 0 else f"logcat failed: {err.strip()}"

    def current_focus(self) -> str:
        rc, out, _ = self.adb.shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
        return out.strip() if rc == 0 else ""

    # -- helpers ------------------------------------------------------------
    def _run_intent(self, shell_cmd: str) -> dict:
        rc, out, err = self.adb.shell(shell_cmd)
        text = (out + err).strip()
        return {"ok": rc == 0 and "Error" not in text and "Exception" not in text,
                "command": f"adb shell {shell_cmd}", "output": text}


def _extras_args(extras: dict | None) -> list[str]:
    """Build `am` extra args. Type inferred: bool→--ez, int→--ei, else --es."""
    if not extras:
        return []
    out: list[str] = []
    for k, v in extras.items():
        if isinstance(v, bool):
            out.append(f"--ez {_q(k)} {'true' if v else 'false'}")
        elif isinstance(v, int):
            out.append(f"--ei {_q(k)} {v}")
        else:
            out.append(f"--es {_q(k)} {_q(str(v))}")
    return out
