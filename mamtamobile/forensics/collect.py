"""Collect app-private storage off the device via ``run-as`` (or root).

Every read goes through a ``shell(cmd) -> str`` callable (bind it to
``PortalClient.adb_shell`` with ``lambda c: portal.adb_shell(c)["output"]``), so the
whole collector is unit-testable with a fake shell that returns canned filesystem
output. Binary files (SQLite DBs) are read base64-safe so plaintext secrets inside
them are still scannable without corrupting the stream.
"""
from __future__ import annotations

import base64
import posixpath
import shlex
from dataclasses import dataclass, field
from typing import Callable

Shell = Callable[[str], str]

# Subdirs of /data/data/<pkg> worth scanning, and how deep.
_TEXT_DIRS = ("shared_prefs", "files", "cache", "app_webview", "no_backup")
_DB_DIR = "databases"
_MAX_FILES = 200
_MAX_BYTES = 400_000
# Root-shell invocation styles, tried in order. They are NOT interchangeable:
# Magisk's su ignores the `su 0 <cmd>` form and exits 0 with NO output, so we must
# test each form's OUTPUT (not its exit code) and then reuse the exact form that
# worked as the command prefix for every subsequent read.
_ROOT_PREFIXES = ("su -c ", "su 0 ", "su root -c ")


@dataclass
class Artifact:
    path: str
    kind: str            # "prefs" | "file" | "db" | "external" | "logcat"
    text: str = ""


@dataclass
class Collection:
    access: str = "none"          # "run-as" | "root" | "none"
    debuggable: bool = False
    allow_backup: bool | None = None
    artifacts: list[Artifact] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _q(s: str) -> str:
    return shlex.quote(s)


class Collector:
    def __init__(self, shell: Shell, package: str) -> None:
        self.sh = shell
        self.pkg = package
        self._prefix = ""          # "run-as <pkg>" or "su 0" prefix

    # -- access detection ---------------------------------------------------
    def detect_access(self) -> str:
        # run-as works only on debuggable apps; try it first (least privilege).
        out = self.sh(f"run-as {_q(self.pkg)} id 2>/dev/null")
        if "uid=" in out:
            self._prefix = f"run-as {_q(self.pkg)} "
            return "run-as"
        # Rooted device: find a su form that actually returns a uid, and keep it.
        for pref in _ROOT_PREFIXES:
            if "uid=" in self.sh(f"{pref}id 2>/dev/null"):
                self._prefix = pref
                return "root"
        return "none"

    def _run(self, cmd: str) -> str:
        return self.sh(self._prefix + cmd)

    def _ls(self, subdir: str) -> list[str]:
        base = f"/data/data/{self.pkg}/{subdir}"
        out = self._run(f"ls -1 {_q(base)} 2>/dev/null")
        return [posixpath.join(base, l.strip()) for l in out.splitlines() if l.strip()]

    def _cat_text(self, path: str) -> str:
        return self._run(f"cat {_q(path)} 2>/dev/null")[:_MAX_BYTES]

    def _cat_binary_as_text(self, path: str) -> str:
        """Read a binary file base64-safe, decode to latin-1 so embedded plaintext
        (keys, tokens in DB pages) is still scannable."""
        b64 = self._run(f"base64 {_q(path)} 2>/dev/null").replace("\n", "")
        if not b64:
            return ""
        try:
            raw = base64.b64decode(b64, validate=False)
        except Exception:  # noqa: BLE001
            return ""
        return raw[:_MAX_BYTES].decode("latin-1", "replace")

    # -- collection ---------------------------------------------------------
    def collect(self) -> Collection:
        c = Collection()
        c.access = self.detect_access()
        c.debuggable = c.access == "run-as"
        if c.access == "none":
            c.notes.append("app data dir not readable (app not debuggable and device not rooted); "
                           "install a debuggable build or root the test device for storage forensics")
            # external storage + logcat are still worth a look
            self._collect_external(c)
            return c

        n = 0
        for sub in _TEXT_DIRS:
            for path in self._ls(sub):
                if n >= _MAX_FILES:
                    break
                txt = self._cat_text(path)
                if txt:
                    kind = "prefs" if sub == "shared_prefs" else "file"
                    c.artifacts.append(Artifact(path=path, kind=kind, text=txt))
                    n += 1
        for path in self._ls(_DB_DIR):
            if not path.endswith((".db", ".sqlite", ".sqlite3")):
                continue
            txt = self._cat_binary_as_text(path)
            if txt:
                c.artifacts.append(Artifact(path=path, kind="db", text=txt))
        self._collect_external(c)
        return c

    def _collect_external(self, c: Collection) -> None:
        # External app dir is world-adjacent; readable without run-as on most devices.
        base = f"/sdcard/Android/data/{self.pkg}/files"
        out = self.sh(f"ls -1 {_q(base)} 2>/dev/null")
        for name in [l.strip() for l in out.splitlines() if l.strip()][:40]:
            p = posixpath.join(base, name)
            txt = self.sh(f"cat {_q(p)} 2>/dev/null")[:_MAX_BYTES]
            if txt:
                c.artifacts.append(Artifact(path=p, kind="external", text=txt))
