"""
Mobilerun (vendored, tools-only) — device driving for the Hunt-Droid Mobile MCP.

This standalone MCP repo vendors ONLY MobileRun's device/UI tool layer
(``mobilerun.tools`` — drivers, filters, formatters, UI state providers). MobileRun's
own LLM agent loop (``mobilerun.agent``), CLI, macros and config_manager are NOT shipped
here — the MCP exposes the raw device tools to an external agent instead of running
MobileRun's agent. Import the pieces you need directly, e.g.::

    from mobilerun.tools.filters import DetailedFilter
    from mobilerun.tools.formatters import IndexedFormatter
    from mobilerun.tools.ui.provider import AndroidStateProvider
"""

import logging
from importlib.metadata import PackageNotFoundError, version

# Vendored: no pip dist-info is guaranteed, so fall back rather than crash.
try:
    __version__ = version("mobilerun")
except PackageNotFoundError:
    __version__ = "0.6.8+vendored-tools"

# Attach a default log handler so tools-only consumers get visible output.
from mobilerun.log_handlers import CLILogHandler  # noqa: E402

_logger = logging.getLogger("mobilerun")
_logger.addHandler(CLILogHandler())
_logger.setLevel(logging.INFO)
_logger.propagate = False
