"""Mobile MCP server — 'Playwright for mobile'.

Exposes Hunt-Droid's mobile capabilities (device driving, traffic capture, forensics)
as Model Context Protocol tools so an external agent — e.g. mamta's API-pentesting
agent — can drive a real Android app and test its API the way it already tests web APIs.
"""
from .server import build_server, main

__all__ = ["build_server", "main"]
