"""Device control substrate — vendored from Scout's ``scout/device``.

``PortalClient`` (ADB + MobileRun Portal) is the low-level device layer shared by
the proxy setup (route device traffic), the PoC validator (fire finding PoCs), and
recon (pm/dumpsys). The DeepAgents explorer drives autonomous exploration on top of
the same device (via MobileRun's driver, wrapped in ``explorer/mobile_tools.py``);
this client covers the raw security actions that layer doesn't expose.
"""
from .portal import Adb, PortalClient, capture_png

__all__ = ["Adb", "PortalClient", "capture_png"]
