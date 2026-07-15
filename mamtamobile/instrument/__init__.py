"""Runtime instrumentation — Frida SSL-pinning bypass.

Injects a universal unpinning script into the target so the mitmproxy CA is trusted
and HTTPS is interceptable. This is what makes traffic capture work on pinned
Java/Kotlin apps (the plan's "Frida/objection unpinning" step, now automated and
on by default). Kept separate from ``proxy`` because it instruments the *app*, not
the network.
"""
from .pinning import FridaSession, start_pinning_bypass

__all__ = ["FridaSession", "start_pinning_bypass"]
