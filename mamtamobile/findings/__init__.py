"""Findings + traffic data models and their SQLite store.

Reuses Scout's lenient ``Finding``/``AttackChain`` shape (``scout/scan/schemas.py``)
so static (Scout) and dynamic (mamtamobile) findings share one contract, adding a
``source`` discriminator and structured evidence refs (traffic id / screenshot /
logcat). ``TrafficEntry`` is the captured request/response record; ``AppMap`` is the
structured Phase-2 exploration result (MobileRun ``output_model``).
"""
from .schema import (
    SEVERITIES,
    SOURCES,
    AppMap,
    AttackChain,
    Finding,
    TrafficEntry,
)
from .store import FindingsStore

__all__ = [
    "SEVERITIES",
    "SOURCES",
    "AppMap",
    "AttackChain",
    "Finding",
    "TrafficEntry",
    "FindingsStore",
]
