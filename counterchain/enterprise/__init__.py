"""Offline, single-host reference seams for partitioned CyberSentinel intake."""

from .fanout import FanoutError, FanoutJournal

__all__ = ["FanoutError", "FanoutJournal"]
