"""Shared exception types."""
from __future__ import annotations


class ArgusError(Exception):
    """Base error for ARGUS."""


class ScanError(ArgusError):
    """A scan step failed."""


class ScanCancelled(ArgusError):
    """The user cancelled the running scan."""


class ModuleError(ArgusError):
    """A single check module failed."""


class TargetError(ArgusError):
    """The target could not be parsed or validated."""
