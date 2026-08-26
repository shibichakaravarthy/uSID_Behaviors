"""Canonical collection-stage API.

The implementation remains in :mod:`srv6obs.observe` to preserve the tested
repository convention. This module is the public name for collection and
contains no second collector.
"""

from srv6obs.observe import (  # noqa: F401
    CaptureError,
    CaptureHandle,
    collect_environment,
    collect_node_state,
    generate_traffic,
    start_capture,
    start_captures,
    stop_capture,
    stop_captures,
)

__all__ = [
    "CaptureError", "CaptureHandle", "collect_environment", "collect_node_state",
    "generate_traffic", "start_capture", "start_captures", "stop_capture", "stop_captures",
]