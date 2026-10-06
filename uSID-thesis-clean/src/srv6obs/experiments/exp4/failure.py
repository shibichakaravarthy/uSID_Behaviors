"""Failure injection and restoration mechanics."""

import time
from typing import Any
from srv6obs.lab import container_name, run_in_node

def inject_link_failure(topology_prefix: str, node: str, interface: str) -> dict[str, Any]:
    """Inject a link failure by shutting down the interface in the node's namespace."""
    container = container_name(topology_prefix, node)
    wall_clock = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    monotonic = time.monotonic()
    
    # ip link set <interface> down
    cmd = ["ip", "link", "set", interface, "down"]
    result = run_in_node(container, cmd, check=True)
    
    return {
        "event": "failure_injection",
        "node": node,
        "interface": interface,
        "method": "interface_shutdown",
        "wall_clock_timestamp": wall_clock,
        "monotonic_timestamp": monotonic,
        "stdout": result.stdout,
        "stderr": result.stderr
    }

def restore_link_failure(topology_prefix: str, node: str, interface: str) -> dict[str, Any]:
    """Restore a previously failed link by bringing the interface back up."""
    container = container_name(topology_prefix, node)
    wall_clock = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    monotonic = time.monotonic()
    
    # ip link set <interface> up
    cmd = ["ip", "link", "set", interface, "up"]
    result = run_in_node(container, cmd, check=True)
    
    return {
        "event": "failure_restoration",
        "node": node,
        "interface": interface,
        "method": "interface_startup",
        "wall_clock_timestamp": wall_clock,
        "monotonic_timestamp": monotonic,
        "stdout": result.stdout,
        "stderr": result.stderr
    }
