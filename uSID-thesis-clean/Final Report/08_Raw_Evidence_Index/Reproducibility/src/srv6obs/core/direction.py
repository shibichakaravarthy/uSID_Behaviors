"""Direction, established from evidence rather than inferred from node identity.

Two independent kinds of direction matter, and conflating them is what put
forward-direction evidence in the bin:

**Traffic direction** — is this packet travelling the path the policy programs,
or coming back? Read from the ICMPv6 message type and the endpoint addresses
carried in the packet, compared against the source and destination the policy
declares. A policy programs ONE direction; a transition observed in the other
direction is a real observation but is not evidence about that program.

**Observation direction** — at the point where this frame was captured, was it
entering the capturing node or leaving it? Read from the Ethernet source and
destination addresses, compared against that interface's own MAC as recorded in
the run's archived ``ip_link_show.txt``. Both halves are raw evidence; nothing
here is assumed.

The second is what makes a repeated observation at one point interpretable. A
packet captured twice on ``R6:eth4`` is not two candidate packets — it is one
packet arriving and then leaving, which is a hairpin, and the MACs say so.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

FORWARD = "forward"
RETURN = "return"
UNKNOWN = "unknown"

INGRESS = "ingress"
EGRESS = "egress"
#: The frame is on this wire but neither endpoint is the capturing interface.
#: Possible on a shared segment; recorded, never guessed at.
PASSING = "passing"
INDETERMINATE = "indeterminate"

_LINK_INDEX = re.compile(r"^\d+:\s+([^:@]+)[@:]")
_LINK_ETHER = re.compile(r"link/ether ([0-9a-fA-F:]{17})")


def interface_macs(run_dir: Path) -> dict[tuple[str, str], str]:
    """(node, interface) -> MAC, from the run's own archived node state.

    Read from ``raw/node_state/pre/<node>/ip_link_show.txt`` so an archived run
    resolves against the interfaces it actually had, not the working tree's.
    """
    macs: dict[tuple[str, str], str] = {}
    base = run_dir / "raw" / "node_state" / "pre"
    if not base.is_dir():
        return macs
    for node_dir in sorted(base.iterdir()):
        link_file = node_dir / "ip_link_show.txt"
        if not link_file.is_file():
            continue
        interface = None
        for line in link_file.read_text(errors="replace").splitlines():
            index = _LINK_INDEX.match(line)
            if index:
                interface = index.group(1).strip()
                continue
            ether = _LINK_ETHER.search(line)
            if ether and interface:
                macs[(node_dir.name, interface)] = ether.group(1).lower()
    return macs


def observation_direction(link_layer: dict[str, Any] | None, node: str, interface: str,
                          macs: dict[tuple[str, str], str]) -> str:
    """INGRESS / EGRESS / PASSING / INDETERMINATE at the capturing interface."""
    if not link_layer:
        return INDETERMINATE
    own = macs.get((node, interface))
    if own is None:
        return INDETERMINATE
    destination = (link_layer.get("dst_mac") or "").lower()
    source = (link_layer.get("src_mac") or "").lower()
    if destination == own:
        return INGRESS
    if source == own:
        return EGRESS
    return PASSING


def traffic_direction(packet_id: str | None, source_address: str | None,
                      destination_address: str | None) -> str:
    """FORWARD / RETURN / UNKNOWN for one correlated packet.

    ``packet_id`` is the correlation key built by ``srv6obs.correlate``:
    ``type_name|identifier|sequence|endpoint_source|endpoint_destination``. The
    endpoints are the innermost header's, so encapsulation does not disturb
    this. A packet is FORWARD when it runs from the policy's declared source to
    its declared destination, RETURN when it runs the other way, and UNKNOWN
    when it matches neither — never guessed from which node saw it.
    """
    if not packet_id or source_address is None or destination_address is None:
        return UNKNOWN
    parts = packet_id.split("|")
    if len(parts) != 5:
        return UNKNOWN
    _, _, _, endpoint_source, endpoint_destination = parts
    if endpoint_source == source_address and endpoint_destination == destination_address:
        return FORWARD
    if endpoint_source == destination_address and endpoint_destination == source_address:
        return RETURN
    return UNKNOWN
