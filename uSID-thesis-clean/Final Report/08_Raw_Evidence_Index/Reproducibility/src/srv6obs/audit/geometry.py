"""Encapsulation-mode and NEXT-CSID bit-structure audit (master prompt sections 3, 5, 6, 7).

Two questions, one evidence base:

* **Which encapsulation mode was each representation installed with?** Read from
  each run's own frozen ``ip -6 route show table all``, never from
  ``deployment/*.sh`` -- a deployment script states an INTENTION, and the thing
  under audit is what the kernel actually held.

* **What NEXT-CSID geometry did each node actually run, and does the observed
  Destination-Address shift agree with it?** The configured ``nflen`` comes from
  the same frozen route output; the observed shift is measured bit-by-bit from
  the correlated before/after Destination Addresses of real execution events.

Neither answer is taken from the thesis's nominal values.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

#: `encap seg6 mode <mode>` on a headend steering route.
_ENCAP = re.compile(r"encap seg6 mode (\S+) segs (\d+) \[([^\]]*)\]")
#: A local SID installed with the NEXT-CSID flavour and its geometry.
_FLAVOUR = re.compile(
    r"^(?P<prefix>\S+)\s+encap seg6local action (?P<action>\S+).*?"
    r"flavors (?P<flavour>\S+) lblen (?P<lblen>\d+) nflen (?P<nflen>\d+)")
#: A local SID installed WITHOUT a flavour (an unflavoured RFC 8986 behaviour).
_PLAIN = re.compile(r"^(?P<prefix>\S+)\s+encap seg6local action (?P<action>\S+)")


def load_corpus(root: Path) -> dict[str, Any]:
    return json.loads((root / "runtime" / "corpus_frozen.json").read_text())


def _route_lines(run_dir: Path) -> list[tuple[str, str]]:
    """``(node, route line)`` for every pre-transmission route table of a run."""
    out: list[tuple[str, str]] = []
    state = run_dir / "raw" / "node_state" / "pre"
    if not state.is_dir():
        return out
    for node_dir in sorted(state.iterdir()):
        table = node_dir / "ip_route_show_table_all.txt"
        if table.is_file():
            for line in table.read_text(errors="replace").splitlines():
                out.append((node_dir.name, line.strip()))
    return out


def installed_state(root: Path, run: dict[str, Any]) -> dict[str, Any]:
    """What one run's kernel actually held: headend encapsulation and local SIDs."""
    run_dir = root / run["path"]
    headend: dict[str, Any] = {}
    local: list[dict[str, Any]] = []
    for node, line in _route_lines(run_dir):
        m = _ENCAP.search(line)
        if m:
            headend = {
                "node": node, "mode": m.group(1), "segments": int(m.group(2)),
                "segment_list": m.group(3).split(),
                "evidence": f"{run['path']}/raw/node_state/pre/{node}/ip_route_show_table_all.txt",
            }
        f = _FLAVOUR.match(line)
        if f:
            local.append({
                "node": node, "prefix": f.group("prefix"), "action": f.group("action"),
                "flavour": f.group("flavour"),
                "lblen": int(f.group("lblen")), "nflen": int(f.group("nflen")),
                "evidence": f"{run['path']}/raw/node_state/pre/{node}/ip_route_show_table_all.txt",
            })
            continue
        p = _PLAIN.match(line)
        if p and "seg6local" in line:
            local.append({
                "node": node, "prefix": p.group("prefix"), "action": p.group("action"),
                "flavour": None, "lblen": None, "nflen": None,
                "evidence": f"{run['path']}/raw/node_state/pre/{node}/ip_route_show_table_all.txt",
            })
    return {"headend": headend, "local_sids": local}


def observed_shift(before: str, after: str, block_bits: int = 32) -> int | None:
    """The exact left-shift, in bits, that turns *before* into *after*.

    Returns ``None`` when the transition is not a pure shift of the bits below
    the locator block -- an encapsulation, a decapsulation or a carrier
    boundary, none of which are intra-carrier advances. Reported as ``None``
    rather than forced into a shift width.
    """
    try:
        b = int(ipaddress.IPv6Address(before))
        a = int(ipaddress.IPv6Address(after))
    except (ValueError, TypeError):
        return None
    low = (1 << (128 - block_bits)) - 1
    if (b >> (128 - block_bits)) != (a >> (128 - block_bits)):
        return None
    for width in (16, 32, 48, 64, 80):
        if ((b & low) << width) & low == (a & low):
            return width
    return None


def shift_observations(root: Path, run: dict[str, Any]) -> list[dict[str, Any]]:
    """Every uSID execution event of a run, with its measured shift width."""
    events = root / run["path"] / "derived" / "execution_events.jsonl"
    if not events.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in events.read_text().splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        before = ((e.get("state_before") or {}).get("transport") or {}).get("destination_address")
        after = ((e.get("state_after") or {}).get("transport") or {}).get("destination_address")
        rows.append({
            "run_id": e.get("run_id"), "policy": e.get("policy_id"),
            "representation": e.get("representation"), "node": e.get("node"),
            "behaviour": e.get("declared_behaviour"),
            "traffic_direction": e.get("traffic_direction"),
            "packet_correlation_id": e.get("packet_correlation_id"),
            "da_before": before, "da_after": after,
            "observed_shift_bits": observed_shift(before, after) if before and after else None,
            "da_changed": bool(before and after and before != after),
        })
    return rows
