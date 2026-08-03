"""analysis/packet.py — Dimension 2: Packet Characteristics.

Pure per-journey header evolution, straight from the journey records:
  srh_lifetime        — hops travelled encapsulated (encap→decap), the
                        wall time between first encapsulated emission and
                        arrival at the decapsulating node, and the per-hop
                        binary presence record (where the SRH exists and
                        where it disappears)
  da_evolution        — the ordered outer destination per hop (modal probe):
                        the raw evidence of the uSID shifts
  sid_evolution       — da_evolution interpreted: the active (leftmost)
                        micro-SID and the remaining container at every
                        encapsulated hop
  sl_evolution        — SRH Segments Left per hop; for a one-segment uSID
                        container this stays 0 end-to-end — a key uSID
                        finding, stated rather than hidden
"""

from pathlib import Path

import usid_math
from analysis import median_iqr, modal


def _encap_span(probe: dict) -> tuple[int | None, int | None]:
    """(index of H.Encaps hop, index of decap hop) in the probe's path."""
    encap = decap = None
    for index, hop in enumerate(probe["hops"]):
        if hop["operation"] == "H.Encaps":
            encap = index
        elif hop["operation"] == "End.DX6":
            decap = index
    return encap, decap


def analyze(state: dict, observations: dict, validation: dict,
            raw_dir: Path) -> dict:
    results = {}
    for journey_id, observed in observations["journeys"].items():
        lifetimes_hops, lifetimes_us, evolutions = [], [], []
        for probe in observed["probes"]:
            encap, decap = _encap_span(probe)
            if encap is not None and decap is not None:
                lifetimes_hops.append(decap - encap)
                lifetimes_us.append(
                    (probe["hops"][decap]["t_in"]
                     - probe["hops"][encap]["t_out"]) * 1e6)
            evolutions.append(tuple(
                (h["node"], h["da_out"],
                 h["srh_out"]["segments_left"] if h["srh_out"] else None,
                 h["encap_out"])
                for h in probe["hops"]))

        modal_evolution = modal(evolutions) or ()
        da_evolution = [{"node": node, "da_out": da} for node, da, _, _
                        in modal_evolution]
        sl_evolution = [{"node": node, "segments_left": sl}
                        for node, _, sl, _ in modal_evolution
                        if sl is not None]
        sid_evolution = []
        for node, da, _, encapsulated in modal_evolution:
            if not encapsulated:
                continue
            remaining = [usid_math.usid_hex(u)
                         for u in usid_math.usid_list(da)]
            sid_evolution.append({"node": node,
                                  "active_sid": remaining[0]
                                  if remaining else None,
                                  "remaining_usids": remaining})
        srh_presence = [{"node": node, "srh_present": bool(encapsulated)}
                        for node, _, _, encapsulated in modal_evolution]

        results[journey_id] = {
            "srh_lifetime": {
                "hops_modal": modal(lifetimes_hops),
                "microseconds": median_iqr(lifetimes_us),
                "presence": srh_presence,
                "note": ("first encapsulated emission at the headend to "
                         "arrival at the decapsulating node")},
            "da_evolution": da_evolution,
            "sid_evolution": sid_evolution,
            "sl_evolution": {
                "per_hop": sl_evolution,
                "constant_zero": all(e["segments_left"] == 0
                                     for e in sl_evolution),
                "note": ("a one-segment uSID container never moves Segments "
                         "Left — the program advances in the DA, not the "
                         "SRH")},
        }
    return results
