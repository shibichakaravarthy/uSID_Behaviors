"""Offline five-level evidence ablation (master prompt section 11).

For each evidence level ``O_j`` of ``O=(O_CP,O_N,O_DP,O_P,O_NW)``, this asks what
of the execution reconstruction survives when that level is withheld:

    O^(-j) = O \\ O_j

Nothing is re-acquired. The ablation is computed by withholding a level from the
evidence ALREADY in the frozen corpus and re-asking which behaviour claims can
still be separated. The discriminating question is deliberately concrete: can an
observer holding ``O^(-j)`` tell which of the catalogue's behaviours executed?

Two facts do the work, and both are measured rather than assumed:

* the packet-level signature of a behaviour -- the set of fields the correlated
  before/after bracket shows changed;
* the forwarding context of a behaviour -- the ingress/egress interface pair and
  the adjacency the frame arrived on.

Where two behaviours share both, the level that separates them is the one that
carries the installed binding, and that is ``O_CP``.
"""

from __future__ import annotations

import collections
import json
from pathlib import Path
from typing import Any

LEVELS = {
    "O_CP": "Control plane - the behaviour bound to the matched local SID, from the node's own installed FIB",
    "O_N": "Node - which node the ingress/egress bracket was observed at",
    "O_DP": "Data plane - the forwarding context: arriving adjacency, egress interface",
    "O_P": "Packet - the correlated before/after packet-state transformation",
    "O_NW": "Network effect - the same probe observed again downstream",
}


def collect(root: Path, corpus: dict[str, Any]) -> dict[str, Any]:
    """Measured packet signature and forwarding context per behaviour."""
    packet: dict[tuple[str, str], collections.Counter] = collections.defaultdict(
        collections.Counter)
    forwarding: dict[tuple[str, str], collections.Counter] = collections.defaultdict(
        collections.Counter)
    nodes: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    downstream: dict[tuple[str, str], collections.Counter] = collections.defaultdict(
        collections.Counter)
    n_events = 0
    for run in corpus["runs"]:
        path = root / run["path"] / "derived" / "execution_events.jsonl"
        if not path.is_file():
            continue
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            behaviour = event.get("declared_behaviour")
            if not behaviour or event.get("traffic_direction") != "forward":
                continue
            n_events += 1
            key = (event["representation"], behaviour)
            packet[key][tuple(sorted(event.get("changed_fields") or []))] += 1
            ft = event.get("forwarding_transition") or {}
            forwarding[key][(
                (event.get("observed_at_before") or {}).get("interface"),
                (event.get("observed_at_after") or {}).get("interface"),
                tuple(ft.get("arrived_on_link") or []),
                tuple(ft.get("departed_on_link") or []),
            )] += 1
            nodes[key].add(event["node"])
            downstream[key][bool(ft.get("successor") or ft.get("departed_on_link"))] += 1
    return {"packet": packet, "forwarding": forwarding, "nodes": nodes,
            "downstream": downstream, "events": n_events}


def separability(measured: dict[str, Any]) -> list[dict[str, Any]]:
    """Which behaviour pairs collide under each single-level view."""
    rows = []
    by_rep: dict[str, list[str]] = collections.defaultdict(list)
    for rep, behaviour in measured["packet"]:
        by_rep[rep].append(behaviour)
    for rep, behaviours in sorted(by_rep.items()):
        for i, a in enumerate(sorted(behaviours)):
            for b in sorted(behaviours)[i + 1:]:
                pa = set(measured["packet"][(rep, a)])
                pb = set(measured["packet"][(rep, b)])
                fa = {(x[0], x[1]) for x in measured["forwarding"][(rep, a)]}
                fb = {(x[0], x[1]) for x in measured["forwarding"][(rep, b)]}
                rows.append({
                    "Representation": rep, "Behaviour A": a, "Behaviour B": b,
                    "Separable by O_P alone": "NO" if pa & pb else "YES",
                    "Shared packet signature": "; ".join(
                        ", ".join(s) for s in sorted(pa & pb)) or "-",
                    "Separable by O_DP alone": "NO" if fa & fb else "YES",
                    "Shared forwarding context": "; ".join(
                        f"in={x[0]},out={x[1]}" for x in sorted(fa & fb)) or "-",
                    "N (A)": sum(measured["packet"][(rep, a)].values()),
                    "N (B)": sum(measured["packet"][(rep, b)].values()),
                })
    return rows


def ablate(measured: dict[str, Any], pairs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per withheld level: what survives, what degrades, what is lost."""
    collide_p = [p for p in pairs if p["Separable by O_P alone"] == "NO"]
    collide_dp = [p for p in pairs if p["Separable by O_DP alone"] == "NO"]
    both = [p for p in collide_p if p in collide_dp]

    def names(rows):
        return "; ".join(sorted({f"{r['Behaviour A']}/{r['Behaviour B']} ({r['Representation']})"
                                 for r in rows})) or "none"

    return [
        {"Withheld level": "O_CP",
         "What it carried": LEVELS["O_CP"],
         "Still directly establishable":
            "that a transformation occurred, where it occurred, what changed, and that "
            "the probe continued downstream",
         "Becomes inference-only":
            "which catalogue behaviour executed, wherever two behaviours share a packet "
            "signature and a forwarding context",
         "Becomes unavailable":
            f"exact behaviour attribution for {names(both)} - these pairs are "
            "distinguished by nothing else in the evidence",
         "Behaviour distinctions lost": names(both),
         "Verdict": "NECESSARY for exact behaviour attribution; not necessary to "
                    "establish that an execution occurred"},
        {"Withheld level": "O_N",
         "What it carried": LEVELS["O_N"],
         "Still directly establishable":
            "the packet transformation itself, and the behaviour bound to the SID the "
            "packet carried",
         "Becomes inference-only":
            "WHICH node applied the transformation - a before/after pair with no "
            "observation point is a transformation without a location",
         "Becomes unavailable":
            "localisation of an execution to a node, and therefore the pairing of a "
            "transformation with that node's installed state",
         "Behaviour distinctions lost":
            "none directly, but every O_CP attribution depends on knowing WHICH node's "
            "FIB to consult, so removing O_N disables O_CP in practice",
         "Verdict": "NECESSARY - it is the join key between the packet evidence and the "
                    "configuration evidence"},
        {"Withheld level": "O_DP",
         "What it carried": LEVELS["O_DP"],
         "Still directly establishable":
            "the transformation, its node, and the configured behaviour at that node",
         "Becomes inference-only":
            "that the packet left by the adjacency the behaviour binds - an End.X claim "
            "loses its corroborating egress observation",
         "Becomes unavailable":
            "adjacency-specific forwarding evidence; the distinction between a bound "
            "adjacency and a FIB lookup that resolved to the same interface",
         "Behaviour distinctions lost":
            f"{names([p for p in collide_p if p not in collide_dp])} "
            "(pairs that O_P could not separate but O_DP could)",
         "Verdict": "CORROBORATING - it strengthens an End.X attribution but does not "
                    "by itself separate the pairs O_P leaves ambiguous"},
        {"Withheld level": "O_P",
         "What it carried": LEVELS["O_P"],
         "Still directly establishable":
            "that the node is configured with a behaviour, and that a probe passed it",
         "Becomes inference-only":
            "that the configured behaviour actually EXECUTED on this packet - "
            "configuration becomes the only basis, which is exactly the "
            "configuration-is-not-execution error the method exists to avoid",
         "Becomes unavailable":
            "the observed state transition X_before -> X_after; with it, every "
            "per-packet execution claim in this thesis",
         "Behaviour distinctions lost":
            "all of them - no behaviour is separable without a transformation to observe",
         "Verdict": "NECESSARY - it is the only level that observes execution rather "
                    "than context"},
        {"Withheld level": "O_NW",
         "What it carried": LEVELS["O_NW"],
         "Still directly establishable":
            "the complete local execution event: transformation, node, forwarding "
            "context and configured behaviour",
         "Becomes inference-only":
            "that the program CONTINUED - that the packet reached the next programmed "
            "instruction rather than being dropped after the observed egress",
         "Becomes unavailable":
            "downstream continuation, and therefore end-to-end program reconstruction "
            "across instructions",
         "Behaviour distinctions lost":
            "none locally; the loss is in chaining single events into a program trace",
         "Verdict": "NECESSARY for program-level reconstruction; not necessary for a "
                    "single-instruction execution claim"},
    ]
