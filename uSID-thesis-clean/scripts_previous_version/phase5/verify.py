#!/usr/bin/env python3
"""verify.py — Phase 5: expectation versus extracted evidence.

Phase 5 answers one question:

    Did the executed SRv6 network program behave as expected according to the
    extracted evidence?

It verifies execution correctness, not network quality. Latency, jitter,
throughput, loss rate, header-overhead efficiency, behaviour diversity and
composite indicators answer different research questions and belong to later
phases; none of them appears here.

    NO ACCEPTANCE CRITERION IS APPLIED IN THIS PHASE.

Each property is reported as verified probes, total probes and the resulting
ratio. A ratio is an objective verification result; calling 0.994 a PASS or a
FAILURE is a judgement against a threshold, and choosing that threshold is an
assessment question belonging to Phase 6 or Phase 7. Phase 5 therefore emits
counts and ratios and stops there.

Verification is per probe, because a probe is one execution of the program and
180 probes need not agree. Where they disagree, the distinct observed variants
are recorded so a later phase can interpret the disagreement rather than
merely learn that it happened.
"""

from collections import Counter

# Expected waypoint behaviours, in the vocabulary Phase 4 uses for events.
EVENT_FOR_BEHAVIOR = {
    "H.Encaps": "encapsulation",
    "uN": "sid_transition",
    "End.DX6": "decapsulation",
    "End.DT6": "decapsulation",
}

PROPERTIES = (
    "Forwarding Path",
    "SID Order",
    "SID Transition Count",
    "Destination Evolution",
    "Encapsulation",
    "Decapsulation",
    "Final Delivery",
)


def probes_of(events: list) -> dict:
    """Evidence events grouped by probe, each in observation order."""
    probes: dict[str, list] = {}
    for event in events:
        probes.setdefault(event["probe_id"], []).append(event)
    for chain in probes.values():
        chain.sort(key=lambda e: e["sequence"])
    return probes


def endpoints_of(chain: list) -> set:
    """The traffic endpoints, taken from the evidence itself.

    Read from the emission and delivery events rather than from the program
    definition, because the endpoints are an observed fact: the host that
    actually sent the probe is the one the capture recorded emitting it. Using
    the declared source instead would make the path comparison depend on the
    two agreeing, and a disagreement between them is a finding to report (see
    traffic_note) rather than a reason to fail every path check.
    """
    return {event["node"] for event in chain
            if event["event"] in ("emission", "delivery")}


def _observed_path(chain: list) -> list:
    """The router path: observed nodes with the traffic endpoints removed,
    matching the form the expected paths are expressed in."""
    endpoints = endpoints_of(chain)
    return [event["node"] for event in chain
            if event["node"] not in endpoints]


def _destination_evolution(chain: list, expectation: dict):
    """Whether the outer destination at every expected waypoint matched.

    The headend's incoming destination is the original, un-encapsulated
    address rather than a SID, so only its outgoing side is compared.
    """
    by_node = {event["node"]: event for event in chain}
    divergences = []
    for waypoint in expectation["waypoints"]:
        event = by_node.get(waypoint["node"])
        if event is None:
            divergences.append(f"{waypoint['node']}: never observed")
            continue
        sides = [("da_out", "after")] if waypoint["behavior"] == "H.Encaps" \
            else [("da_in", "before"), ("da_out", "after")]
        for expected_key, observed_key in sides:
            expected = waypoint.get(expected_key)
            if not expected:
                continue
            observed = event["observed"][observed_key].get("destination")
            if observed != expected:
                divergences.append(
                    f"{waypoint['node']}.{expected_key}: {observed} "
                    f"!= {expected}")
    return (not divergences), divergences


def verify_probe(chain: list, expectation: dict) -> dict:
    """Verify one execution of the program against the expectation."""
    events = [event["event"] for event in chain]

    observed_path = _observed_path(chain)
    path_ok = observed_path in expectation["acceptable_paths"]

    transitions = [event for event in chain
                   if event["event"] == "sid_transition"]
    observed_order = [event["observed"]["before"].get("active_sid")
                      for event in transitions]

    encapsulated_at = [event["node"] for event in chain
                       if event["event"] == "encapsulation"]
    decapsulated_at = [event["node"] for event in chain
                       if event["event"] == "decapsulation"]
    delivered_at = [event["node"] for event in chain
                    if event["event"] == "delivery"]

    evolution_ok, divergences = _destination_evolution(chain, expectation)

    return {
        "Forwarding Path": (path_ok, observed_path),
        "SID Order": (observed_order == expectation["sid_order"],
                      observed_order),
        "SID Transition Count": (
            len(transitions) == expectation["sid_transitions"],
            len(transitions)),
        "Destination Evolution": (evolution_ok, divergences),
        "Encapsulation": (expectation["headend"] in encapsulated_at,
                          encapsulated_at),
        "Decapsulation": (expectation["egress_node"] in decapsulated_at,
                          decapsulated_at),
        "Final Delivery": (
            expectation["destination_host"] in delivered_at, delivered_at),
        "_events": events,
    }


def _variants(results: list, prop: str) -> list:
    """Distinct observed values among the probes that did not verify."""
    counts = Counter(str(observed) for verified, observed in results
                     if not verified)
    return [{"observed": observed, "probes": count}
            for observed, count in counts.most_common()]


def _traffic_note(probes: dict, expectation: dict) -> str | None:
    """Report when the evidence was produced by different traffic endpoints
    than the program definition declares.

    This does not affect verification — the properties above concern the
    router path and the SRv6 operations, not which host sent the probe — but
    it means the evidence and the definition describe different executions,
    which a later phase should know rather than discover.
    """
    observed_sources = {chain[0]["node"] for chain in probes.values() if chain}
    declared = expectation.get("source_host")
    if not declared or observed_sources == {declared}:
        return None
    return (f"evidence was produced from source host(s) "
            f"{sorted(observed_sources)}, but the Phase 2 program definition "
            f"declares {declared!r}; the observed router path is verified "
            f"regardless, but the two describe different executions")


def verify_program(events: list, expectation: dict) -> dict:
    probes = probes_of(events)
    per_probe = {probe_id: verify_probe(chain, expectation)
                 for probe_id, chain in probes.items()}
    total = len(per_probe)

    properties = []
    for prop in PROPERTIES:
        results = [record[prop] for record in per_probe.values()]
        verified = sum(1 for ok, _ in results if ok)
        properties.append({
            "property": prop,
            "expected": _expected_for(prop, expectation),
            "verified_probes": verified,
            "total_probes": total,
            "verification_ratio": round(verified / total, 4) if total else None,
            "observed_variants": _variants(results, prop),
        })

    ratios = [p["verification_ratio"] for p in properties
              if p["verification_ratio"] is not None]
    return {
        "expectation": expectation,
        "total_probes": total,
        "traffic_note": _traffic_note(probes, expectation),
        "properties": properties,
        # Derived convenience field: the mean of the property ratios above.
        # Still a measurement, not a verdict.
        "overall_verification_ratio": (round(sum(ratios) / len(ratios), 4)
                                       if ratios else None),
        "probes": [{"probe_id": probe_id,
                    "verified": {prop: record[prop][0] for prop in PROPERTIES}}
                   for probe_id, record in sorted(per_probe.items())],
    }


def _expected_for(prop: str, expectation: dict):
    return {
        "Forwarding Path": expectation["acceptable_paths"],
        "SID Order": expectation["sid_order"],
        "SID Transition Count": expectation["sid_transitions"],
        "Destination Evolution": expectation["destination_evolution"],
        "Encapsulation": expectation["headend"],
        "Decapsulation": expectation["egress_node"],
        "Final Delivery": expectation["destination_host"],
    }[prop]
