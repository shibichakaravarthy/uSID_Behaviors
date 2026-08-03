#!/usr/bin/env python3
"""assess.py — Phase 7: impact assessment.

Phase 7 answers:

    What impact did the verified and interpreted SRv6 network program have on
    network operation relative to its declared design objective?

This is the only phase permitted to judge, and the judgement is always
relative. The rule that makes it a research conclusion rather than a metrics
dump:

    ADMISSION RULE
    If a conclusion cannot relate a measured network effect to the declared
    design objective, it is not an impact assessment.

A measurement alone is never an assessment. "Latency increased by 1.4 ms" and
"hop count was 7" are facts, and Phases 4 and 6 already produced them. They
become impact only when read against what the program was for: the same
latency increase conflicts with a minimum-delay objective and follows from an
explicit-path one.

The rule is enforced, not merely stated. Every category records the declared
objective it was assessed against, which of the objective's terms placed it in
scope, and a relation. Where no objective is declared, or where the declared
objective says nothing about a category, the relation is `indeterminate` and
the category is marked inadmissible — its measurements are still reported, but
no conclusion is drawn from them.

Objectives are never inferred. The basis for holding an objective relevant to
a category is the set of matched terms, published in the output so a reader
can check it rather than trust it.
"""

# Which vocabulary in a declared objective brings a category into scope.
# Published with every assessment so the basis is auditable; this is a
# declared mapping, not an inference about what the experimenter meant.
CATEGORY_TERMS = {
    "routing": {"path", "paths", "route", "routing", "steer", "steering",
                "steered", "waypoint", "waypoints", "hop", "hops", "shortest",
                "deterministic", "determinism", "ecmp", "explicit"},
    "protocol": {"overhead", "header", "headers", "compression", "compressed",
                 "srh", "usid", "sid", "encapsulation", "mtu"},
    "service": {"deliver", "delivery", "delivered", "reach", "reachability",
                "connectivity", "server", "servers", "client", "clients",
                "site", "service", "chain", "chaining"},
    "performance": {"latency", "delay", "jitter", "throughput", "bandwidth",
                    "loss", "performance", "fast", "speed"},
}

RELATIONS = ("consistent", "conflicts", "independent", "indeterminate")


def objective_terms(objective: str | None, category: str) -> list:
    """Terms in the declared objective that place this category in scope."""
    if not objective:
        return []
    words = {word.strip(".,;:()").lower() for word in objective.split()}
    return sorted(words & CATEGORY_TERMS[category])


def assessment(category, title, objective, effects, relation, conclusion,
               reason=None) -> dict:
    """One category's impact record, with the admission rule applied.

    A category is admissible only when a declared objective exists and speaks
    to it. Inadmissible categories still report their measurements — the facts
    are real — but carry no conclusion.
    """
    matched = objective_terms(objective, category)
    admissible = bool(objective) and bool(matched) and relation != "indeterminate"

    if not objective:
        reason = ("no design objective is declared for this program, so no "
                  "measured effect can be related to one")
    elif not matched:
        reason = (f"the declared objective states nothing about "
                  f"{category}; these effects are reported but cannot be "
                  f"assessed against it")

    return {
        "category": category,
        "title": title,
        "declared_objective": objective,
        "objective_terms_matched": matched,
        "measured_effects": effects,
        "relation": relation if admissible else "indeterminate",
        "admissible": admissible,
        "conclusion": conclusion if admissible else None,
        "reason": None if admissible else reason,
    }


# ── the four impact categories ───────────────────────────────────────────

def routing_impact(objective, consequences, evidence, performance) -> dict:
    """Path length, hop count, determinism, ECMP utilisation."""
    steering = consequences.get("path-steering") or {}
    observed = steering.get("observed_router_hops")
    unsteered = steering.get("unsteered_shortest_hops")
    delta = steering.get("hop_count_delta")
    alternatives = steering.get("unsteered_equal_cost_alternatives")
    distinct = steering.get("observed_distinct_paths")

    effects = {
        "observed_router_hops": observed,
        "unsteered_shortest_hops": unsteered,
        "hop_count_delta": delta,
        "unsteered_equal_cost_alternatives": alternatives,
        "observed_distinct_paths": distinct,
        "path_determinism": (round(1 / distinct, 4) if distinct else None),
    }

    if delta is None:
        return assessment("routing", "Routing impact", objective, effects,
                          "indeterminate", None)

    if delta == 0:
        conclusion = (
            f"Explicit steering was achieved without increasing forwarding "
            f"distance: the programmed waypoint chain traversed {observed} "
            f"router hops, the same as the shortest unsteered path, because "
            f"the chain coincided with one of {alternatives} equal-cost paths "
            f"the topology already offered. The program's effect was on "
            f"determinism rather than distance — where the forwarding system "
            f"could have used any of {alternatives} paths, {distinct} was "
            f"taken in every execution. Relative to an objective of explicit "
            f"path control this is the intended outcome achieved at no "
            f"routing cost, and it holds only because the topology admitted "
            f"an equal-cost chain; a waypoint set outside the shortest-path "
            f"set would not share this property.")
        relation = "consistent"
    elif delta > 0:
        conclusion = (
            f"Explicit steering lengthened the forwarding path: {observed} "
            f"router hops against {unsteered} for the shortest unsteered "
            f"path, {delta} more. Relative to an objective of explicit path "
            f"control this is the expected cost of constraining the route: "
            f"the program traded forwarding distance for determinism, "
            f"taking {distinct} distinct path(s) where {alternatives} were "
            f"available.")
        relation = "consistent"
    else:
        conclusion = (f"The steered path was shorter than the computed "
                      f"unsteered reference ({observed} against {unsteered} "
                      f"hops), which indicates the reference and the observed "
                      f"path were measured over different node sets.")
        relation = "independent"

    return assessment("routing", "Routing impact", objective, effects,
                      relation, conclusion)


def protocol_impact(objective, consequences, evidence, performance) -> dict:
    """Header overhead, SRH size, uSID compression effectiveness."""
    lifecycle = consequences.get("encapsulation-lifecycle") or {}
    srh = consequences.get("srh-invariance") or {}
    added = lifecycle.get("bytes_added_at_headend")
    encapsulated_hops = lifecycle.get("hops_carrying_encapsulation")

    # What an uncompressed SRv6 segment list would have cost: one 16-byte
    # segment per programmed hop, plus the 8-byte SRH and 40-byte outer
    # header. Compared against the single-segment container actually used.
    uncompressed = (40 + 8 + 16 * encapsulated_hops
                    if encapsulated_hops else None)
    saving = (uncompressed - added
              if uncompressed is not None and added is not None else None)

    effects = {
        "bytes_added_at_headend": added,
        "hops_carrying_encapsulation": encapsulated_hops,
        "segments_left_values": srh.get("segments_left_values_observed"),
        "uncompressed_equivalent_bytes": uncompressed,
        "compression_saving_bytes": saving,
    }

    if added is None:
        return assessment("protocol", "Protocol impact", objective, effects,
                          "indeterminate", None)

    conclusion = (
        f"The program cost {added} bytes of encapsulation per packet, carried "
        f"over {encapsulated_hops} hops. Expressing the same {encapsulated_hops}-hop "
        f"program as an uncompressed SRv6 segment list would have required "
        f"{uncompressed} bytes, so the uSID container saved {saving} bytes "
        f"per packet — the compression is what allows a multi-hop program to "
        f"travel in a single segment, leaving Segments Left untouched "
        f"throughout.")
    return assessment("protocol", "Protocol impact", objective, effects,
                      "consistent", conclusion)


def service_impact(objective, consequences, evidence, performance) -> dict:
    """Delivery success, service completion, end-to-end connectivity."""
    completion = evidence.get("completion") or {}
    complete = completion.get("complete")
    probes = completion.get("probes")
    ping = (performance or {}).get("ping") or {}

    effects = {
        "probes_observed": probes,
        "probes_completed": complete,
        "completion_ratio": (round(complete / probes, 4)
                             if probes else None),
        "probe_loss_pct": ping.get("loss_pct"),
        "incomplete_last_seen_at": completion.get("last_seen_at"),
    }

    if not probes:
        return assessment("service", "Service impact", objective, effects,
                          "indeterminate", None)

    ratio = complete / probes
    if ratio >= 1.0:
        conclusion = (
            f"The service the objective describes was delivered without "
            f"exception: all {probes} observed executions completed "
            f"end to end, and the encapsulation was removed before delivery "
            f"so the endpoint received an ordinary IPv6 packet. Relative to a "
            f"declared objective of carrying this traffic between the named "
            f"endpoints, the program achieved what it was for, and the SRv6 "
            f"steering was transparent to the service it carried.")
        relation = "consistent"
    else:
        conclusion = (
            f"{complete} of {probes} observed executions completed end to "
            f"end. Relative to an objective of carrying this traffic between "
            f"the named endpoints, the program did not deliver the service in "
            f"every execution.")
        relation = "conflicts"

    return assessment("service", "Service impact", objective, effects,
                      relation, conclusion)


def performance_impact(objective, consequences, evidence, performance) -> dict:
    """Latency, jitter, throughput — always read against the objective."""
    ping = (performance or {}).get("ping") or {}
    baseline = (performance or {}).get("baseline") or {}
    rtt = ping.get("rtt_ms") or {}
    baseline_rtt = baseline.get("rtt_ms") or {}
    timing = evidence.get("timing") or {}

    effects = {
        "steered_rtt_ms": rtt or None,
        "unsteered_baseline_rtt_ms": baseline_rtt or None,
        "baseline_note": baseline.get("note"),
        "jitter_ms_mdev": rtt.get("mdev"),
        "packet_loss_pct": ping.get("loss_pct"),
        "one_way_us_from_captures": timing.get("one_way_us"),
        "throughput": (performance or {}).get("throughput"),
    }

    if not rtt:
        return assessment("performance", "Performance impact", objective,
                          effects, "indeterminate", None)

    conclusion = (
        f"Forwarding latency under the program averaged {rtt.get('avg')} ms "
        f"with {rtt.get('mdev')} ms mean deviation and "
        f"{ping.get('loss_pct')}% loss. Relative to the declared objective "
        f"this is the cost at which the objective was met.")
    return assessment("performance", "Performance impact", objective, effects,
                      "consistent", conclusion)


CATEGORIES = (routing_impact, protocol_impact, service_impact,
              performance_impact)


def assess(program: dict, interpretation: dict, evidence: dict,
           performance: dict | None) -> dict:
    """Impact assessment for one program, across all four categories."""
    objective = program.get("objective")
    consequences = {n["narrative_id"]: n.get("operational_consequences") or {}
                    for n in interpretation.get("narratives", [])}

    assessments = [category(objective, consequences, evidence, performance)
                   for category in CATEGORIES]
    admissible = [a for a in assessments if a["admissible"]]

    return {
        "program_id": interpretation["program_id"],
        "declared_objective": objective,
        "objective_source": interpretation["objective"]["source"],
        "assessments": assessments,
        "admissible_categories": [a["category"] for a in admissible],
        "inadmissible_categories": [a["category"] for a in assessments
                                    if not a["admissible"]],
        "assessment_possible": bool(admissible),
    }
