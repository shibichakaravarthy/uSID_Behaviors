"""The Experiment 1 written result, in the order §15 prescribes.

The central interpretation, stated once and held throughout:

    Experiment 1 observes SRv6 network-program execution through five
    complementary operational evidence levels.

It is never reduced to "packet fields changed" — that is O_P alone.  Claims are
worded as evidence statements: a correlated transformation localized across a
node bracket, consistent with independently captured installed and forwarding
state, followed by a correlated subsequent observation.  No claim says the
routing table proves a behaviour executed, and no claim says five-level
coverage proves execution.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from srv6obs.experiments.exp1 import tables
from srv6obs.experiments.exp1.five_level import (
    EXERCISED, LEVELS, NOT_APPLICABLE, TRANSIT_AT_DECLARED_NODE,
)


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _level_totals(events: list[dict[str, Any]], level: str) -> tuple[int, int, int]:
    values = [row[f"q_{level}"] for row in events]
    applicable = [v for v in values if v != NOT_APPLICABLE]
    return sum(int(v) for v in applicable), len(applicable), len(values) - len(applicable)


def write(events: list[dict[str, Any]], *, experiment: str, runs: list[str],
          coverage: list[dict[str, Any]], signatures: list[dict[str, Any]],
          comparison: list[dict[str, Any]], checks: list[dict[str, Any]],
          identity_rows: list[dict[str, Any]], example: dict[str, Any] | None,
          figures: dict[str, str]) -> str:
    """The complete Experiment 1 narrative as Markdown."""
    policies = sorted({row["policy_id"] for row in events})
    representations = sorted({row["representation"] for row in events})
    packets = len({(row["run_key"], row["packet_id"]) for row in events})
    exercised = [row for row in events if row["event_class"] == EXERCISED]
    transit = [row for row in events if row["event_class"] == TRANSIT_AT_DECLARED_NODE]
    behaviours = Counter(row["behaviour"] for row in exercised)
    flc = [row["FLC"] for row in events if row["FLC"] != ""]

    out: list[str] = []
    add = out.append

    add(f"# Experiment 1 — five-level operational observation of SRv6 "
        f"network-program execution\n")
    add(f"**Experiment identity:** `{experiment}`, declared before transmission in "
        f"every admitted run.\n")

    # -- 1. objective ----------------------------------------------------
    add("## 1. Experiment objective\n")
    add("Experiment 1 observes how an SRv6 network program is executed, as that "
        "execution is externally visible in a controlled laboratory. The question is "
        "not whether packets arrive, and not whether a route is installed. It is: "
        "**for one identified packet at one identified node, what operational evidence "
        "of the declared instruction can be observed, and at which levels?**\n")
    add("The unit of analysis is one correlated execution event\n")
    add("```\nE_{i,k} = ( I_i, N_i, B_i, X_before, X_after, F_{i,k}, O_{i,k} )\n"
        "O_{i,k} = ( O_CP, O_N, O_DP, O_P, O_NW )\n```\n")
    add("Every valid declared execution event yields exactly one canonical row linking "
        "all five levels. These are five evidence *views* of the same packet execution "
        "event, not five independent analyses.\n")

    # -- 2. the model ----------------------------------------------------
    add("## 2. The five-level operational observation model\n")
    add(tables.markdown(tables.table_one(), tables.TABLE1_HEADINGS))
    add("\n**Table 1.** The five-level observation model: what each level asks, the "
        "evidence it is read from, and what it does and does not establish.\n")

    # -- 3. identity and correlation -------------------------------------
    add("## 3. Experimental packet identity and correlation\n")
    add("Each probe carries a 28-byte fingerprint in its ICMPv6 payload naming its "
        "PacketID — experiment, policy, representation, run number and sequence — and "
        "every PacketID is listed in an immutable manifest written **before** "
        "transmission. Identity is carried in the payload only; no IPv6, SRH or uSID "
        "field is used for it, so the correlation instrument is independent of the "
        "phenomenon under study.\n")
    add(f"The experiment identity is fixed in the run plan and frozen into `run.yaml` "
        f"before the laboratory is contacted, and the same value is stamped into every "
        f"probe payload, the traffic manifest, the capture manifest, every observation, "
        f"every execution event and every result row. The chain\n")
    add("```\nID_exp_run_plan = ID_exp_run = ID_exp_manifest = ID_exp_packet\n"
        "                = ID_exp_event = ID_exp_result\n```\n")
    add(f"is an automatic admission check: {len(identity_rows)} run(s) were checked and "
        f"{sum(1 for r in identity_rows if r['chain_consistent'])} passed. A run that "
        "does not declare this experiment before transmitting is refused, never "
        "relabelled.\n")

    # -- 4. event reconstruction ------------------------------------------
    add("## 4. Event reconstruction\n")
    add(f"| Quantity | Value |\n|---|---|\n"
        f"| Runs admitted | {len(runs)} |\n"
        f"| Logical programs | {', '.join(policies)} |\n"
        f"| Representations | {', '.join(representations)} |\n"
        f"| Distinct correlated packets | {packets} |\n"
        f"| Correlated events at declared instruction nodes | {len(events)} |\n"
        f"| — of which exercised the instruction | {len(exercised)} |\n"
        f"| — of which are transit crossings of a declared node | {len(transit)} |\n"
        f"| Instructions observed | "
        f"{', '.join(f'{b} ({n})' for b, n in behaviours.most_common())} |\n")
    add("\nA declared instruction node can be crossed twice by the same packet — once "
        "exercising the instruction and once as a plain transit hop, as happens where a "
        "policy hairpins through a service node. Both crossings are real correlated "
        "events and both are retained. Only the exercising crossing is evidence about "
        "the instruction, so the two are separated in every aggregate rather than "
        "averaged together; the transit crossings are reported in "
        "`17_transit_at_declared_nodes.csv`.\n")
    add("\nAn event exists only where one PacketID was observed on two wires of one "
        "node, in order. A declared instruction node the capture plan could not bracket "
        "produces no event, and is reported as such rather than as a negative result.\n")

    # -- 5-9. the five levels ---------------------------------------------
    titles = {
        "CP": ("5. O_CP — control-plane observation",
               "What programmed state was externally available at each node."),
        "N": ("6. O_N — node-level observation",
              "Where each transformation was localized."),
        "DP": ("7. O_DP — data-plane observation",
               "What forwarding context existed for each observed transition."),
        "P": ("8. O_P — packet-level observation",
              "What externally observable packet state changed."),
        "NW": ("9. O_NW — network-effect observation",
               "What happened next to the same correlated packet."),
    }
    for level in LEVELS:
        heading, lead = titles[level]
        satisfied, applicable, not_applicable = _level_totals(events, level)
        add(f"## {heading}\n")
        add(f"{lead}\n")
        add(f"Evidence available for {satisfied} of {applicable} applicable events "
            f"({_pct(satisfied / applicable if applicable else None)})"
            + (f"; {not_applicable} event(s) are not applicable at this level and are "
               f"excluded from the denominator rather than counted as failures.\n"
               if not_applicable else ".\n"))
        add(_level_commentary(level, events))

    # -- 10. execution signatures -----------------------------------------
    add("## 10. Behaviour execution signatures\n")
    add("For each instruction, the five levels are read together and the observable "
        "signature is stated. The signature is what the evidence shows; it is not a "
        "verdict on correctness.\n")
    add(tables.markdown(tables.table_two(signatures), tables.TABLE2_HEADINGS))
    add("\n**Table 2.** Five-level result per behaviour, representation and node. "
        "FLC is Five-Level Evidence Completeness — the fraction of *applicable* "
        "observation levels for which the required evidence was obtained. It is not "
        "an execution probability, a correctness score, a confidence, or a PASS/FAIL.\n")

    # -- 11. classic vs usid ----------------------------------------------
    add("## 11. Classic versus uSID\n")
    if comparison:
        add(tables.markdown(tables.table_three(comparison), tables.TABLE3_HEADINGS))
        add("\n**Table 3.** The two encodings compared inside the five-level framework. "
            "The comparison is about how the network program is represented and "
            "advanced in the packet, not about header size.\n")
    else:
        add("_No paired comparison is available in the admitted corpus._\n")

    # -- 12. self-validation ----------------------------------------------
    add("## 12. Self-validation\n")
    failed = [c for c in checks if c["result"] == "FAIL"]
    add(f"{len(checks)} checks were applied across the five levels and the identity "
        f"chain; {len(checks) - len(failed)} passed.\n")
    add(tables.markdown([{
        "observation_level": c["observation_level"], "check": c["check"],
        "eligible": c["eligible"], "satisfied": c["satisfied"],
        "coverage": c["coverage"], "result": c["result"],
        "required": c["required_for_final_claim"],
    } for c in checks]))

    # -- 13. limitations ---------------------------------------------------
    add("\n## 13. Limitations\n")
    add(_limitations(events))

    # -- figures ------------------------------------------------------------
    add("\n## Figures\n")
    for name, caption in figures.items():
        add(f"- `{name}` — {caption}\n")

    # -- the central claim --------------------------------------------------
    add("\n## Interpretation\n")
    if example:
        add(f"For the measured event `{example['event_key']}` "
            f"({example['behaviour']} at {example['node']}, "
            f"{example['representation']}): the correlated packet transformation was "
            f"localized across the node's ingress/egress bracket "
            f"(`{example['ingress_interface']}` → `{example['node']}` → "
            f"`{example['egress_interface']}`), was consistent with independently "
            f"captured installed and forwarding state "
            f"(`{example['cp_installed_action']}`, next hop "
            f"`{example['cp_next_hop'] or 'not exposed'}`), and was followed by a "
            f"correlated subsequent network observation at "
            f"`{example['nw_next_node'] or 'no in-domain successor'}`.\n")
    add(f"Across the corpus, mean five-level evidence completeness is "
        f"{sum(flc) / len(flc):.3f} over {len(flc)} events.\n" if flc else "")
    add("Experiment 1 observes SRv6 network-program execution through five "
        "complementary operational evidence levels. The five-level model supports an "
        "evidence-based execution interpretation; it does not, by itself, prove "
        "execution, and no level is read as proof of another. Packet transformation is "
        "O_P alone — one of five.\n")
    return "\n".join(out)


def _level_commentary(level: str, events: list[dict[str, Any]]) -> str:
    if level == "CP":
        matched = sum(bool(row["cp_entry_matched"]) for row in events)
        actions = Counter(row["cp_installed_action"] for row in events
                          if row["cp_installed_action"])
        return (f"A matching installed entry was found for {matched} of {len(events)} "
                f"events; the actions read from archived state were "
                f"{', '.join(f'`{a}` ({n})' for a, n in actions.most_common())}. "
                "This is operational context: it records the forwarding decision a "
                "packet of this shape would match at the node. It is never read as "
                "evidence that the observed packet executed anything.\n")
    if level == "N":
        bases = Counter(row["node_bracket_basis"] for row in events)
        return (f"Every event names two capture files, two frame numbers and two frame "
                f"SHA-256 values, joined by one PacketID and ordered in time. Bracket "
                f"bases: {', '.join(f'`{b}` ({n})' for b, n in bases.most_common())}. "
                "The bracket establishes that the externally visible transformation "
                "occurred at this node and no other.\n")
    if level == "DP":
        kinds = Counter(row["dp_evidence_type"] for row in events)
        return (f"Evidence types: "
                f"{', '.join(f'`{k}` ({n})' for k, n in kinds.most_common())}. "
                "No per-packet forwarding counter exists in this laboratory, so "
                "`dp_packet_specific_counter_available` is `false` on every row and no "
                "counter is fabricated. Forwarding context corroborates the event; it "
                "is not packet-specific proof.\n")
    if level == "P":
        comparable = [row for row in events if row["p_layer_comparable"]]
        boundary = len(events) - len(comparable)
        ptd = [row["PTD"] for row in events if isinstance(row["PTD"], float)]
        return (f"{len(comparable)} event(s) compare two states of the same header "
                f"layer; {boundary} cross an encapsulation boundary, where the two "
                "headers are different headers and no field is compared — such an event "
                "has no PTD rather than a PTD of 0. Mean PTD over the "
                f"{len(ptd)} event(s) where it is defined: "
                f"{sum(ptd) / len(ptd):.3f}.\n" if ptd else
                f"{len(comparable)} comparable event(s); {boundary} header-boundary "
                "event(s) with no defined PTD.\n")
    classes = Counter(row["nw_network_effect_class"] for row in events)
    return (f"Effect classes: "
            f"{', '.join(f'`{c}` ({n})' for c, n in classes.most_common())}. Each is "
            "derived from an actual later observation of the same PacketID, at a "
            "different node, strictly after the frame that closed the event's bracket. "
            "No effect is inferred from the event's own transition label.\n")


def _limitations(events: list[dict[str, Any]]) -> str:
    terminal = sum(1 for row in events if row["q_NW"] == NOT_APPLICABLE)
    return (
        "1. **O_CP and O_DP are state, not per-packet evidence.** Both are read from "
        "archived command output. They describe what was programmed and what a packet "
        "of the observed shape would match. Neither can attribute an action to an "
        "individual packet, and neither is presented as doing so.\n"
        "2. **No per-packet forwarding counter exists.** The laboratory exposes no "
        "counter that increments for one identified packet at one SID, so O_DP remains "
        "corroboration rather than proof.\n"
        f"3. **Terminal steps have no in-domain successor.** {terminal} event(s) sit at "
        "the last declared instruction of their program, beyond which the capture plan "
        "has no observation point. Their O_NW is recorded as not applicable, not as "
        "missing evidence, and is excluded from the FLC denominator.\n"
        "4. **Observation is external only.** Nothing inside a node is instrumented. "
        "An action that leaves no externally visible trace on the wire and no trace in "
        "archived state would not be observed at any of the five levels.\n"
        "5. **FLC measures evidence, not truth.** A high FLC says the intended evidence "
        "was obtained. It does not say the instruction was correct, and it is not a "
        "probability that it executed.\n"
        "6. **Timestamps are a shared container-host clock.** They order observations "
        "and are supporting evidence only; packet identity always comes from the "
        "payload fingerprint, never from timing.\n"
    )
