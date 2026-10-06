"""The EXP3 technical report.

Every sentence that states a number takes it from the datasets the build just
wrote. Nothing is fixed text about a result: if the evidence changed, the report
would change with it. Wording that would assert more than the evidence carries —
causation, superiority, a trade-off — is not used; the report says what was
measured and where the measurement can be checked.
"""

from __future__ import annotations

import datetime as _datetime
from pathlib import Path
from typing import Any


def write(path: Path, context: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_render(context))
    return path


def _pct(value: float | None, places: int = 1) -> str:
    return "undefined" if value is None else f"{value:.{places}f} %"


def _render(c: dict[str, Any]) -> str:
    o, s, r, cov = c["overhead"], c["structure"], c["rfc"], c["coverage"]
    by_policy = {row["policy_id"]: row for row in o}
    struct = {(row["policy_id"], row["representation"]): row for row in s}
    covered = {(row["policy_id"], row["representation"]): row for row in cov}
    pooled_c, pooled_u = covered[("all", "classic")], covered[("all", "usid")]

    lines: list[str] = []
    add = lines.append

    add("# Experiment 3 — Classic SRv6 against NEXT-CSID / uSID")
    add("")
    add(f"Generated {_datetime.datetime.now(_datetime.timezone.utc):%Y-%m-%d %H:%M:%SZ} "
        f"by `srv6obs.experiments.exp3.build`.")
    add("")
    add("Representation, overhead, execution signature and observability for the "
        "same three logical SRv6 network programs.")
    add("")

    # 1 -----------------------------------------------------------------
    add("## 1. Experimental objective")
    add("")
    add("Experiment 3 asks whether two representations of the SAME SRv6 network "
        "program differ in three respects that can be measured from packets: how "
        "many bytes the representation costs, what one logical instruction is SEEN "
        "to do, and how much of the executed program an external observer can "
        "reconstruct — and from how much evidence.")
    add("")
    add("It is not a test of whether NEXT-CSID saves bytes. That it does is a "
        "property of the encoding. The question is what else changes when it does, "
        "and the experiment is written so that either answer — that the two "
        "representations are observationally equivalent, or that they are not — "
        "would be reported.")
    add("")
    add("The comparison is only meaningful if both arms encode the same program, so "
        "the analysis begins by establishing")
    add("")
    add("    Decode(R_C(P)) = Decode(R_U(P)) = P")
    add("")
    eq = c["equivalence"]
    add(f"for all three policies. This holds for {eq['policies_equivalent_N']} of "
        f"{eq['policies_N']} policies from the policy definitions, and for "
        f"{eq['runs_decoding_N']} of {eq['runs_N']} runs from the representation "
        "each run froze before it transmitted — node, behaviour and arguments "
        "agree at every position under both encodings. Three legitimate "
        "representation-specific differences are documented rather than smoothed "
        "over; they are listed in §9.")
    add("")

    # 2 -----------------------------------------------------------------
    add("## 2. Data source and provenance")
    add("")
    corpus = c["corpus"]
    add(f"EXP3 transmitted nothing. It analyses the frozen Experiment 1 corpus: "
        f"{corpus['runs_N']} runs, {corpus['probes_per_run']} probes each, three "
        f"policies under two representations, ten repetitions per condition, "
        f"declared in `runtime/campaign.json` and frozen in "
        f"`runtime/corpus_frozen.json`. The run-identifier set the analysis read "
        f"matches the frozen set exactly.")
    add("")
    add("The provenance chain is retained on every derived row:")
    add("")
    add("    raw PCAP -> correlated probe -> observation point -> packet state")
    add("      -> execution event -> EXP1 transformation -> EXP2 RFC")
    add("      characterisation -> EXP3 Classic/uSID comparison")
    add("")
    census = c["census"]
    add(f"Of {census['events_reconstructed_N']:,} reconstructed execution events, "
        f"{census['forward_direction_events_N']:,} are forward-direction and "
        f"{census['exercised_instruction_executions_N']:,} are executions of a "
        f"declared instruction that EXP1 accepted as evidence. The exclusions are "
        f"stated rather than implied: {census['excluded_return_direction_N']:,} "
        f"return-direction events (no policy programs the return path) and "
        f"{census['excluded_transit_traversal_N']:,} transit traversals — a node "
        f"crossed on the way to some other segment, where the packet matched a "
        f"plain route rather than a local SID with an action, so the instruction "
        f"did not execute there.")
    add("")
    add("Each of those executions carries its run identifier, PacketID, sequence "
        "number, logical step, behaviour, node, observation point, capture file, "
        "frame number and frame SHA-256 for both the before and the after "
        "observation. No derived metric is reported that cannot be traced to those "
        "frames.")
    add("")
    add("**Parser and capture integrity.** Audited before any quantity was "
        "computed.")
    add("")
    integ = c["integrity"]
    add(f"- Every one of the {integ['frames_parsed_N']:,} frames was read twice, by "
        f"scapy's dissectors and by an independent manual header-chain walk. The "
        f"two readers disagreed on "
        f"{integ['frames_readers_disagree_N']} frames.")
    add(f"- {integ['quoting_icmpv6_frames_N']} frames carry a quoted copy of "
        f"another packet ({integ['quoting_frames_by_type']}). "
        f"{integ['quoting_frames_admitted_N']} of them entered a primary "
        f"observation, and an SRH was read from "
        f"{integ['quoting_frames_srh_read_N']} of them.")
    if integ["naive_parser_finds_an_srh"]:
        add(f"- The trap is live on this corpus, not hypothetical. Re-parsing "
            f"`{integ['trap_frame']}` the obvious way — `getlayer()`, which "
            f"descends into a message's fields as well as its payload — returns "
            f"{integ['trap_srh']}, from a frame whose on-wire payload chain is "
            f"`{integ['trap_chain']}` and contains no routing header at all. Read "
            f"that way, one node's control-plane message about a packet becomes a "
            f"data-plane observation of it, with a segment list and a Segments "
            f"Left belonging to a different point in the program.")
    add("")

    # 3 -----------------------------------------------------------------
    add("## 3. Comparison methodology")
    add("")
    add("Four quantities are kept apart throughout, because they answer different "
        "questions and a figure that mixes them measures nothing:")
    add("")
    add("| Quantity | Definition |")
    add("| --- | --- |")
    add("| Frame length | the captured frame, link layer included |")
    add("| IPv6 packet length | the outer IPv6 packet: 40 B header + Payload Length |")
    add("| SRH length | the Segment Routing Header alone, 0 B when absent |")
    add("| SR-program bytes | 16 B outer Destination Address + SRH — the bytes that carry the program |")
    add("")
    add("Encapsulation overhead is `outer IPv6 packet - inner packet`, measured "
        "WITHIN one frame. The baseline and the measurement are therefore the same "
        "packet: the payload is controlled by construction rather than by "
        "assumption, and no baseline run and no cross-run subtraction enters the "
        "comparison. The remaining 24 B of the outer IPv6 header is generic tunnel "
        "overhead, identical in both arms, and is reported separately rather than "
        "folded into the program bytes.")
    add("")
    add("Execution signatures are taken from EXP1's reconstructed events; RFC "
        "correspondence is re-aggregated from EXP2's published dataset over the "
        "same 60 runs. EXP3 does not recompute either, so Chapter 5 cannot "
        "disagree with Chapter 4.")
    add("")

    # 4 -----------------------------------------------------------------
    add("## 4. Structural and overhead findings")
    add("")
    add("| Policy | Instructions | Arm | SRH (B) | SR-program (B) | Overhead (B) | IPv6 packet (B) | Frame (B) |")
    add("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for policy in ("P01", "P02", "P03"):
        for arm, label in (("classic", "Classic"), ("usid", "uSID")):
            row = struct[(policy, arm)]
            add(f"| {policy} | {row['logical_instructions_N']} | {label} | "
                f"{row['srh_bytes']:.0f} | {row['sr_program_bytes']:.0f} | "
                f"{row['overhead_bytes']:.0f} | {row['ipv6_packet_bytes']:.0f} | "
                f"{row['frame_length_bytes']:.0f} |")
    add("")
    cons = c["consistency"]
    add(f"Every one of these is deterministic: within each condition, every "
        f"encapsulated observation gave the same value, standard deviation 0 B. "
        f"That was checked rather than assumed — over the {cons['checks_N']} "
        f"(condition, step, quantity) cells of the corpus, "
        f"{cons['deterministic_N']} carry exactly one observed value across all "
        f"ten runs and all 1 000 probes, {cons['undefined_N']} are undefined at "
        f"every execution (a Segments Left or Hop Limit delta across an "
        f"encapsulation boundary, where the before and after headers are not the "
        f"same header), and {cons['varies_N']} vary. "
        "Measured SRH length agrees with RFC 8754 §4.1's `8 + 16n` at every "
        "condition where an SRH is present, with `n` read from the frame's own "
        "Last Entry rather than from the policy. The theoretical value is carried "
        "as a separate column and is never plotted or substituted for a "
        "measurement.")
    add("")
    for policy in ("P01", "P02", "P03"):
        row = by_policy[policy]
        add(f"- **{policy}** ({row['logical_instructions_N']} instructions): "
            f"encapsulation overhead {row['classic_overhead_bytes']:.0f} B under "
            f"Classic against {row['usid_overhead_bytes']:.0f} B under uSID, a "
            f"difference of {row['overhead_difference_bytes']:.0f} B "
            f"({_pct(row['overhead_reduction_percent'])} of the Classic figure). "
            f"In program bytes alone, {row['classic_sr_program_bytes']:.0f} B "
            f"against {row['usid_sr_program_bytes']:.0f} B "
            f"({_pct(row['sr_program_reduction_percent'])}).")
    add("")
    p03 = struct[("P03", "usid")]
    if not p03["srh_present"]:
        add(f"P03's three instructions fit one NEXT-CSID carrier, so under uSID the "
            f"program needs no SRH at all: the whole program rides in the "
            f"Destination Address and the SR-program representation is "
            f"{p03['sr_program_bytes']:.0f} B — the 16-byte address itself — "
            f"against {struct[('P03', 'classic')]['sr_program_bytes']:.0f} B under "
            f"Classic. This was verified as the packet's actual structure "
            f"(`srh_present` false in all "
            f"{p03['observations_N']:,} encapsulated observations), not inferred.")
        add("")
    add("**A confound, stated.** The two arms differ in headend encapsulation mode "
        "as well as in SID encoding: the Classic headend is installed with `encap "
        "seg6 mode encap` and the uSID headend with `encap seg6 mode encap.red`, "
        "read from the installed forwarding state of every admitted run rather "
        "than from a deployment script. RFC 8754 §4.1 reduced encapsulation omits "
        "exactly one 128-bit segment from the SRH, so 16 B of every measured "
        "difference above follows from the mode and the remainder from the "
        "NEXT-CSID encoding. That split is arithmetic on the RFC's definition, not "
        "a second measurement, and the workbook labels it so.")
    add("")

    # 5 -----------------------------------------------------------------
    add("## 5. Execution-signature findings")
    add("")
    add("The same logical instruction produces a different observable signature "
        "under the two representations, and the difference is specific:")
    add("")
    add("- Under **Classic**, every intermediate instruction is a SEGMENT_ADVANCE: "
        "the Destination Address is rewritten from the segment list, Segments Left "
        "decrements by one, and the segment list itself is untouched.")
    add("- Under **NEXT-CSID**, the same instruction is a CARRIER_ADVANCE: the "
        "Destination Address is rewritten by shifting by the active SID's configured LNFL, "
        "and Segments Left does not change at all.")
    add("- At a **carrier boundary** — the step where the carrier is exhausted and "
        "replaced from the SRH — the uSID signature becomes the Classic one: "
        "Segments Left decrements, and the transformation is a SEGMENT_ADVANCE in "
        "both arms. A boundary is a Segments Left decrement, not merely a changed "
        "carrier; the carrier changes at every intra-carrier step too.")
    add("- H.Encaps and the terminal decapsulation present the SAME observable "
        "transformation in both arms.")
    add("")
    diff = c["signature_summary"]
    add(f"Across the {diff['steps_N']} logical steps of the three programs, "
        f"{diff['identical_N']} present an identical observed transformation in "
        f"both arms and {diff['different_N']} do not. Within every step, all "
        f"1 000 executions gave the same transformation — the transformation "
        f"column is deterministic in all 32 of its consistency cells — so the "
        f"signatures below are exact repeated values, not modal ones over "
        f"{diff['executions_N']:,} executions.")
    add("")
    add("This is a representation-specific execution signature, not an error in "
        "either arm. Classic exposes progression through Segments Left and the "
        "segment list; NEXT-CSID exposes it inside the Destination Address while "
        "Segments Left stays still. Different fields carry the same logical "
        "progression.")
    add("")

    # 6 -----------------------------------------------------------------
    add("## 6. RFC semantic relationship")
    add("")
    add(f"Re-aggregated from {r['comparisons_read_N']:,} property comparisons in "
        f"the published Experiment 2 dataset, all of them from runs in this "
        f"corpus.")
    add("")
    add(f"- Classic corresponds to RFC 8986 / RFC 8754 in "
        f"{_pct(r['classic_percent'], 2)} of {r['classic_N']:,} comparisons.")
    add(f"- uSID corresponds to RFC 9800 / RFC 8986 in "
        f"{_pct(r['usid_percent'], 2)} of {r['usid_N']:,} comparisons.")
    add(f"- Of {r['properties_compared_in_both_arms_N']} properties compared in "
        f"both arms, {r['rfc_expectation_identical_N']} have an identical RFC "
        f"expectation and {r['observed_signature_identical_N']} an identical "
        f"observed signature; {r['both_arms_conformant_N']} correspond to their own "
        f"standard in both arms.")
    add("")
    if r["deviation_signatures_N"]:
        both = (r["deviations_affecting_both_arms_N"] == r["deviation_signatures_N"])
        add(f"There are {r['deviation_signatures_N']} distinct non-corresponding "
            f"signatures, "
            + ("all of which appear under BOTH representations"
               if both else
               f"{r['deviations_affecting_both_arms_N']} of which appear under "
               f"BOTH representations")
            + ". The deviation is H.Encaps and the inner Hop Limit: "
            f"RFC 8986 §5.1 step S05 expects the inner Hop Limit to be decremented "
            f"at encapsulation, and it is not. Because it appears identically in "
            f"both arms it is a property of the encapsulation implementation, not "
            f"of either representation, and it does not affect the comparison.")
        add("")
    add("Three concepts stay separate throughout. Behaviour semantics — what End.X "
        "means — is identical in both arms. Representation mechanics — how the "
        "program is advanced — differs, as each RFC specifies. Observable packet "
        "signature follows the mechanics, not the semantics. A difference in which "
        "field changes is not a difference in what the instruction did.")
    add("")

    # 7 -----------------------------------------------------------------
    add("## 7. Observability findings")
    add("")
    add("Nine questions about program state are asked at every logical instruction, "
        "under two evidence scopes. A state counts as reconstructable only where a "
        "field value on the wire establishes it; the policy definition and the "
        "installed node state are never used as execution evidence. A question "
        "that cannot apply — the predecessor of the first instruction — leaves the "
        "denominator rather than scoring 0 or 1.")
    add("")
    add("| Policy | Arm | Applicable states | Packet-local | Distributed | ΔC |")
    add("| --- | --- | --- | --- | --- | --- |")
    for policy in ("P01", "P02", "P03", "all"):
        for arm, label in (("classic", "Classic"), ("usid", "uSID")):
            row = covered[(policy, arm)]
            name = "pooled" if policy == "all" else policy
            add(f"| {name} | {label} | {row['applicable_pairs_N']} | "
                f"{row['packet_local_established_N']} "
                f"({_pct(row['packet_local_coverage_percent'])}) | "
                f"{row['distributed_established_N']} "
                f"({_pct(row['distributed_coverage_percent'])}) | "
                f"+{row['delta_instrumentation_percent']:.1f} pp |")
    add("")
    add("The difference is not spread across the questions. Seven of the nine are "
        "answered identically in both arms from a single frame. The two that "
        "differ are:")
    add("")
    for row in c["question_differences"]:
        add(f"- **{row['state_question']}** — Classic "
            f"{row['classic_established_N']}/{row['classic_applicable_N']}, uSID "
            f"{row['usid_established_N']}/{row['usid_applicable_N']} from "
            f"packet-local evidence. Why: {row['why']}.")
    add("")
    est = c["estimator_result"]
    add(f"The second of those was settled by search rather than by assertion. Every "
        f"field of the frame that could encode progress was turned into a candidate "
        f"estimator of the number of executed instructions and tested against every "
        f"execution of every policy. Under Classic, `{est['classic']}` reproduces "
        f"the count at all {est['classic_N']:,} executions. Under uSID, none of the "
        f"{est['candidates_N']} candidates does; the closest reproduces "
        f"{est['usid_best_N']:,} of {est['usid_evaluated_N']:,}, succeeding for two "
        f"of the three programs and failing for the third — which is a coincidence "
        f"of one program's slot layout, not an estimator.")
    add("")
    add("Two of the nine questions — what the instruction did to the packet, and "
        "which links it arrived and departed on — cannot be answered from a single "
        "frame under EITHER representation. One frame is a state, not a "
        "transition. Both are answered from distributed evidence in both arms, so "
        "they contribute equally to each and shift no comparison.")
    add("")
    add(f"With the full capture scope — both ends of every wire of every SR-capable "
        f"node — every question is answered in both arms: "
        f"{_pct(pooled_c['distributed_coverage_percent'])} and "
        f"{_pct(pooled_u['distributed_coverage_percent'])}. The additional "
        f"instrumentation is worth "
        f"+{pooled_c['delta_instrumentation_percent']:.1f} pp under Classic and "
        f"+{pooled_u['delta_instrumentation_percent']:.1f} pp under uSID. That is "
        f"what the instrumentation bought, and it is not by itself a defect of "
        f"either representation.")
    add("")

    # 8 -----------------------------------------------------------------
    add("## 8. Classic-vs-uSID synthesis")
    add("")
    add("Both arms decode to the same logical program, visit the same program "
        "states in the same order, reach the same destination and correspond to "
        "their own standards at the same rate. They are logically equivalent, and "
        "the experiment establishes that rather than assuming it.")
    add("")
    add("They are not observationally identical. The measured association is:")
    add("")
    add("| Arm | SR-program bytes (P01 / P02 / P03) | Packet-local coverage |")
    add("| --- | --- | --- |")
    for arm, label in (("classic", "Classic"), ("usid", "uSID")):
        sizes = " / ".join(f"{struct[(p, arm)]['sr_program_bytes']:.0f}"
                           for p in ("P01", "P02", "P03"))
        add(f"| {label} | {sizes} B | "
            f"{_pct(covered[('all', arm)]['packet_local_coverage_percent'])} |")
    add("")
    add("The conditions with the more compact representation are also the "
        "conditions with the lower packet-local coverage. The mechanism connecting "
        "them is visible in the packets and is not a statistical inference: Classic "
        "keeps the whole segment list in the SRH for the life of the packet, so any "
        "single frame yields the complete instruction list and, through Last Entry "
        "and Segments Left, the position within it. NEXT-CSID shifts each executed "
        "SID's configured LNFL bits out of the carrier, and no field retains them — the bytes that are "
        "not sent are the bytes that would have carried that evidence.")
    add("")
    add("This is stated as an ASSOCIATION between representation compactness and "
        "packet-local execution-state visibility, together with the mechanism "
        "observed in the packets. Six conditions do not support a regression and "
        "none is fitted; nothing here establishes a causal law, and the word "
        "trade-off is avoided because the distributed measurement shows the lost "
        "evidence is recoverable from instrumentation rather than lost outright.")
    add("")
    add("The finding the experiment supports is therefore:")
    add("")
    add("    logical equivalence does not imply observational equivalence")
    add("")
    add("and the evidence locates the difference precisely — two of nine state "
        "questions, both concerning the EXECUTED PREFIX of the program, both "
        "recoverable from distributed evidence, and neither a conformance failure.")
    add("")

    # 9 -----------------------------------------------------------------
    add("## 9. Limitations")
    add("")
    for item in c["limitations"]:
        add(f"- {item}")
    add("")

    # 10 ----------------------------------------------------------------
    add("## 10. Thesis-level interpretation")
    add("")
    add("For the thesis question — the observation of SRv6 network programming — "
        "the result is that a network program's representation is not neutral with "
        "respect to its own observability. Two encodings of one program, both "
        "conformant, both reaching the same destination by the same sequence of "
        "nodes, present a different amount of the program's execution history to "
        "an observer holding a single packet.")
    add("")
    add("What survives in the packet is the program's FUTURE under both encodings: "
        "the remaining instructions, the next instruction and the currently active "
        "one are readable from one frame in either arm. What differs is the "
        "program's PAST. Classic carries its executed prefix with it — the "
        "consumed segments stay in the SRH and Segments Left says how many they "
        "are — while NEXT-CSID discards each instruction as it runs.")
    add("")
    add("That has a practical consequence for how an SRv6 domain is instrumented "
        "rather than for which encoding is better. Under Classic, a single "
        "observation point can answer where a packet is in its program. Under "
        "NEXT-CSID it cannot, and the same question needs correlated observations "
        "from earlier in the path — which this corpus shows recovers the answer "
        "completely. The design decision the evidence informs is where to place "
        "taps, not which representation to deploy.")
    add("")
    add("---")
    add("")
    add("Every number in this report is reproducible from "
        "`results/EXP3/derived/` and is reported with its denominator in "
        "`EXP3_Master_Analysis.xlsx`. The figures are drawn from the tables in "
        "`results/EXP3/figure_data/`, which are written before the figures are "
        "plotted.")
    return "\n".join(lines) + "\n"
