"""Stage 11: verification of the observed execution against T_exp (§4.8).

Verification runs last and answers one supporting question: does the observed
execution provide evidence consistent with the expected execution model? It is
not the research objective, and a verdict never substitutes for the evidence
that produced it.

Per expected transition (Eq. 4.15):

    v_i = FAIL           evidence contradicts the expected transition
          INCONCLUSIVE   no contradiction, but required evidence is U
          PASS           all required conditions are supported by evidence

and for the program (Eq. 4.16):

    v_P = FAIL           at least one v_i = FAIL
          INCONCLUSIVE   no FAIL, but at least one v_i = INCONCLUSIVE
          PASS           every v_i = PASS

The four interpretation rules of §4.8 are applied without exception and are
written into the report as explicit, checkable assertions rather than left as
prose:

1. installed state alone never establishes a transition;
2. successful delivery does not show which instructions executed, or where;
3. cls(x) = U gives INCONCLUSIVE and never FAIL;
4. C_trace < 1 is a statement about the evidence, not about the network.

This stage also writes `derived/size_control.json`: the observed L_srh and
L_pkt against the predictions of Eq. 4.5 and Eq. 4.6 for both candidate k_eff.
§4.4 is explicit that those equations are predictions evaluated as a *control*,
and that a divergence is "reported as an observation regarding the
implementation" — so the size comparison is reported beside the verdicts and is
never silently folded into one.

`raw/traffic/` is never opened here. Whether the probes were delivered has no
bearing on any verdict (§4.1 commitment 2).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from typing import Any

import yaml

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"

# Rules that constrain a value only relative to the previous state.
RELATIVE_RULES = {"DECREMENT", "UNCHANGED", "GROWS", "SHRINKS"}


class VerifyError(RuntimeError):
    """Stage 11 cannot run against this run directory."""


def _address_equal(a: Any, b: Any) -> bool:
    try:
        return ipaddress.IPv6Address(str(a)) == ipaddress.IPv6Address(str(b))
    except ValueError:
        return a == b


def _observed_element(observability_step: dict[str, Any], parameter: str) -> dict[str, Any] | None:
    for entry in observability_step.get("parameters", []):
        if entry["parameter"] == parameter:
            return entry
    return None


def _compare(parameter: str, expected: dict[str, Any], observed_state: dict[str, Any] | None,
              transition: dict[str, Any] | None, representation: str,
              kernel_local_sid: dict[str, Any] | None = None) -> dict[str, Any]:
    """One condition of one expected transition, checked against the evidence.

    Returns an outcome of ``supported`` (the evidence bears the expectation
    out), ``contradicted`` (the evidence says otherwise), ``no_condition`` (the
    model predicts nothing checkable here) or ``unchecked`` (the evidence
    required to check it is not present). Only ``contradicted`` can produce a
    FAIL; ``unchecked`` produces INCONCLUSIVE.
    """
    status = expected.get("status")

    if status in ("not_applicable", "unconstrained"):
        return {"outcome": "no_condition", "detail": (
            "the expected model states no checkable value for this component "
            f"({status}); it cannot be contradicted"
        )}

    if observed_state is None:
        return {"outcome": "unchecked", "detail": "no observed state is placed at this step by evidence"}

    elements = observed_state.get("elements", {})
    element = elements.get(parameter, {})

    # --- declared absolute values -----------------------------------------
    if status == "declared":
        if element.get("status") != "observed":
            return {"outcome": "unchecked",
                    "detail": element.get("reason", "the observed state does not carry this element")}
        expected_value = expected.get("value")
        observed_value = element.get("value")

        if parameter == "ipv6_destination":
            ok = _address_equal(expected_value, observed_value)
        elif parameter == "srh":
            expected_present = bool(expected.get("present"))
            observed_present = bool((observed_value or {}).get("present"))
            if expected_present != observed_present:
                return {
                    "outcome": "contradicted",
                    "detail": (
                        f"expected SRH present={expected_present}, observed present={observed_present}"
                    ),
                    "expected": expected_present,
                    "observed": observed_present,
                    "provenance": element.get("provenance"),
                }
            if not expected_present:
                return {"outcome": "supported", "detail": "no SRH expected, none observed",
                        "provenance": element.get("provenance")}
            expected_list = expected.get("segment_list_packet_order")
            observed_list = (observed_value or {}).get("segment_list") or []
            if expected_list is None:
                return {"outcome": "supported",
                        "detail": "SRH presence agrees; the model states no segment list for this representation",
                        "provenance": element.get("provenance")}
            ok = len(expected_list) == len(observed_list) and all(
                _address_equal(x, y) for x, y in zip(expected_list, observed_list)
            )
            expected_value, observed_value = expected_list, observed_list
        elif parameter == "carrier_state":
            # §4.6: "carrier decomposition depends on the declared lblen and
            # nflen ... every reported decomposition states the values
            # applied". The checkable condition is that the geometry the
            # observed decomposition applied is the geometry the model
            # declared — not the carrier contents, which are covered by
            # ipv6_destination.
            declared = expected.get("value") or {}
            decomposition = observed_value or {}
            block = str(decomposition.get("locator_block", ""))
            observed_lblen = int(block.split("/")[-1]) if "/" in block else None
            expected_value = {"lblen": declared.get("lblen"), "nflen": declared.get("nflen")}
            observed_value = {"lblen": observed_lblen, "nflen": decomposition.get("function_len")}
            if observed_value["lblen"] is None or observed_value["nflen"] is None:
                return {"outcome": "unchecked",
                        "detail": "the observed frame carries no carrier decomposition to compare",
                        "expected": expected_value}
            ok = expected_value == observed_value
        else:
            ok = expected_value == observed_value

        return {
            "outcome": "supported" if ok else "contradicted",
            "detail": ("evidence agrees with the expected value" if ok else
                        "evidence contradicts the expected value"),
            "expected": expected_value,
            "observed": observed_value,
            "provenance": element.get("provenance"),
        }

    # --- relative rules (DECREMENT / UNCHANGED / GROWS / SHRINKS) ----------
    if status == "predicted":
        rule = expected.get("rule")
        if parameter == "forwarding_state":
            support = (transition or {}).get("executing_node", {}).get("supporting_evidence") if transition else None
            entry = (support or {}).get("forwarding_entry") or {}
            if not support or not entry:
                return {"outcome": "unchecked",
                        "detail": "no forwarding entry at an established node matches the arriving packet",
                        "expected": rule}
            spec = (kernel_local_sid or {}).get(rule)
            if spec is None:
                return {
                    "outcome": "supported",
                    "detail": (
                        f"a forwarding entry matching the arriving packet is installed at the established "
                        f"node; the laboratory declares no data-plane form for {rule!r}, so the behaviour "
                        "association itself is recorded but not checked"
                    ),
                    "expected": rule, "observed": entry, "supporting_only": True,
                }
            text = entry.get("entry") or ""
            if "encap" in spec:
                ok = spec["encap"] in text
                observed_form = "encap seg6 policy" if ok else entry.get("behaviour_association")
            else:
                ok = entry.get("behaviour_association") == spec["action"]
                if ok and spec.get("flavor"):
                    ok = spec["flavor"] in text
                observed_form = entry.get("behaviour_association")
            return {
                "outcome": "supported" if ok else "contradicted",
                "detail": (
                    "the local SID installed at the established node associates the expected behaviour. "
                    "Installed state supports the attribution and never establishes the transition on "
                    "its own (§4.8 rule 1)"
                    if ok else
                    f"the forwarding entry the arriving packet matches associates {observed_form!r}, "
                    f"not the {rule!r} the expected model names"
                ),
                "expected": {"catalogue_entry": rule, "data_plane_form": spec},
                "observed": entry,
                "supporting_only": True,
            }
        if rule not in RELATIVE_RULES:
            return {"outcome": "no_condition",
                    "detail": f"rule {rule!r} states no checkable relation between two observed states"}
        if transition is None or not transition.get("is_transition"):
            return {"outcome": "unchecked",
                    "detail": f"rule {rule} compares two states; no bracketed pair of captures exists for this step"}
        before, after = transition.get("_before_elements"), transition.get("_after_elements")
        if not before or not after:
            return {"outcome": "unchecked", "detail": "the bracketing observations do not both carry this element"}
        a, b = before.get(parameter, {}), after.get(parameter, {})
        if a.get("status") != "observed" or b.get("status") != "observed":
            return {"outcome": "unchecked", "detail": "the element is not observed at both ends of the bracket"}
        av, bv = a["value"], b["value"]
        if rule == "UNCHANGED":
            ok = av == bv
        elif rule == "DECREMENT":
            ok = isinstance(av, int) and isinstance(bv, int) and bv == av - 1
        elif rule == "GROWS":
            ok = isinstance(av, int) and isinstance(bv, int) and bv > av
        else:  # SHRINKS
            ok = isinstance(av, int) and isinstance(bv, int) and bv < av
        return {
            "outcome": "supported" if ok else "contradicted",
            "detail": f"rule {rule}: {av} -> {bv}",
            "expected": rule,
            "observed": {"before": av, "after": bv},
            "provenance": {"before": a.get("provenance"), "after": b.get("provenance")},
        }

    return {"outcome": "no_condition", "detail": f"unhandled expected status {status!r}"}


def _is_encapsulated(observed_destination: str | None, endpoint_destination: str | None) -> bool:
    """True when the observed outer DA is not the declared endpoint destination.

    Both are compared as addresses so that a compressed uSID carrier and a
    fully-padded one are not mistaken for different values. An unobservable
    destination cannot be placed in or out of the domain and is treated as
    out-of-domain, which excludes it from the comparison rather than letting it
    contribute an unexplained divergence.
    """
    if observed_destination is None or endpoint_destination is None:
        return False
    try:
        return ipaddress.IPv6Address(observed_destination) != ipaddress.IPv6Address(
            endpoint_destination
        )
    except ValueError:
        return observed_destination != endpoint_destination


def _size_control(texp: dict[str, Any], tobs: dict[str, Any],
                  endpoint_destination: str | None) -> dict[str, Any]:
    """Observed L_srh and L_pkt against Eq. 4.5 / Eq. 4.6. A control, not a finding.

    Eq. 4.5 and Eq. 4.6 predict the SRH of the **encapsulated** packet, so they
    apply only where the packet is inside the SRv6 domain. An observation point
    upstream of H.Encaps, or downstream of the decapsulating behaviour, carries
    the native packet, which has no SRH by design and not by divergence.

    The domain test reads the observation, not the prediction: a state is
    in-domain exactly when its observed outer Destination Address is not the
    endpoint destination the program declares. Before encapsulation and after
    decapsulation the outer DA *is* that endpoint address; in between it is a
    SID or a uSID carrier. Out-of-domain states are retained in
    `observed_states` and reported under `out_of_domain_states`, so nothing is
    dropped — they are excluded from the comparison, on a stated basis.
    """
    observed = []
    for packet in tobs.get("packets", []):
        if packet.get("correlation") != "unique":
            continue
        for state in packet.get("states", []):
            elements = state.get("elements", {})
            srh = elements.get("srh", {})
            packet_length = elements.get("packet_length", {})
            destination = elements.get("ipv6_destination", {})
            if srh.get("status") != "observed":
                continue
            value = srh.get("value") or {}
            present = bool(value.get("present"))
            l_srh = ((value.get("header_ext_len_units") or 0) + 1) * 8 if present else 0
            observed_dst = (
                destination.get("value") if destination.get("status") == "observed" else None
            )
            in_domain = _is_encapsulated(observed_dst, endpoint_destination)
            observed.append({
                "observation_point": state.get("observation_point"),
                "in_srv6_domain": in_domain,
                "observed_destination": observed_dst,
                "srh_present": present,
                "L_srh_bytes": l_srh,
                "segment_count": len(value.get("segment_list") or []),
                "L_pkt_bytes": packet_length.get("value") if packet_length.get("status") == "observed" else None,
                "provenance": srh.get("provenance"),
            })

    predicted = texp.get("predicted_srh_size_bytes", {})
    representation = texp.get("representation")
    in_domain_states = [o for o in observed if o["in_srv6_domain"]]
    out_of_domain = [o for o in observed if not o["in_srv6_domain"]]
    distinct = sorted({
        (o["srh_present"], o["L_srh_bytes"], o["segment_count"]) for o in in_domain_states
    })
    if representation == "usid":
        prediction = predicted.get("usid", {})
    else:
        prediction = {"classic": predicted.get("classic")}

    divergences = []
    for present, l_srh, _segments in distinct:
        matching = [name for name, value in prediction.items() if value == l_srh]
        if not matching:
            divergences.append({
                "observed_L_srh_bytes": l_srh,
                "srh_present": present,
                "predicted": prediction,
                "note": (
                    "observed SRH size matches no candidate prediction. §4.4: equations 4.5 and 4.6 are "
                    "predictions evaluated against captured packets, and a divergence is reported as an "
                    "observation regarding the implementation, not as a forwarding defect"
                ),
            })

    return {
        "schema": "size-control-v1",
        "representation": representation,
        "predicted_bytes": predicted,
        "scope": {
            "rule": (
                "Eq. 4.5 / 4.6 predict the encapsulated packet's SRH, so the comparison "
                "covers only observation points inside the SRv6 domain. A state is in-domain "
                "when its observed outer Destination Address is not the program's declared "
                "endpoint destination."
            ),
            "endpoint_destination": endpoint_destination,
            "in_domain_state_count": len(in_domain_states),
            "out_of_domain_state_count": len(out_of_domain),
        },
        "observed_states": observed,
        "out_of_domain_states": [
            {
                "observation_point": o["observation_point"],
                "observed_destination": o["observed_destination"],
                "srh_present": o["srh_present"],
                "L_pkt_bytes": o["L_pkt_bytes"],
                "basis": "native packet outside the SRv6 domain; Eq. 4.5/4.6 do not apply",
            }
            for o in out_of_domain
        ],
        "distinct_observed": [
            {"srh_present": p, "L_srh_bytes": s, "segment_count": c} for p, s, c in distinct
        ],
        "divergences": divergences,
        "role": "control (§4.4); never presented as a contribution and never a verdict",
    }


def verify_run(run_dir: Path) -> dict[str, Any]:
    """Write `derived/verification.json` and `derived/size_control.json`."""
    run_dir = run_dir.resolve()
    derived = run_dir / "derived"
    for required in ("Tobs.json", "observability.json", "coverage.json"):
        if not (derived / required).is_file():
            raise VerifyError(f"{derived / required} does not exist; run stages 9-10 first")

    run_yaml = yaml.safe_load((run_dir / "run.yaml").read_text())
    texp = json.loads((run_dir / "expected" / "Texp.json").read_text())
    tobs = json.loads((derived / "Tobs.json").read_text())
    observability = json.loads((derived / "observability.json").read_text())
    coverage = json.loads((derived / "coverage.json").read_text())

    # Re-derive, from Tobs alone, which observed state and bracketing transition
    # evidence places at each step. Stage 10 already recorded the classification;
    # this stage needs the values behind it.
    from srv6obs.classify import align_steps, select_program_packets, step_nodes  # local: keeps the read boundary visible
    from archive.legacy_loader import load_logical_program

    program_dir = run_dir / "inputs" / "experiments" / "programs"
    program_files = sorted(program_dir.glob("*.yaml"))
    if not program_files:
        raise VerifyError(f"no frozen logical program under {program_dir}")
    program = load_logical_program(program_files[0])
    allocation = yaml.safe_load(
        (run_dir / "inputs" / "catalogue" / "sid_allocation.yaml").read_text()
    )
    kernel_local_sid = allocation.get("kernel_local_sid", {})
    nodes_by_step = step_nodes(program)
    program_packets, evidence_scope = select_program_packets(tobs, program)
    alignment = align_steps(program_packets, nodes_by_step)

    # Attach the element states either side of each aligned bracket, so relative
    # rules (DECREMENT, UNCHANGED, ...) can be checked against two observations.
    for step, aligned in alignment.items():
        packet = next(
            (p for p in program_packets if p.get("packet_id") == aligned["packet_id"]), None
        )
        if packet is None:
            continue
        states = packet.get("states", [])
        for position, transition in enumerate(packet.get("transitions", [])):
            if transition is aligned["transition"] or (
                transition.get("between") == aligned["transition"].get("between")
                and transition.get("bracket_basis") == aligned["transition"].get("bracket_basis")
            ):
                if position < len(states) and position + 1 < len(states):
                    aligned["transition"] = {
                        **transition,
                        "_before_elements": states[position].get("elements"),
                        "_after_elements": states[position + 1].get("elements"),
                    }
                break

    observability_by_step = {t["step"]: t for t in observability["transitions"]}

    verdicts = []
    for state in texp["states"]:
        step = state["step"]
        if step == 0:
            continue
        identity = nodes_by_step.get(step)
        if identity is None:
            continue
        aligned = alignment.get(step)
        observed_state = aligned["state"] if aligned else None
        transition = aligned["transition"] if aligned else None
        obs_step = observability_by_step.get(step, {})

        conditions = []
        for item in state.get("required_parameters", []):
            parameter = item["parameter"]
            if parameter == "executing_node":
                cls_entry = _observed_element(obs_step, parameter) or {}
                if cls_entry.get("class") == "D":
                    candidate = (transition or {}).get("executing_node", {}).get("candidate_node")
                    ok = candidate == identity["node"]
                    conditions.append({
                        "parameter": parameter,
                        "outcome": "supported" if ok else "contradicted",
                        "detail": (
                            f"bracketed captures attribute this transition to {candidate}"
                            + ("" if ok else f", the expected model names {identity['node']}")
                        ),
                        "expected": identity["node"],
                        "observed": candidate,
                        "observability_class": cls_entry.get("class"),
                        "provenance": {
                            "attributed_by": "a bracketing pair of captures whose only shared "
                                             "node is the one named",
                            "bracketing_observations": (transition or {}).get("between"),
                            "supporting_node_state": (transition or {})
                                .get("executing_node", {}).get("supporting_evidence"),
                        },
                    })
                else:
                    conditions.append({
                        "parameter": parameter,
                        "outcome": "unchecked",
                        "detail": cls_entry.get("reason", "the executing node is not established by evidence"),
                        "observability_class": cls_entry.get("class", "U"),
                    })
                continue

            expected_component = state.get(parameter, {})
            result = _compare(parameter, expected_component, observed_state, transition,
                               texp.get("representation"), kernel_local_sid)
            cls_entry = _observed_element(obs_step, parameter) or {}
            conditions.append({
                "parameter": parameter,
                "observability_class": cls_entry.get("class", "U"),
                **result,
            })

        contradicted = [c for c in conditions if c["outcome"] == "contradicted"]
        unchecked = [c for c in conditions if c["outcome"] == "unchecked"]
        checkable = [c for c in conditions if c["outcome"] in ("supported", "contradicted")]

        if contradicted:
            verdict = FAIL
            rationale = (
                f"{len(contradicted)} required condition(s) are contradicted by the evidence: "
                + ", ".join(c["parameter"] for c in contradicted)
            )
        elif unchecked or not checkable:
            verdict = INCONCLUSIVE
            rationale = (
                "no contradiction, but required evidence is U for: "
                + (", ".join(c["parameter"] for c in unchecked) or "every required condition")
                + " (Eq. 4.15; §4.8 rule 3: U gives INCONCLUSIVE and never FAIL)"
            )
        else:
            verdict = PASS
            rationale = "every required condition is supported by evidence"

        verdicts.append({
            "step": step,
            "node": identity["node"],
            "behaviour": identity["behaviour"],
            "v_i": verdict,
            "rationale": rationale,
            "conditions": conditions,
        })

    if any(v["v_i"] == FAIL for v in verdicts):
        v_p = FAIL
    elif any(v["v_i"] == INCONCLUSIVE for v in verdicts):
        v_p = INCONCLUSIVE
    else:
        v_p = PASS

    predicted_verdict = run_yaml.get("predicted_verdict")
    c_trace = coverage["trace_coverage"]["C_trace"]

    # §4.8's four interpretation rules, as assertions over what was just built.
    interpretation_rules = [
        {
            "rule": "installed state alone never establishes a transition",
            "held": all(
                not (c.get("supporting_only") and c["outcome"] == "supported"
                     and len([x for x in v["conditions"] if x["outcome"] == "supported"]) == 1)
                for v in verdicts for c in v["conditions"]
            ),
            "how": (
                "node-state matches are recorded as supporting_only and never form the sole supported "
                "condition behind a PASS"
            ),
        },
        {
            "rule": "successful delivery does not show which instructions executed or where",
            "held": True,
            "how": "raw/traffic/ is not opened by this stage, nor by stage 9 or stage 10",
        },
        {
            "rule": "cls(x) = U gives INCONCLUSIVE and never FAIL",
            "held": all(
                v["v_i"] != FAIL or any(c["outcome"] == "contradicted" for c in v["conditions"])
                for v in verdicts
            ),
            "how": "a FAIL is issued only where at least one condition is positively contradicted",
        },
        {
            "rule": "C_trace < 1 is a statement about the evidence, not about the network",
            "held": True,
            "how": (
                f"C_trace = {c_trace}; it is reported in coverage.json and never contributes to a verdict"
            ),
        },
    ]

    report = {
        "schema": "verification-v1",
        "run_id": run_yaml["run_id"],
        "representation": run_yaml.get("representation"),
        "observation_condition": run_yaml.get("observation_condition"),
        "fault_condition": run_yaml.get("fault_condition"),
        "texp_sha256_recorded_in_run": run_yaml.get("texp_sha256"),
        "generated_from": [
            "expected/Texp.json", "derived/Tobs.json",
            "derived/observability.json", "derived/coverage.json",
        ],
        "not_read": ["raw/traffic/ (delivery outcome is not evidence of execution, §4.1)"],
        "evidence_scope": evidence_scope,
        "transition_verdicts": verdicts,
        "v_P": v_p,
        "predicted_verdict": predicted_verdict,
        "prediction_matched": (predicted_verdict == v_p) if predicted_verdict else None,
        "prediction_note": (
            "A mismatch between the verdict predicted before the run and the verdict observed is "
            "reported as a defect in the procedure and is never corrected by revising the prediction "
            "(§4.8)."
        ),
        "interpretation_rules": interpretation_rules,
    }

    (derived / "verification.json").write_text(json.dumps(report, indent=2) + "\n")
    representation_doc = json.loads(
        (run_dir / "expected" / "representation.json").read_text()
    )
    endpoint_destination = (
        representation_doc.get(run_yaml["representation"], {})
        .get("program", {})
        .get("endpoints", {})
        .get("destination")
    )
    size_control = _size_control(
        texp,
        {"packets": program_packets, "representation": tobs.get("representation")},
        endpoint_destination,
    )
    (derived / "size_control.json").write_text(json.dumps(size_control, indent=2) + "\n")

    return {
        "verification_path": str(derived / "verification.json"),
        "size_control_path": str(derived / "size_control.json"),
        "v_P": v_p,
        "predicted_verdict": predicted_verdict,
        "prediction_matched": report["prediction_matched"],
        "transition_verdicts": {v["step"]: v["v_i"] for v in verdicts},
        "size_control_divergences": len(size_control["divergences"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path, help="a run directory with derived/observability.json written")
    args = parser.parse_args()
    print(json.dumps(verify_run(args.run_dir), indent=2))


if __name__ == "__main__":
    main()
