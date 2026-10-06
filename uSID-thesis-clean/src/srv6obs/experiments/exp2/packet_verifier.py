"""Experiment 2, stage B — per-packet, per-SID verification.

The unit of analysis is one *declared execution opportunity*: one packet of the
100, at one instruction of the declared program. The denominator is therefore
fixed by the policy before any capture is read — 100 x S — and an instruction
that was never observed is an INCONCLUSIVE record in that denominator, not a
row that quietly disappears from it.

Each record answers two questions separately, and never lets one answer the
other:

    Packet_Transformation   did the packet change either side of this node the
                            way the specification says this behaviour must
                            change it?

    Behaviour_Attribution   was it this behaviour, at this node, that changed
                            it? A packet can be rewritten by an nftables rule,
                            by a plain route, or by a different SID installed
                            where this one was declared, and every one of those
                            can produce a transformation that looks right.

PASS needs both. The verdict is derived from the mandatory criteria of
``rfc_validator``, one at a time, each recorded with what was observed.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from srv6obs.events import forwarding_entry as _raw_forwarding_entry
from srv6obs.experiments.exp2.evidence_inventory import run_label

SATISFIED = "SATISFIED"
CONTRADICTED = "CONTRADICTED"
UNEVALUABLE = "UNEVALUABLE"

MATCH = "MATCH"
MISMATCH = "MISMATCH"
UNOBSERVED = "UNOBSERVED"

ATTRIBUTED = "ATTRIBUTED"
MISATTRIBUTED = "MISATTRIBUTED"
ATTRIBUTION_INCONCLUSIVE = "INCONCLUSIVE"

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

_ACTION = re.compile(r"\baction (\S+)")
_FLAVORS = re.compile(r"\bflavors (\S+)")
_NH6 = re.compile(r"\bnh6 (\S+)")
_VRFTABLE = re.compile(r"\bvrftable (\d+)")
_DEV = re.compile(r"\bdev (\S+)")
_SEGS = re.compile(r"\bsegs \d+ \[ ([^\]]*)\]")
_ENCAP_MODE = re.compile(r"\bencap seg6 mode (\S+)")


class PacketVerifier:
    """Verifies one run against the declared program and the normative model."""

    def __init__(self, rfc_validator):
        self.rfc_validator = rfc_validator
        #: One entry per run verified, recording how the 100-packet population
        #: was established and whether it is sound. Read by the orchestrator.
        self.population_audits: list[dict[str, Any]] = []
        #: One entry per (condition, instruction), recording the declared /
        #: catalogue / installed / observed behaviour chain.
        self.attribution_audits: list[dict[str, Any]] = []
        self._run_dir: Path | None = None

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    def verify_run(self, policy_id: str, representation: str,
                   run_dir: Path) -> list[dict[str, Any]]:
        run_dir = Path(run_dir)
        self._run_dir = run_dir
        plan = self._declared_plan(run_dir)
        if not plan:
            self.population_audits.append({
                "Policy": policy_id, "Representation": representation,
                "Run": run_label(policy_id, representation, run_dir), "Status": "NO DECLARED PROGRAM",
                "Detail": "the run carries no frozen policy under inputs/policies",
                "Declared Instructions": 0, "Packets Found": 0,
                "Expected Execution Records": 0, "Duplicate Packet IDs": "",
                "Missing Packet IDs": "", "Unexpected Packet IDs": "",
            })
            return []

        events = self._load_events(run_dir)
        expected = self._load_expected(run_dir)
        population, audit = self._packet_population(events)
        audit.update({
            "Policy": policy_id, "Representation": representation, "Run": run_label(policy_id, representation, run_dir),
            "Declared Instructions": len(plan),
            "Expected Execution Records": len(plan) * len(population),
        })
        self.population_audits.append(audit)
        if audit["Status"] != "OK":
            # The denominator cannot be established. Producing verdicts on an
            # unknown denominator is exactly the failure this check exists to
            # prevent, so nothing is produced.
            return []

        by_node: dict[str, list[dict[str, Any]]] = {}
        for event in events:
            if event.get("traffic_direction") != "forward":
                continue
            by_node.setdefault((event.get("node"), event.get("packet_correlation_id")), []
                               ).append(event)

        results: list[dict[str, Any]] = []
        seen_attribution: set[tuple] = set()
        for correlation_id, packet_id in sorted(population.items(), key=lambda kv: kv[1]):
            for step in plan:
                record = self._verify_step(
                    policy_id, representation,
                    run_label(policy_id, representation, run_dir),
                    packet_id, correlation_id,
                    step, by_node.get((step["node"], correlation_id), []), expected)
                results.append(record)
                key = (policy_id, representation, step["step"])
                if key not in seen_attribution:
                    seen_attribution.add(key)
                    self.attribution_audits.append({
                        "Policy": policy_id, "Representation": representation,
                        "Step": step["step"], "Node": step["node"],
                        "Declared_Behaviour": record["Declared_Behaviour"],
                        "Catalog_Behaviour": record["Catalog_Behaviour"],
                        "Installed_Behaviour": record["Installed_Behaviour"],
                        "Observed_Behaviour": record["Observed_Behaviour"],
                        "Installed Entry": record["Installed Local SID Entry"],
                        "Behaviour_Attribution": record["Behaviour_Attribution"],
                        "Attribution Note": record["Attribution Note"],
                    })
        return results

    # ------------------------------------------------------------------
    # Inputs
    # ------------------------------------------------------------------
    def _declared_plan(self, run_dir: Path) -> list[dict[str, Any]]:
        """The instruction list the run's own frozen policy declares.

        Read from the run's archived copy, never from the working tree, so an
        archived run is analysed under the program it actually ran. The headend
        is step 1: it is an instruction of the program in its own right, and the
        one where the steering decision is most visible.
        """
        frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
        if not frozen:
            return []
        document = yaml.safe_load(frozen[0].read_text()) or {}
        plan: list[dict[str, Any]] = []
        for index, item in enumerate(document.get("behaviours", []) or [], start=1):
            plan.append({"step": index, "node": item["node"], "behaviour": item["behaviour"],
                         "arguments": item.get("arguments", {}) or {}})
        return plan

    def _load_events(self, run_dir: Path) -> list[dict[str, Any]]:
        """The reconstructed execution events, joined with their flat row form.

        ``execution_events.jsonl`` carries the forwarding evidence (which local
        SID the arriving destination matched, and how it is installed);
        ``execution_event_rows.jsonl`` carries the flattened before/after
        fields. Both are Experiment 1 outputs for the same events and join on
        ``event_id``.
        """
        events_path = run_dir / "derived" / "execution_events.jsonl"
        rows_path = run_dir / "derived" / "execution_event_rows.jsonl"
        node_state = run_dir / "raw" / "node_state" / "pre"
        if not rows_path.is_file():
            return []
        rows = {}
        for line in rows_path.read_text().splitlines():
            if line.strip():
                row = json.loads(line)
                rows[row["event_id"]] = row
        merged = []
        if events_path.is_file():
            for line in events_path.read_text().splitlines():
                if not line.strip():
                    continue
                event = json.loads(line)
                row = dict(rows.get(event["event_id"], {}))
                row["forwarding_transition"] = event.get("forwarding_transition") or {}
                row["exp1_evidence_status"] = event.get("evidence_status")
                row["exp1_evidence_reason"] = event.get("evidence_reason")
                row.setdefault("node", event.get("node"))
                row.setdefault("packet_correlation_id", event.get("packet_correlation_id"))
                row.setdefault("traffic_direction", event.get("traffic_direction"))
                merged.append(row)
        else:
            for row in rows.values():
                row["forwarding_transition"] = {}
                merged.append(row)

        # The forwarding evidence is re-resolved here from the ARCHIVED NODE
        # STATE, not taken from Experiment 1's derived field. Installation is
        # the thing declared, installed and observed behaviour are told apart
        # by, so Experiment 2 reads it from the raw artefact itself and records
        # any disagreement with Experiment 1's reading rather than inheriting
        # it. It also recovers the CSID flavor, which Experiment 1's
        # ``behaviour_association`` drops.
        for row in merged:
            transition = row.get("forwarding_transition") or {}
            inherited = transition.get("matched_forwarding_entry")
            arriving = row.get("before_transport_da") or transition.get("arriving_destination")
            resolved = _lookup(node_state, str(row.get("node")), arriving) if arriving else None
            transition["exp1_matched_forwarding_entry"] = inherited
            transition["matched_forwarding_entry"] = resolved
            transition["forwarding_entry_agrees_with_exp1"] = (
                (inherited or {}).get("entry") == (resolved or {}).get("entry"))
            row["forwarding_transition"] = transition
        return merged

    def _load_expected(self, run_dir: Path) -> dict[str, Any]:
        """The declared expected model Experiment 1 wrote for this run."""
        path = run_dir / "expected" / "expected_execution.json"
        if not path.is_file():
            return {}
        document = json.loads(path.read_text())
        first_segment = None
        declared_list = None
        declared_srh = None
        for state in document.get("states", []):
            if state.get("step") == 1:
                first_segment = (state.get("ipv6_destination") or {}).get("value")
                srh = state.get("srh") or {}
                declared_srh = srh.get("present")
                # Under the uncompressed representation the expected model names
                # the SRH content per instruction; under NEXT-CSID the SRH carries
                # whole carriers, and the model names them accordingly.
                declared_list = (srh.get("segment_list_packet_order")
                                 or srh.get("carriers_beyond_active"))
                break
        return {"first_segment": first_segment, "declared_segment_list": declared_list,
                "declared_srh_present": declared_srh}

    # ------------------------------------------------------------------
    # The 100-packet population
    # ------------------------------------------------------------------
    def _packet_population(self, events: list[dict[str, Any]]
                           ) -> tuple[dict[str, str], dict[str, Any]]:
        """Establish P001..P100 from the probe sequence numbers, or refuse.

        The correlation key is ``<icmp type>|<identifier>|<sequence>|<src>|<dst>``.
        The packet identifier is taken from the *sequence number*, so P007 is
        the seventh probe the generator sent and not the seventh string in
        lexical order. Background traffic — IS-IS, neighbour discovery, the
        return direction, anything not carrying the declared source and
        destination — never enters the population, because only the forward
        direction of the declared flow is keyed at all.
        """
        by_sequence: dict[int, list[str]] = {}
        unparsed: list[str] = []
        for event in events:
            if event.get("traffic_direction") != "forward":
                continue
            key = event.get("packet_correlation_id")
            if not key:
                continue
            parts = key.split("|")
            if len(parts) < 3 or not parts[2].isdigit():
                if key not in unparsed:
                    unparsed.append(key)
                continue
            sequence = int(parts[2])
            bucket = by_sequence.setdefault(sequence, [])
            if key not in bucket:
                bucket.append(key)

        duplicates = sorted(seq for seq, keys in by_sequence.items() if len(keys) > 1)
        missing = sorted(set(range(1, 101)) - set(by_sequence))
        unexpected = sorted(seq for seq in by_sequence if seq < 1 or seq > 100)

        population = {
            keys[0]: f"P{sequence:03d}"
            for sequence, keys in sorted(by_sequence.items())
            if 1 <= sequence <= 100 and len(keys) == 1
        }
        problems = []
        if duplicates:
            problems.append(f"{len(duplicates)} sequence numbers carried by more than one key")
        if missing:
            problems.append(f"{len(missing)} of P001-P100 absent")
        if unexpected:
            problems.append(f"{len(unexpected)} sequence numbers outside 1-100")
        if unparsed:
            problems.append(f"{len(unparsed)} correlation keys without a sequence number")
        if len(population) != 100:
            problems.append(f"population is {len(population)}, not 100")

        audit = {
            "Status": "OK" if not problems else "REFUSED",
            "Detail": "; ".join(problems) or "exactly P001-P100, each from one correlation key",
            "Packets Found": len(population),
            "Duplicate Packet IDs": ", ".join(f"P{s:03d}" for s in duplicates),
            "Missing Packet IDs": ", ".join(f"P{s:03d}" for s in missing),
            "Unexpected Packet IDs": ", ".join(str(s) for s in unexpected),
        }
        return population, audit

    # ------------------------------------------------------------------
    # One declared execution opportunity
    # ------------------------------------------------------------------
    def _verify_step(self, policy_id: str, representation: str, run_id: str,
                     packet_id: str, correlation_id: str, step: dict[str, Any],
                     candidates: list[dict[str, Any]],
                     expected: dict[str, Any]) -> dict[str, Any]:
        declared = step["behaviour"]
        catalogue_behaviour = self.rfc_validator.resolve_catalogue_behaviour(
            declared, representation)
        spec = self.rfc_validator.get_behaviour(catalogue_behaviour) if catalogue_behaviour else None

        base = {
            "Policy": policy_id,
            "Representation": representation,
            "Run": run_id,
            "Packet_ID": packet_id,
            "Packet_Correlation_Key": correlation_id,
            "Step": step["step"],
            "Expected_Node": step["node"],
            "Declared_Behaviour": declared,
            "Declared_Arguments": _fmt_args(step["arguments"]),
            "Catalog_Behaviour": catalogue_behaviour or "NOT IN CATALOGUE",
            "Specification": f"{spec['rfc']} §{spec['section']}" if spec else "n/a",
        }

        if spec is None:
            return _row(base, {
                "Observed_Node": "", "Observed_Behaviour": "", "Installed_Behaviour": "",
                "Installed Local SID Entry": "",
                "Observed_Transition": "", "Packet_Transformation": UNOBSERVED,
                "Behaviour_Attribution": ATTRIBUTION_INCONCLUSIVE,
                "Attribution Note": (
                    f"no normative model is defined for {declared!r} under the "
                    f"{representation} representation, so no criterion can be applied"),
                "Final_Verdict": INCONCLUSIVE,
                "Verdict Reason": "the behaviour is outside the modelled set",
            }, criteria=(), outcomes={})

        # Select the observation that exercised this instruction. A node can be
        # crossed more than once by one program; only the crossing where the
        # arriving destination matched a local SID of this node exercised it.
        # The headend is the exception: it acts on an ingress classification.
        selected, selection_note, alternative = self._select(step, spec, candidates)

        if selected is None:
            return _row(base, {
                "Observed_Node": "", "Observed_Behaviour": "NOT OBSERVED",
                "Installed_Behaviour": "", "Installed Local SID Entry": "",
                "Observed_Transition": "", "Packet_Transformation": UNOBSERVED,
                "Behaviour_Attribution": ATTRIBUTION_INCONCLUSIVE,
                "Attribution Note": selection_note,
                "Alternative_Mechanism_Possible": "YES" if alternative else "NO",
                "Final_Verdict": INCONCLUSIVE,
                "Verdict Reason": (
                    "the declared instruction was not observed being exercised at this node for "
                    "this packet, so no criterion can be evaluated"),
            }, criteria=spec["mandatory_criteria"], outcomes={})

        entry = ((selected.get("forwarding_transition") or {})
                 .get("matched_forwarding_entry") or {}).get("entry", "") or ""
        installed = self._installed_behaviour(entry, declared)

        evaluator = _Evaluator(selected, step, spec, expected, entry, installed,
                               self.rfc_validator, catalogue_behaviour,
                               run_dir=self._run_dir)
        outcomes = {c["id"]: evaluator.evaluate(c) for c in spec["mandatory_criteria"]}

        transformation_ids = [c["id"] for c in spec["mandatory_criteria"]
                              if c["kind"] == "transformation"]
        attribution_ids = [c["id"] for c in spec["mandatory_criteria"]
                           if c["kind"] == "attribution"]

        transformation = _roll_up(outcomes, transformation_ids, MATCH, MISMATCH, UNOBSERVED)
        attribution = _roll_up(outcomes, attribution_ids,
                               ATTRIBUTED, MISATTRIBUTED, ATTRIBUTION_INCONCLUSIVE)

        satisfied = sum(1 for o in outcomes.values() if o[0] == SATISFIED)
        contradicted = [cid for cid, o in outcomes.items() if o[0] == CONTRADICTED]
        unevaluable = [cid for cid, o in outcomes.items() if o[0] == UNEVALUABLE]
        total = len(outcomes)

        if contradicted:
            verdict = FAIL
            reason = ("mandatory criteria directly contradicted: " + ", ".join(sorted(contradicted)))
        elif unevaluable:
            verdict = INCONCLUSIVE
            reason = ("evidence does not decide mandatory criteria: " + ", ".join(sorted(unevaluable)))
        elif transformation == MATCH and attribution == ATTRIBUTED:
            verdict = PASS
            reason = "every mandatory criterion is satisfied and the execution is attributable"
        else:
            verdict = INCONCLUSIVE
            reason = "the criteria are satisfied but the roll-up does not establish execution"

        note = selection_note
        if alternative:
            note = (note + "; " if note else "") + (
                "a transformation was also seen at this node on a crossing with no local-SID "
                "match, which some other mechanism could have produced")

        return _row(base, {
            "Observed_Node": selected.get("node"),
            "Observed_Behaviour": _observed_behaviour(selected, spec),
            "Installed_Behaviour": installed,
            "Installed Local SID Entry": entry,
            "Observed_Transition": selected.get("observed_transition"),
            "Ingress_Interface": selected.get("ingress_interface"),
            "Egress_Interface": selected.get("egress_interface"),
            "Arriving_SID": (selected.get("forwarding_transition") or {}).get(
                "arriving_destination"),
            "Departing_Destination": (selected.get("forwarding_transition") or {}).get(
                "departing_destination"),
            "Before_State": _state(selected, "before"),
            "After_State": _state(selected, "after"),
            "Packet_Transformation": transformation,
            "Behaviour_Attribution": attribution,
            "Attribution Note": note,
            "Alternative_Mechanism_Possible": "YES" if alternative else "NO",
            "EXP1_Evidence_Status": selected.get("exp1_evidence_status"),
            "Final_Verdict": verdict,
            "Verdict Reason": reason,
            "Event_ID": selected.get("event_id"),
        }, criteria=spec["mandatory_criteria"], outcomes=outcomes,
            satisfied=satisfied, total=total)

    def _select(self, step, spec, candidates):
        """Pick the crossing that exercised the instruction, or explain why not."""
        if not candidates:
            return None, ("no observation of this packet crossing the expected node was "
                          "reconstructed, so the execution was not witnessed"), False

        if spec["forwarding_basis"] == "encapsulation_policy":
            exercised = [c for c in candidates
                         if _int(c.get("after_encapsulation_depth")) is not None
                         and _int(c.get("before_encapsulation_depth")) is not None
                         and _int(c.get("after_encapsulation_depth"))
                         > _int(c.get("before_encapsulation_depth"))]
        else:
            exercised = [
                c for c in candidates
                if ((c.get("forwarding_transition") or {}).get("matched_forwarding_entry") or {}
                    ).get("behaviour_association")
            ]

        others = [c for c in candidates if c not in exercised]
        alternative = any(c.get("observed_transition") in spec["observable_transitions"]
                          for c in others)

        if len(exercised) == 1:
            return exercised[0], "", alternative
        if not exercised:
            return None, ("the packet crossed the expected node, but on no crossing did its "
                          "arriving destination match a local SID of that node carrying an "
                          "SRv6 action, so the declared instruction was not exercised there"), alternative
        return None, (f"{len(exercised)} crossings of this node matched a local SID for this "
                      "packet, so the execution cannot be attributed to one of them"), alternative

    def _installed_behaviour(self, entry: str, declared: str) -> str:
        """Name the behaviour the archived node state actually has installed.

        The Linux data plane spells the compressed forms as the uncompressed
        action plus a ``flavors next-csid`` clause, so reading only the action —
        as Experiment 1's ``behaviour_association`` does — cannot tell uA from
        End.X. The flavor is read back here, from the same archived route, so
        the installed behaviour is named as the catalogue names it.
        """
        if not entry:
            return "NONE"
        mode = _ENCAP_MODE.search(entry)
        if mode:
            return {"encap": "H.Encaps", "encap.red": "H.Encaps.Red"}.get(
                mode.group(1), f"H.Encaps({mode.group(1)})")
        action = _ACTION.search(entry)
        if not action:
            return "NONE"
        name = action.group(1)
        flavors = _FLAVORS.search(entry)
        compressed = flavors is not None and "next-csid" in flavors.group(1)
        if compressed:
            # Only End and End.X are ever installed with `flavors next-csid`
            # in this laboratory, because RFC 9800 §4.1 defines the NEXT-CSID
            # flavor for End, End.X, End.T, End.B6.Encaps(.Red) and End.BM
            # only. A decapsulation behaviour reaches this branch only if the
            # route really carried the flavour, which would itself be the
            # finding — so it is not silently renamed to a "uDX6"/"uDT6" that
            # the RFC does not define.
            return {"End": "uN", "End.X": "uA"}.get(name, f"{name}+next-csid")
        return name


# ---------------------------------------------------------------------------
# Criterion evaluation
# ---------------------------------------------------------------------------

class _Evaluator:
    """Evaluates one mandatory criterion against one observed transition."""

    def __init__(self, event, step, spec, expected, entry, installed, validator,
                 catalogue_behaviour, run_dir=None):
        self.e = event
        self.run_dir = run_dir
        self.step = step
        self.spec = spec
        self.expected = expected
        self.entry = entry
        self.installed = installed
        self.validator = validator
        self.catalogue_behaviour = catalogue_behaviour

    def evaluate(self, criterion) -> tuple[str, str]:
        method = getattr(self, f"_ev_{criterion['evaluator']}", None)
        if method is None:
            return UNEVALUABLE, f"no evaluator is implemented for {criterion['evaluator']!r}"
        try:
            return method()
        except Exception as error:  # a malformed record must not be a PASS
            return UNEVALUABLE, f"evaluation raised {type(error).__name__}: {error}"

    # -- attribution ---------------------------------------------------
    def _ev_node_attribution_unique(self):
        bracket = self.e.get("bracket_status")
        correlation = self.e.get("correlation_status")
        if bracket in ("bracketed", "same_node") and correlation == "unique":
            return SATISFIED, f"bracket={bracket}, correlation={correlation}"
        if bracket is None or correlation is None:
            return UNEVALUABLE, "the bracketing or correlation status was not recorded"
        return CONTRADICTED, f"bracket={bracket}, correlation={correlation}"

    def _ev_local_sid_match(self):
        association = ((self.e.get("forwarding_transition") or {})
                       .get("matched_forwarding_entry") or {}).get("behaviour_association")
        if association:
            return SATISFIED, f"arriving destination matched a local SID with action {association}"
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found for the arriving destination"
        return CONTRADICTED, "the arriving destination matched a plain forwarding entry, not a local SID"

    def _ev_installed_matches_expected(self):
        want = self.validator.kernel_local_sid(self.catalogue_behaviour)
        if not want:
            return UNEVALUABLE, (f"the allocation table says nothing about how "
                                 f"{self.catalogue_behaviour} is installed in this data plane")
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found"
        action = _ACTION.search(self.entry)
        flavors = _FLAVORS.search(self.entry)
        have_action = action.group(1) if action else None
        have_flavor = flavors.group(1) if flavors else ""
        if have_action != want.get("action"):
            return CONTRADICTED, (f"declared {self.catalogue_behaviour} needs action "
                                  f"{want.get('action')}; the node has action {have_action}")
        wanted_flavor = want.get("flavor")
        if wanted_flavor and wanted_flavor not in have_flavor:
            return CONTRADICTED, (f"declared {self.catalogue_behaviour} needs the "
                                  f"{wanted_flavor} flavor; the installed SID has "
                                  f"flavors {have_flavor or 'none'}")
        if not wanted_flavor and "next-csid" in have_flavor:
            return CONTRADICTED, (f"declared {self.catalogue_behaviour} takes no CSID flavor; "
                                  f"the installed SID has flavors {have_flavor}")
        return SATISFIED, f"installed as {self.installed}, which is {self.catalogue_behaviour}"

    def _ev_forwarding_by_fib(self):
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found"
        nexthop = _NH6.search(self.entry)
        if nexthop:
            return CONTRADICTED, (f"the local SID binds the adjacency {nexthop.group(1)}, so the "
                                  "next hop was not chosen by a FIB lookup")
        return SATISFIED, "the local SID binds no adjacency; forwarding is a FIB lookup"

    def _adjacency(self, missing_reason: str):
        """Shared check that the packet left on the adjacency the SID binds.

        RFC 8986 §4.2 and §4.4 define the forwarding target as the Layer-3
        adjacency J — a next-hop *address*. The interface is how the node
        reaches J, not part of the definition, so the criterion is tested by
        resolving J against the node's own addressing and comparing that to the
        interface the packet departed on. The ``dev`` token the seg6local route
        happens to carry is reported alongside, because a route whose ``dev``
        does not lead to its own ``nh6`` is worth seeing even though the RFC
        does not make it a conformance question.
        """
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found", None
        nexthop = _NH6.search(self.entry)
        if not nexthop:
            return CONTRADICTED, missing_reason, None
        target = nexthop.group(1)
        egress = self.e.get("egress_interface")
        if egress is None:
            return UNEVALUABLE, f"adjacency {target} is bound, but no departure interface was observed", target
        resolved = self._interface_reaching(target)
        device = _DEV.search(self.entry)
        note = ""
        if device and resolved and device.group(1) != resolved:
            note = (f" (the route records dev {device.group(1)}, but {target} is directly "
                    f"reachable on {resolved}; the route's dev token is not the adjacency)")
        if resolved is None:
            if device is None:
                return UNEVALUABLE, f"the interface reaching {target} could not be established", target
            if device.group(1) == egress:
                return SATISFIED, f"bound adjacency {target}; the packet departed on {egress}", target
            return CONTRADICTED, (f"the bound adjacency is recorded on {device.group(1)}; the "
                                  f"packet departed on {egress}"), target
        if resolved != egress:
            return CONTRADICTED, (f"the bound adjacency {target} is reachable on {resolved}; the "
                                  f"packet departed on {egress}"), target
        return SATISFIED, f"the packet departed on {egress}, which is where {target} lives{note}", target

    def _interface_reaching(self, address):
        """Which of this node's interfaces has *address* directly on it."""
        if self.run_dir is None:
            return None
        node = self.e.get("node")
        path = self.run_dir / "raw" / "node_state" / "pre" / str(node) / "ip_addr_show.txt"
        if not path.is_file():
            return None
        import ipaddress
        try:
            target = ipaddress.IPv6Address(address)
        except ValueError:
            return None
        current = None
        for line in path.read_text().splitlines():
            header = re.match(r"^\d+:\s+([^:@\s]+)", line)
            if header:
                current = header.group(1)
                continue
            found = re.search(r"\binet6 (\S+)/(\d+)", line)
            if found and current:
                try:
                    network = ipaddress.IPv6Network(f"{found.group(1)}/{found.group(2)}",
                                                    strict=False)
                except ValueError:
                    continue
                if target in network and network.prefixlen < 128:
                    return current
        return None

    def _ev_forwarding_by_bound_adjacency(self):
        outcome, detail, _ = self._adjacency(
            "the local SID installed here binds no Layer-3 adjacency, so this node cannot have "
            "cross-connected the packet")
        return outcome, detail

    def _ev_forwarding_by_configured_nexthop(self):
        outcome, detail, target = self._adjacency(
            "the local SID installed here carries no configured next hop, so the packet was not "
            "cross-connected")
        declared = (self.step["arguments"] or {}).get("nexthop")
        if target and declared and _norm6(declared) != _norm6(target):
            return CONTRADICTED, (f"the program declares next hop {declared}; the installed SID "
                                  f"carries {target}")
        return outcome, detail

    def _ev_forwarding_by_bound_table(self):
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found"
        table = _VRFTABLE.search(self.entry)
        if not table:
            return CONTRADICTED, ("the local SID installed here is bound to no routing table, so "
                                  "the exposed destination cannot have been looked up in one")
        if _NH6.search(self.entry):
            return CONTRADICTED, ("the local SID carries a configured next hop, which is a "
                                  "cross-connect and not a table lookup")
        declared = (self.step["arguments"] or {}).get("vrf_table")
        if declared is not None and int(declared) != int(table.group(1)):
            return CONTRADICTED, (f"the program declares table {declared}; the installed SID is "
                                  f"bound to table {table.group(1)}")
        return SATISFIED, f"bound to IPv6 table {table.group(1)}, as declared"

    def _ev_headend_policy_installed(self):
        if not self.entry:
            return UNEVALUABLE, "no archived forwarding entry was found for the packet's destination"
        mode = _ENCAP_MODE.search(self.entry)
        if not mode:
            return CONTRADICTED, "no SRv6 encapsulation policy is installed for this destination"
        if mode.group(1) == "encap":
            return SATISFIED, "an H.Encaps encapsulation policy is installed for this destination"
        return CONTRADICTED, (f"the installed policy is 'mode {mode.group(1)}', which is "
                              f"{self.installed}, not the declared H.Encaps of RFC 8986 §5.1")

    # -- transformation, uncompressed ---------------------------------
    def _ev_srh_present_on_arrival(self):
        present = self.e.get("before_srh_present")
        depth = _int(self.e.get("before_encapsulation_depth"))
        if present is None and depth is None:
            return UNEVALUABLE, "the arriving packet's SRH state was not observed"
        if not present:
            return CONTRADICTED, "the packet arrived with no SRH"
        left = _int(self.e.get("before_segments_left"))
        if left is None:
            return UNEVALUABLE, "the arriving Segments Left was not observed"
        if left <= 0 and self.spec["forwarding_basis"] != "encapsulation_policy":
            if self.catalogue_behaviour in ("uN", "uA"):
                return SATISFIED, ("SRH present; Segments Left is zero, which NEXT-CSID permits "
                                   "while the carrier still holds micro-SIDs")
            return CONTRADICTED, "the packet arrived with Segments Left zero"
        return SATISFIED, f"SRH present with Segments Left {left}"

    def _ev_segments_left_decrement(self):
        before, after = _int(self.e.get("before_segments_left")), _int(self.e.get("after_segments_left"))
        if before is None or after is None:
            return UNEVALUABLE, "Segments Left was not observed on both sides"
        if after == before - 1:
            return SATISFIED, f"Segments Left {before} -> {after}"
        return CONTRADICTED, f"Segments Left {before} -> {after}, which is not a decrement of one"

    def _ev_destination_is_indexed_segment(self):
        after = _int(self.e.get("after_segments_left"))
        segments = self.e.get("after_segment_list")
        destination = self.e.get("after_transport_da")
        if after is None or not segments or not destination:
            return UNEVALUABLE, "the outgoing SRH or destination was not observed"
        if not 0 <= after < len(segments):
            return CONTRADICTED, (f"Segments Left {after} does not index the {len(segments)}-entry "
                                  "outgoing segment list")
        indexed = segments[after]
        if _norm6(indexed) == _norm6(destination):
            return SATISFIED, f"destination {destination} equals Segment List[{after}]"
        return CONTRADICTED, (f"destination {destination}, but Segment List[{after}] is {indexed}")

    def _ev_segment_list_preserved(self):
        before, after = self.e.get("before_segment_list"), self.e.get("after_segment_list")
        if before is None and after is None:
            if self.catalogue_behaviour in ("uN", "uA"):
                return SATISFIED, ("no segment list is carried; the whole program is in the "
                                   "micro-SID carrier, so there is none to rewrite")
            return UNEVALUABLE, "no segment list was observed on either side"
        if before is None or after is None:
            return CONTRADICTED, (f"a segment list is present on one side only: "
                                  f"{before} -> {after}")
        if [_norm6(s) for s in before] != [_norm6(s) for s in after]:
            return CONTRADICTED, f"the segment list changed: {before} -> {after}"
        le_before, le_after = _int(self.e.get("before_last_entry")), _int(self.e.get("after_last_entry"))
        if le_before is not None and le_after is not None and le_before != le_after:
            return CONTRADICTED, f"Last Entry changed: {le_before} -> {le_after}"
        return SATISFIED, f"the {len(after)}-entry segment list and Last Entry are unchanged"

    def _ev_carrier_present_on_arrival(self):
        depth = _int(self.e.get("before_encapsulation_depth"))
        carrier = self.e.get("before_usid_carrier")
        if depth is None:
            return UNEVALUABLE, "the arriving encapsulation depth was not observed"
        if depth < 1:
            return CONTRADICTED, "the packet arrived with no SRv6 encapsulation"
        if not carrier:
            return CONTRADICTED, ("the packet arrived encapsulated, but its destination carries "
                                  "no micro-SID carrier")
        return SATISFIED, (f"encapsulated at depth {depth}, carrier {carrier}, active micro-SID "
                           f"{self.e.get('before_active_microsid')}")

    def _ev_encapsulation_retained(self):
        before = _int(self.e.get("before_encapsulation_depth"))
        after = _int(self.e.get("after_encapsulation_depth"))
        if before is None or after is None:
            return UNEVALUABLE, "the encapsulation depth was not observed on both sides"
        if after != before:
            return CONTRADICTED, f"encapsulation depth {before} -> {after}"
        if after < 1:
            return CONTRADICTED, "the packet is not inside an SRv6 encapsulation on departure"
        return SATISFIED, f"the SRv6 encapsulation is retained at depth {after}"

    def _ev_outer_encapsulation_removed(self):
        before = _int(self.e.get("before_encapsulation_depth"))
        after = _int(self.e.get("after_encapsulation_depth"))
        if before is None or after is None:
            return UNEVALUABLE, "the encapsulation depth was not observed on both sides"
        if before < 1:
            return CONTRADICTED, "the packet arrived with no SRv6 encapsulation to remove"
        if after != before - 1:
            return CONTRADICTED, f"encapsulation depth {before} -> {after}"
        if self.e.get("after_srh_present"):
            return CONTRADICTED, "an SRH is still present on the departing packet"
        carried_srh = bool(self.e.get("before_srh_present"))
        return SATISFIED, (f"encapsulation depth {before} -> {after}"
                           + ("; the outer header and its SRH are gone" if carried_srh
                              else "; the outer header is gone (the program carried no SRH)"))

    def _ev_srh_matches_declared_encoding(self):
        before = self.e.get("before_srh_present")
        after = self.e.get("after_srh_present")
        declared = self.expected.get("declared_srh_present")
        if before is None or after is None:
            return UNEVALUABLE, "the SRH state was not observed on both sides"
        if before:
            return CONTRADICTED, "an SRv6 header was already present on arrival"
        if declared is None:
            return (SATISFIED, "an SRH is present on departure") if after else (
                UNEVALUABLE, "no SRH is present on departure, and the declared model does not "
                             "say whether the representation needs one")
        if bool(after) == bool(declared):
            if declared:
                return SATISFIED, "no SRH on arrival, and the SRH the representation needs on departure"
            return SATISFIED, ("no SRH either side; the declared representation fits the whole "
                               "program into one micro-SID carrier and needs none")
        if declared:
            return CONTRADICTED, "the declared representation needs an SRH, and none was pushed"
        return CONTRADICTED, ("the declared representation needs no SRH, and one was pushed "
                              "anyway")

    def _ev_srh_retained(self):
        after = self.e.get("after_srh_present")
        if after is None:
            return UNEVALUABLE, "the outgoing SRH state was not observed"
        return (SATISFIED, "the SRH is still present") if after else (
            CONTRADICTED, "the SRH is absent on departure")

    def _ev_payload_preserved(self):
        before = _int(self.e.get("before_transport_payload_length"))
        after = _int(self.e.get("after_transport_payload_length"))
        if before is None or after is None:
            return UNEVALUABLE, "the encapsulated payload length was not observed on both sides"
        if before == after:
            return SATISFIED, f"payload length unchanged at {after}"
        return CONTRADICTED, f"payload length {before} -> {after}"

    def _ev_hop_limit_decrement(self):
        before = _int(self.e.get("before_transport_hop_limit"))
        after = _int(self.e.get("after_transport_hop_limit"))
        if before is None or after is None:
            return UNEVALUABLE, "the outer Hop Limit was not observed on both sides"
        if after == before - 1:
            return SATISFIED, f"Hop Limit {before} -> {after}"
        return CONTRADICTED, f"Hop Limit {before} -> {after}, which is not a decrement of one"

    def _ev_encapsulation_depth_unchanged(self):
        before = _int(self.e.get("before_encapsulation_depth"))
        after = _int(self.e.get("after_encapsulation_depth"))
        if before is None or after is None:
            return UNEVALUABLE, "the encapsulation depth was not observed on both sides"
        if before == after:
            return SATISFIED, f"encapsulation depth unchanged at {after}"
        return CONTRADICTED, f"encapsulation depth {before} -> {after}"

    # -- transformation, NEXT-CSID -------------------------------------
    def _ev_csid_next_sid_derivation(self):
        """RFC 9800 §4.1.1 defines two branches; either satisfies, neither fails silently."""
        before_carrier = self.e.get("before_usid_carrier")
        after_carrier = self.e.get("after_usid_carrier")
        before_position = _int(self.e.get("before_microsid_position"))
        after_position = _int(self.e.get("after_microsid_position"))

        # Branch A: the Argument is non-zero, so the carrier shifts left by one
        # CSID and the vacated low slots are zero-filled.
        if (before_carrier and after_carrier and before_position is not None
                and after_position is not None and after_position > before_position):
            shift = after_position - before_position
            expected = list(before_carrier[shift:]) + ["0000"] * shift
            if list(after_carrier) == expected:
                return SATISFIED, (f"carrier shifted left by {shift} slot(s) and zero-filled: "
                                   f"{before_carrier} -> {after_carrier}")
            return CONTRADICTED, (f"carrier {before_carrier} -> {after_carrier}, which is not a "
                                  f"zero-filled left shift by {shift} slot(s)")

        # Branch B: the Argument is zero, so the carrier is exhausted; Segments
        # Left decrements and Segment List[Segments Left] becomes the destination.
        before_left = _int(self.e.get("before_segments_left"))
        after_left = _int(self.e.get("after_segments_left"))
        segments = self.e.get("after_segment_list")
        destination = self.e.get("after_transport_da")
        if before_left is not None and after_left == (before_left - 1 if before_left is not None else None):
            if segments and destination and 0 <= after_left < len(segments):
                if _norm6(segments[after_left]) == _norm6(destination):
                    return SATISFIED, (f"the carrier was exhausted; Segments Left {before_left} -> "
                                       f"{after_left} and the destination is Segment List[{after_left}]")
                return CONTRADICTED, (f"Segments Left {before_left} -> {after_left} but the "
                                      f"destination {destination} is not Segment List[{after_left}] "
                                      f"= {segments[after_left]}")
            return UNEVALUABLE, "the outgoing segment list could not be indexed"
        if before_carrier is None or after_carrier is None:
            return UNEVALUABLE, "the micro-SID carrier was not observed on both sides"
        return CONTRADICTED, (f"neither NEXT-CSID branch is satisfied: carrier {before_carrier} -> "
                              f"{after_carrier}, Segments Left {before_left} -> {after_left}")

    def _ev_locator_block_preserved(self):
        before, after = self.e.get("before_transport_da"), self.e.get("after_transport_da")
        block_before, block_after = self.e.get("before_usid_block"), self.e.get("after_usid_block")
        if block_before is not None and block_after is not None:
            if block_before == block_after:
                return SATISFIED, f"Locator-Block unchanged at {block_before}"
            return CONTRADICTED, f"Locator-Block {block_before} -> {block_after}"
        if not before or not after:
            return UNEVALUABLE, "the destination was not observed on both sides"
        # Fall back to the first 32 bits, which is the Locator-Block length this
        # laboratory allocates for both representations.
        if _prefix32(before) == _prefix32(after):
            return SATISFIED, f"the leading 32 bits of the destination are unchanged ({_prefix32(before)})"
        return CONTRADICTED, (f"the leading 32 bits changed: {_prefix32(before)} -> {_prefix32(after)}")

    # -- transformation, decapsulation ---------------------------------
    def _ev_packet_length_shrinks_by_outer_header(self):
        before = _int(self.e.get("before_transport_packet_length"))
        after = _int(self.e.get("after_transport_packet_length"))
        overhead = _int(self.e.get("before_encapsulation_overhead_bytes"))
        if before is None or after is None:
            return UNEVALUABLE, "the packet length was not observed on both sides"
        if after >= before:
            return CONTRADICTED, f"packet length {before} -> {after}, which is not a shrink"
        if overhead is None:
            return UNEVALUABLE, (f"packet length {before} -> {after}, but the size of the removed "
                                 "outer encapsulation was not measured, so the shrink cannot be "
                                 "shown to be exactly the outer header")
        if before - after != overhead:
            return CONTRADICTED, (f"packet length {before} -> {after} is a shrink of "
                                  f"{before - after} bytes; the outer encapsulation measured "
                                  f"{overhead} bytes")
        return SATISFIED, f"packet length {before} -> {after}, exactly the {overhead}-byte outer header"

    def _ev_inner_packet_exposed(self):
        inner = self.e.get("before_payload_da")
        after = self.e.get("after_transport_da")
        if not inner or not after:
            return UNEVALUABLE, "the encapsulated destination or the departing destination was not observed"
        if _norm6(inner) == _norm6(after):
            return SATISFIED, f"the departing destination {after} is the encapsulated destination"
        return CONTRADICTED, (f"the encapsulated destination was {inner}; the packet departed "
                              f"towards {after}")

    # -- transformation, encapsulation ---------------------------------
    def _ev_encapsulation_added(self):
        before = _int(self.e.get("before_encapsulation_depth"))
        after = _int(self.e.get("after_encapsulation_depth"))
        if before is None or after is None:
            return UNEVALUABLE, "the encapsulation depth was not observed on both sides"
        if after == before + 1:
            return SATISFIED, f"encapsulation depth {before} -> {after}"
        return CONTRADICTED, f"encapsulation depth {before} -> {after}"

    def _ev_packet_length_grows_by_outer_header(self):
        before = _int(self.e.get("before_transport_packet_length"))
        after = _int(self.e.get("after_transport_packet_length"))
        overhead = _int(self.e.get("after_encapsulation_overhead_bytes"))
        if before is None or after is None:
            return UNEVALUABLE, "the packet length was not observed on both sides"
        if after <= before:
            return CONTRADICTED, f"packet length {before} -> {after}, which is not growth"
        if overhead is None:
            return UNEVALUABLE, (f"packet length {before} -> {after}, but the size of the pushed "
                                 "outer encapsulation was not measured")
        if after - before != overhead:
            return CONTRADICTED, (f"packet length {before} -> {after} grows by {after - before} "
                                  f"bytes; the pushed encapsulation measured {overhead} bytes")
        return SATISFIED, f"packet length {before} -> {after}, exactly the {overhead}-byte outer header"

    def _ev_inner_packet_preserved(self):
        pairs = [(self.e.get("before_transport_da"), self.e.get("after_payload_da"), "destination"),
                 (self.e.get("before_transport_sa"), self.e.get("after_payload_sa"), "source")]
        for before, after, name in pairs:
            if not before or not after:
                return UNEVALUABLE, f"the {name} was not observed on both sides"
            if _norm6(before) != _norm6(after):
                return CONTRADICTED, (f"the arriving {name} was {before}; the encapsulated "
                                      f"{name} is {after}")
        return SATISFIED, ("the arriving source and destination are carried through as the "
                           "encapsulated packet")

    def _ev_outer_destination_is_first_segment(self):
        first = self.expected.get("first_segment")
        after = self.e.get("after_transport_da")
        if not first or not after:
            return UNEVALUABLE, "the declared first segment or the outer destination is not available"
        if _norm6(first) == _norm6(after):
            return SATISFIED, f"the outer destination {after} is the declared first segment"
        return CONTRADICTED, (f"the declared first segment is {first}; the outer destination is {after}")

    def _ev_segment_list_is_declared_program(self):
        declared = self.expected.get("declared_segment_list")
        observed = self.e.get("after_segment_list")
        if declared is None:
            if self.expected.get("declared_srh_present") is False and observed is None:
                return SATISFIED, ("the declared representation pushes no segment list, and none "
                                   "was pushed; the program is carried in the destination address")
            return UNEVALUABLE, "the declared segment list is not available from the expected model"
        if observed is None:
            return CONTRADICTED, ("no segment list is present on the encapsulated packet, but the "
                                  f"declared program encodes {len(declared)} segment(s)")
        if [_norm6(s) for s in declared] == [_norm6(s) for s in observed]:
            return SATISFIED, f"the pushed segment list is the declared {len(declared)}-segment program"
        return CONTRADICTED, (f"the declared program encodes {declared}; the pushed segment list "
                              f"is {observed}")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

@lru_cache(maxsize=4096)
def _lookup(node_state: Path, node: str, destination: str):
    """Longest-prefix match for *destination* in *node*'s archived routing table.

    Reuses Experiment 1's own matcher so the two stages read the archived table
    the same way; only the source of the answer differs.
    """
    directory = Path(node_state) / node
    if not directory.is_dir():
        return None
    return _raw_forwarding_entry(directory, destination)


def _roll_up(outcomes, ids, ok, bad, unknown):
    if not ids:
        return unknown
    values = [outcomes[i][0] for i in ids if i in outcomes]
    if not values:
        return unknown
    if any(v == CONTRADICTED for v in values):
        return bad
    if any(v == UNEVALUABLE for v in values):
        return unknown
    return ok


def _row(base, extra, criteria, outcomes, satisfied=0, total=0):
    row = dict(base)
    row.setdefault("Observed_Node", "")
    row.setdefault("Ingress_Interface", "")
    row.setdefault("Egress_Interface", "")
    row.setdefault("Arriving_SID", "")
    row.setdefault("Departing_Destination", "")
    row.setdefault("Before_State", "")
    row.setdefault("After_State", "")
    row.setdefault("Alternative_Mechanism_Possible", "NO")
    row.setdefault("EXP1_Evidence_Status", "")
    row.setdefault("Event_ID", "")
    row.update(extra)
    row["Mandatory_Criteria_Total"] = total or len(criteria)
    row["Mandatory_Criteria_Satisfied"] = satisfied
    denominator = row["Mandatory_Criteria_Total"]
    row["Match_Score_Percent"] = round(satisfied / denominator * 100, 2) if denominator else 0.0
    for criterion in criteria:
        outcome, detail = outcomes.get(criterion["id"], (UNEVALUABLE, "not evaluated"))
        row[f"crit::{criterion['id']}"] = outcome
        row[f"obs::{criterion['id']}"] = detail
    return row


def _observed_behaviour(event, spec):
    transition = event.get("observed_transition")
    if transition in spec["observable_transitions"]:
        return f"{transition} (consistent with {spec['title']})"
    return f"{transition} (not a signature of {spec['title']})"


def _state(event, side):
    keys = ("transport_da", "transport_hop_limit", "srh_present", "segments_left",
            "transport_packet_length", "encapsulation_depth")
    parts = []
    for key in keys:
        value = event.get(f"{side}_{key}")
        parts.append(f"{key}={value}")
    return "; ".join(parts)


def _fmt_args(arguments):
    return "; ".join(f"{k}={v}" for k, v in sorted((arguments or {}).items())) or "none"


def _int(value):
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _norm6(address):
    if address is None:
        return None
    try:
        import ipaddress
        return str(ipaddress.IPv6Address(address))
    except Exception:
        return str(address)


def _prefix32(address):
    try:
        import ipaddress
        packed = ipaddress.IPv6Address(address).packed
        return ":".join(f"{packed[i]:02x}{packed[i + 1]:02x}" for i in (0, 2))
    except Exception:
        return None
