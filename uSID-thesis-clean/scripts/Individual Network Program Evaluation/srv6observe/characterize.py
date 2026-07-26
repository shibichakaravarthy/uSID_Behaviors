"""characterize.py — CHARACTERIZE stage (expectation-blind).

Reads ONLY the two pcaps and describes how the packet evolved from
ingress to egress. It never reads the behavior's `expect:` block — the
description of *what happened* is produced independently of what we hoped
would happen, so a reader can audit the observation on its own. This
module and verify.py are separate on purpose: describing and judging are
two different claims.

Dissection uses Scapy (native SRv6). Only ICMPv6 Echo *requests*
participate (replies are a different layer), so the destination's
replies cannot pollute the egress pairing.

Probe identity: a captured probe is identified by the 4-tuple

    (icmp_id, icmp_seq, inner_src, inner_dst)

The flow addresses are part of the matching identity itself, not a
validation applied after an (id, seq) lookup — two unrelated flows that
happen to share an (id, seq) can never be paired in the first place.
This identity is valid for the behavior catalogue exercised in this lab
(BH001-BH008): the innermost src/dst is invariant end-to-end (untouched
under encapsulation; exposed unchanged by decapsulation). A behavior
that rewrote the inner flow would need a different identity and is out
of scope here.

Probe ownership: each probe is injected with its own ICMPv6 Echo
identifier (traffic.py assigns BASE + index). A captured frame belongs
to a probe iff its icmp_id equals that probe's assigned id. Frame
counts, anomalies and pairings are therefore computed over that probe's
frames alone — a capture containing several probes cannot leak one
probe's evolution into another probe's record.

Duplicate frames for the same identity on one side (mirrored traffic,
capture duplication, retransmission) make the pairing ambiguous; such
keys are excluded from evolution and surfaced as an anomaly (fail
closed), never silently overwritten. If exclusions leave a probe with
frames on both sides but no acceptable pairs, the probe's observation
status is `invalid_observation` — distinct from `no_egress`, which is a
legitimate finding (the probe was seen entering and never leaving).

Every matched pair is inspected (not just the first), so intermittent
behaviour shows up as an inconsistency marker on the affected field
rather than being silently averaged away. Decapsulation is detected
structurally (the outer IPv6+SRH is gone and the egress DA equals the
ingress inner destination). This structural rule covers the decap
behaviors exercised in this lab (uDT6/uDX6-style: outer removed, inner
exposed); it is a heuristic, not a general decap oracle, and is
documented as such.
"""

import hashlib

# pyrefly: ignore [missing-import]
from scapy.utils import rdpcap
# pyrefly: ignore [missing-import]
from scapy.layers.inet6 import (IPv6, ICMPv6EchoRequest,
                                IPv6ExtHdrSegmentRouting, IPerror6)

#: identity selectors used when a probe does not override `identity:`
DEFAULT_SELECTORS = ("icmp.id", "icmp.seq", "inner.src", "inner.dst")

#: every selector this stage knows how to evaluate. An unknown selector
#: is a configuration error and must abort, not silently degrade the
#: identity to a tuple of Nones (which would collapse unrelated frames
#: onto a single key and fabricate pairings).
_SELECTOR_FIELD = {
    "icmp.id": "icmp_id",
    "icmp.seq": "icmp_seq",
    "inner.src": "inner_src",
    "inner.dst": "inner_dst",
    "outer.src": "outer_src",
    "outer.dst": "outer_dst",
}

_DECAP_METHODS = ("default", "outer_removed")


def _describe(pkt) -> dict:
    """The observed fields of one captured frame (no interpretation).

    Raises ValueError for frames that do not carry the structure this
    stage observes (no IPv6 layer); the caller counts these rather than
    letting them vanish.
    """
    ipv6s, n = [], 1
    while True:
        layer = pkt.getlayer(IPv6, n)
        if layer is None:
            break
        ipv6s.append(layer)
        n += 1
    if not ipv6s:
        raise ValueError("frame carries no IPv6 layer")
    outer, inner = ipv6s[0], ipv6s[-1]
    srh = pkt.getlayer(IPv6ExtHdrSegmentRouting)
    return {
        "outer_src": outer.src,
        "outer_dst": outer.dst,
        "hop_limit": int(outer.hlim),
        "ipv6_depth": len(ipv6s),           # 2 = encapsulated, 1 = decapsulated
        "inner_src": inner.src,
        "inner_dst": inner.dst,
        "srh": None if srh is None else {
            "segments": [str(a) for a in srh.addresses],
            "segments_left": int(srh.segleft),
        },
        # Hash from the innermost payload (ICMPv6 Echo onward), NOT the
        # inner IPv6 header: after decapsulation the inner header becomes
        # the outer header and its hop limit is decremented in transit,
        # which must not count as a payload change.
        "payload_sha256": hashlib.sha256(bytes(inner.payload)).hexdigest(),
    }


def _validate_selectors(selectors, where: str) -> tuple:
    """Reject unknown or empty selector lists loudly (fail closed).

    Silently mapping an unknown selector to None would give every frame
    the same value in that key position, merging distinct probes into a
    single identity — an observation error that would look like clean
    data in the report.
    """
    selectors = tuple(selectors)
    if not selectors:
        raise ValueError(f"{where}: identity selector list is empty")
    unknown = [s for s in selectors if s not in _SELECTOR_FIELD]
    if unknown:
        raise ValueError(
            f"{where}: unknown identity selector(s) {unknown}; known "
            f"selectors are {sorted(_SELECTOR_FIELD)}")
    return selectors


def _dissect(pkts) -> tuple:
    """Dissect one capture exactly once.

    Returns (descs, malformed_ids) where `malformed_ids` holds the ICMP
    identifier of each echo-request frame that could not be dissected, so
    a malformed frame is charged to the probe that owns it rather than to
    the capture as a whole.
    """
    descs, malformed_ids = [], []
    for pkt in pkts:
        if not pkt.haslayer(ICMPv6EchoRequest):
            continue
        if pkt.haslayer(IPerror6):
            continue
        echo = pkt[ICMPv6EchoRequest]
        try:
            desc = _describe(pkt)
        except Exception:
            try:
                malformed_ids.append(int(echo.id))
            except Exception:
                malformed_ids.append(None)     # not attributable to a probe
            continue
        try:
            desc["icmp_id"] = int(echo.id)
            desc["icmp_seq"] = int(echo.seq)
        except Exception:
            malformed_ids.append(None)
            continue
        descs.append(desc)
    return descs, malformed_ids


def _index(descs, selectors, icmp_id) -> dict:
    """Index only the frames carrying this probe's ICMP identifier.

    Restricting to the probe's own identifier is what keeps one probe's
    frames out of another probe's record. Without it, frame counts,
    anomalies and pairings would be computed over the whole capture and a
    multi-probe behavior could report one probe's evolution under another
    probe's name.
    """
    idx = {}
    for desc in descs:
        if desc["icmp_id"] != icmp_id:
            continue
        key = tuple(desc.get(_SELECTOR_FIELD[s]) for s in selectors)
        idx.setdefault(key, []).append(desc)
    return idx


def _is_decapsulated(i, e, method: str) -> bool:
    """Structural decapsulation test (heuristic; see module docstring)."""
    if method == "outer_removed":
        return i["ipv6_depth"] > e["ipv6_depth"]
    if method == "default":
        return (i["ipv6_depth"] > e["ipv6_depth"]
                and e["outer_dst"] == i["inner_dst"])
    raise ValueError(f"unknown decap_detection method {method!r} "
                     f"(known: {list(_DECAP_METHODS)})")


def _pair_facts(i: dict, e: dict, decap_method: str) -> dict:
    """The decision-relevant facts for one ingress/egress pair. Two pairs
    are 'consistent' iff these dicts are equal. Only semantic fields
    belong here — never timestamps or other per-frame incidentals, or
    every run would be declared inconsistent."""
    return {
        "outer_src": (i["outer_src"], e["outer_src"]),
        "outer_dst": (i["outer_dst"], e["outer_dst"]),
        "hop_limit": (i["hop_limit"], e["hop_limit"]),
        "srh_ingress": i["srh"],
        "srh_egress": e["srh"],
        "sl": (i["srh"]["segments_left"] if i["srh"] else None,
               e["srh"]["segments_left"] if e["srh"] else None),
        "payload_identical": i["payload_sha256"] == e["payload_sha256"],
        "decapsulated": _is_decapsulated(i, e, decap_method),
    }


def _distinct(values) -> list:
    """Order-preserving de-duplication for values that may be unhashable
    (the SRH facts are dicts)."""
    out = []
    for v in values:
        if v not in out:
            out.append(v)
    return out


def _evolution(pairs, decap_method: str) -> dict:
    """Aggregate every matched pair into one evolution.

    A field that was identical across all pairs is reported as a scalar.
    A field that differed carries an {"inconsistent": [...]} marker
    listing every observed value, so a non-repeatable behaviour cannot be
    rendered as a single clean value and cannot pass verification —
    checks.py treats the marker as a failure.
    """
    if not pairs:
        raise ValueError("_evolution requires at least one matched pair")
    facts = [_pair_facts(i, e, decap_method) for i, e in pairs]
    f0 = facts[0]
    varied = sorted(k for k in f0 if any(f[k] != f0[k] for f in facts))

    def field(name):
        if name not in varied:
            return f0[name]
        return {"inconsistent": _distinct([f[name] for f in facts])}

    def as_pair(name):
        """Render a two-element (ingress, egress) fact for the report."""
        v = field(name)
        return [v, v] if isinstance(v, dict) else list(v)

    hop = field("hop_limit")
    hop_delta = hop if isinstance(hop, dict) else hop[1] - hop[0]

    sl = field("sl")
    if isinstance(sl, dict):
        sl_delta = sl
    else:
        sl_delta = (sl[1] - sl[0]) if None not in sl else None

    return {
        "outer_src": as_pair("outer_src"),
        "outer_dst": as_pair("outer_dst"),
        "hop_limit": as_pair("hop_limit"),
        "hop_limit_delta": hop_delta,
        "srh_ingress": field("srh_ingress"),
        "srh_egress": field("srh_egress"),
        "sl_delta": sl_delta,
        "payload_identical": field("payload_identical"),
        "decapsulated": field("decapsulated"),
        "consistent": not varied,
        "inconsistent_fields": varied,
    }


def _no_pair_evolution(i0) -> dict:
    """Evolution shape for a probe with no acceptable pairs (dropped, or
    an invalid observation). Same keys as _evolution so consumers always
    see one shape."""
    return {
        "outer_src": [i0["outer_src"] if i0 else None, None],
        "outer_dst": [i0["outer_dst"] if i0 else None, None],
        "hop_limit": [i0["hop_limit"] if i0 else None, None],
        "hop_limit_delta": None,
        "srh_ingress": i0["srh"] if i0 else None,
        "srh_egress": None,
        "sl_delta": None,
        "payload_identical": False,
        "decapsulated": False,
        "consistent": True,
        "inconsistent_fields": [],
    }


def _status(pairs, seen_in, seen_out, excluded) -> str:
    """Classify what kind of observation this probe produced.

    observed            -> at least one acceptable ingress/egress pair
    not_seen            -> the probe appears in neither capture
    no_egress           -> seen entering, never seen leaving, and nothing
                           was excluded; the absent egress is a genuine
                           finding (the packet was dropped)
    invalid_observation -> frames exist but exclusions (duplicates,
                           ambiguity, malformed frames) left nothing
                           pairable; the capture cannot support a claim
                           either way

    `no_egress` is returned only for an otherwise clean observation. When
    frames were excluded, an empty egress side may be an artefact of the
    exclusion rather than a drop, and reporting a drop would overstate
    the evidence.
    """
    if pairs:
        return "observed"
    if excluded:
        return "invalid_observation"
    if seen_in == 0 and seen_out == 0:
        return "not_seen"
    if seen_out == 0:
        return "no_egress"
    return "invalid_observation"


def _quality(anomalies) -> str:
    """Orthogonal to observation_status: was the observation clean or did
    anomalies affect it? A probe can be `observed` (a usable pair exists)
    yet `degraded` (e.g. some frames were excluded as duplicates), which
    `observation_status` alone would hide. This stays a two-value axis on
    purpose — the anomalies list already carries the detail."""
    return "degraded" if anomalies else "clean"


def characterize(out_dir, probes: dict) -> dict:
    """`probes` maps name -> {"icmp_id": int, "count": int, ...}.

    For each probe, describe the ingress->egress evolution over ALL
    matched pairs belonging to that probe. The `evolution` value is the
    packet-evolution finding the phase is built around. Each record
    carries `observation_status` (see _status), `observation_quality`
    (clean/degraded — orthogonal to status), and an `anomalies` list
    naming every observation irregularity (duplicates, identity
    collisions, excess frames, malformed frames).

    Both captures are dissected exactly once; the per-probe indices are
    projections of that single dissection restricted to the probe's own
    ICMP identifier.
    """
    ingress_descs, malformed_in = _dissect(
        rdpcap(str(out_dir / "ingress.pcap")))
    egress_descs, malformed_out = _dissect(
        rdpcap(str(out_dir / "egress.pcap")))

    # Frames that could not be attributed to any probe are reported once,
    # against the run, rather than repeated under every probe.
    unattributable = sum(1 for i in malformed_in + malformed_out if i is None)

    seen_ids, results = set(), {}
    for name, spec in probes.items():
        if "icmp_id" not in spec:
            raise ValueError(f"probe {name!r} has no icmp_id; frames cannot "
                             f"be attributed to it")
        icmp_id = spec["icmp_id"]
        if icmp_id in seen_ids:
            raise ValueError(
                f"probe {name!r} reuses icmp_id {icmp_id:#x}; probe "
                f"identifiers must be unique or captured frames cannot be "
                f"attributed to a single probe")
        seen_ids.add(icmp_id)

        injected = spec.get("count", 1)
        selectors = _validate_selectors(
            spec.get("identity") or DEFAULT_SELECTORS, f"probe {name!r}")
        decap_method = spec.get("decap_detection", "default")
        if decap_method not in _DECAP_METHODS:
            raise ValueError(
                f"probe {name!r}: unknown decap_detection "
                f"{decap_method!r} (known: {list(_DECAP_METHODS)})")

        ingress_idx = _index(ingress_descs, selectors, icmp_id)
        egress_idx = _index(egress_descs, selectors, icmp_id)
        keys = sorted(set(ingress_idx) | set(egress_idx), key=repr)

        # Identity collisions only mean something when (id, seq) leads the
        # selector list AND further fields exist for it to collide against.
        collisions = 0
        if selectors[:2] == ("icmp.id", "icmp.seq") and len(selectors) > 2:
            flows_per_idseq = {}
            for k in keys:
                flows_per_idseq.setdefault(k[:2], set()).add(k[2:])
            collisions = sum(1 for v in flows_per_idseq.values() if len(v) > 1)

        pairs, anomalies = [], []
        seen_in = seen_out = dup_keys = 0
        first_ingress = None
        for k in keys:
            ins = ingress_idx.get(k, [])
            egs = egress_idx.get(k, [])
            seen_in += len(ins)
            seen_out += len(egs)
            if ins and first_ingress is None:
                first_ingress = ins[0]
            if len(ins) > 1 or len(egs) > 1:
                dup_keys += 1
                continue
            if ins and egs:
                pairs.append((ins[0], egs[0]))

        mal_in = sum(1 for i in malformed_in if i == icmp_id)
        mal_out = sum(1 for i in malformed_out if i == icmp_id)

        if dup_keys:
            anomalies.append(
                f"{dup_keys} probe identit(ies) had duplicate frames on one "
                f"side and were excluded from pairing")
        if collisions:
            anomalies.append(
                f"{collisions} (id,seq) value(s) were shared by more than one "
                f"flow; foreign-flow frames were not paired")
        if seen_in > injected:
            anomalies.append(
                f"ingress saw {seen_in} frames but only {injected} were injected")
        if seen_out > injected:
            anomalies.append(
                f"egress saw {seen_out} frames but only {injected} were injected")
        if mal_in:
            anomalies.append(
                f"ingress capture contained {mal_in} echo frame(s) for this "
                f"probe that could not be dissected")
        if mal_out:
            anomalies.append(
                f"egress capture contained {mal_out} echo frame(s) for this "
                f"probe that could not be dissected")

        excluded = bool(dup_keys or mal_in or mal_out)
        evo = (_evolution(pairs, decap_method) if pairs
               else _no_pair_evolution(first_ingress))

        results[name] = {
            "injected": injected,
            "icmp_id": icmp_id,
            "ingress_frames": seen_in,
            "egress_frames": seen_out,
            "matched_pairs": len(pairs),
            "egress_seen": seen_out > 0,
            "observation_status": _status(pairs, seen_in, seen_out, excluded),
            "observation_quality": _quality(anomalies),
            "anomalies": anomalies,
            "evolution": evo,
            "identity_selectors": list(selectors),
            "decap_method": decap_method,
            "unattributable_frames": unattributable,
        }
    return results