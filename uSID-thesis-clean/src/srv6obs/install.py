"""Stage 4: install the declared program into the lab.

This stage owns the headend encapsulation policy. It renders the policy from
``rep(P, E)`` — the representation stage 2 derived from the declared program —
issues it at the headend, and then reads the running node back and refuses to
let the run proceed unless what is installed is what was declared. Rendering
and confirming are kept apart deliberately: the confirmation reads the node,
never the value this module just computed, so a policy that failed to take
effect is caught rather than assumed.

It never reads a captured packet, and it never opens ``raw/`` or ``derived/``.

Encapsulation mode
------------------
The two representations are installed in different Linux seg6 modes, because
the two size predictions in the thesis describe different modes:

    classic  ``mode encap``      every one of the n segments is carried in the
                                 SRH, which is what Eq. 4.5 (L_srh = 8 + 16n)
                                 measures.

    usid     ``mode encap.red``  the active carrier lives in the Destination
                                 Address and is omitted from the SRH, so only
                                 the m-1 remaining carriers occupy header
                                 space — exactly Eq. 4.6
                                 (L_srh = 0 for m = 1, else 8 + 16(m-1)).

Installing uSID in the non-reduced ``mode encap`` emits an SRH holding a copy
of the active carrier, which contradicts Eq. 4.6 at every m and makes step 1
of every uSID run FAIL on a substrate artefact rather than on an observation
about SRv6. Author decision D1, 2026-08-25
(ai_workbench/AUDIT_AND_REPAIR_PLAN.md §9).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from srv6obs.lab import NodeCommandError, container_name, run_in_node


class InstallError(RuntimeError):
    """The declared program could not be installed, or is not realised by the lab."""


#: Linux seg6 encapsulation mode per representation. See the module docstring.
ENCAP_MODE = {"classic": "encap", "usid": "encap.red"}

#: Fault conditions this stage knows how to render. Every other condition defined
#: in policies mutates node-local state and is refused here rather
#: than being silently archived as a baseline under a fault label.
SUPPORTED_FAULTS = ("none", "removed_observation_point", "incorrect_sid")


def declared_segments(representation: str, representation_doc: dict[str, Any]) -> list[str]:
    """The segment list ``rep(P, E)`` puts on the wire, in configured order.

    For ``classic`` this is the n full 128-bit SIDs. For ``usid`` it is the m
    carriers, the first of which the kernel moves into the Destination Address
    under ``encap.red``.
    """
    if representation == "classic":
        return list(representation_doc["segment_list"])
    if representation == "usid":
        return [carrier["destination_address"] for carrier in representation_doc["carriers"]]
    raise InstallError(f"unsupported representation {representation!r}")


def corrupt_first_segment(segments: list[str], allocation: dict[str, Any],
                          representation: str, avoid_nodes: set[str]) -> tuple[list[str], str]:
    """Replace the first segment with a *routable* SID naming the wrong node.

    Table 4.3's `incorrect_sid` discriminates a **behavioural deviation**: the
    program executes, but not the program that was declared. That requires the
    substituted segment to name a node that really exists and really has the
    local SID installed, so the packet is forwarded and the deviation becomes
    readable in downstream captures as a Destination Address the expected model
    excludes.

    An earlier version of this function set the node field to ``00ff``, which
    catalogue/sid_allocation.yaml assigns to no node. That is unroutable: the
    kernel drops the packet at encapsulation and emits nothing, so no evidence
    of any transition exists and every required parameter is ``U`` — which
    Eq. 4.15 makes INCONCLUSIVE, not FAIL. The observation is retained as a
    finding (a black-hole SID is indistinguishable, in a passive evidence set,
    from a removed observation point) but it does not realise Table 4.3's
    behavioural-deviation row, so the mutation was corrected.

    *avoid_nodes* are the nodes the declared program already names; the
    substitute is drawn from outside that set so the deviation is unambiguous.
    """
    if not segments:
        raise InstallError("cannot inject incorrect_sid into an empty segment list")
    encoding = allocation["representations"][representation]
    locator = encoding["locator_block"].split("::", 1)[0]
    default_function = allocation["behaviour_aliases"][representation][
        allocation["default_behaviour"]
    ]
    candidates = [
        (name, identifier) for name, identifier in allocation["nodes"].items()
        if name not in avoid_nodes
    ]
    if not candidates:
        raise InstallError(
            "every node the laboratory declares is already named by this program, so no "
            "routable substitute exists that would be an unambiguous deviation"
        )
    node, identifier = sorted(candidates)[0]
    if representation == "classic":
        wrong = f"{locator}:{identifier}:{default_function}:0:0:0:0"
    else:
        wrong = f"{locator}:{identifier}::"
    ipaddress.IPv6Address(wrong)
    return [wrong] + segments[1:], node


def headend_policy_command(destination: str, representation: str, segments: list[str],
                           egress_interface: str) -> list[str]:
    """Render the ``ip -6 route`` command that installs the headend policy.

    ``replace`` rather than ``add`` so a run is idempotent and does not depend
    on whether a previous run's policy is still present.
    """
    mode = ENCAP_MODE.get(representation)
    if mode is None:
        raise InstallError(f"unsupported representation {representation!r}")
    return [
        "ip", "-6", "route", "replace", f"{destination}/128",
        "encap", "seg6", "mode", mode,
        "segs", ",".join(segments),
        "dev", egress_interface,
    ]


def _encap_segment_list(command_output: str) -> list[str] | None:
    """Parse the segment list out of ``ip -6 route show`` seg6-encap output.

    iproute2 accepts the list comma-separated on the command line but prints it
    **space-separated** inside brackets, in the order it was configured:

        fc00:1000:1213::10 encap seg6 mode encap segs 3 [ s1 s2 s3 ] dev eth2

    Splitting on commas alone returns one run-together string, which then fails
    to parse as an address. Both separators are accepted here so a program of
    any length reads back correctly.
    """
    if "encap seg6 " not in command_output:
        return None
    start = command_output.find("[")
    end = command_output.find("]")
    if start == -1 or end == -1 or end < start:
        return None
    inner = command_output[start + 1:end].replace(",", " ")
    return [segment for segment in inner.split() if segment]


def _encap_mode(command_output: str) -> str | None:
    """Parse the seg6 encapsulation mode out of ``ip -6 route show`` output."""
    marker = "encap seg6 mode "
    index = command_output.find(marker)
    if index == -1:
        return None
    return command_output[index + len(marker):].split()[0]


def _as_address(value: str) -> ipaddress.IPv6Address:
    """Canonicalise a NEXT-CSID/classic destination for comparison.

    The kernel prints uSID carriers compressed (``fcbb:3000:7:6:10:100::``);
    the declared representation writes fully-padded hex groups
    (``fcbb:3000:0007:0006:0010:0100::``). Both name the same address.
    """
    return ipaddress.IPv6Address(value.strip())


def install_program(
    topology_prefix: str,
    headend: str,
    destination: str,
    representation: str,
    representation_doc: dict[str, Any],
    egress_interface: str,
    fault_condition: str,
    allocation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Install the headend policy, then read the node back and confirm it.

    Returns a record for ``installed/apply.log``. Raises :class:`InstallError`
    if the policy cannot be issued, or if what the running lab reports does not
    match what was declared — which fails the run per ARCHITECTURE.md §2
    stage 4.
    """
    if fault_condition not in SUPPORTED_FAULTS:
        raise InstallError(
            f"fault condition {fault_condition!r} has no installer mutation implemented in "
            "this stage. It mutates node-local state (a local SID, a behaviour association "
            "or a FIB entry) away from the headend, which this stage does not own and "
            "cannot roll back. A run declaring it is refused rather than archived as a "
            f"baseline under a fault label. Supported here: {', '.join(SUPPORTED_FAULTS)}."
        )

    container = container_name(topology_prefix, headend)
    declared = declared_segments(representation, representation_doc)

    # `removed_observation_point` is an evidence-limitation condition: nothing
    # about the network changes, so the installed state must still be the
    # declared program exactly. Its mutation is applied to the observation plan
    # at stage 1, not here.
    if fault_condition == "incorrect_sid":
        program_nodes = {
            slot["node"] for carrier in representation_doc.get("carriers", [])
            for slot in carrier.get("slots", [])
        } or set()
        program_nodes |= {
            instruction["node"]
            for instruction in representation_doc.get("program", {}).get("instructions", [])
        }
        program_nodes.add(headend)
        to_install, wrong_node = corrupt_first_segment(
            declared, allocation, representation, program_nodes
        )
        mutation = {
            "fault": "incorrect_sid",
            "class": "network_fault",
            "declared_first_segment": declared[0],
            "installed_first_segment": to_install[0],
            "substituted_node": wrong_node,
            "basis": "Table 4.3, behavioural deviation: a routable SID naming a node the "
                     "declared program does not, so the program executes but not the one "
                     "declared, and the deviation is readable downstream.",
        }
    else:
        to_install = declared
        mutation = None

    command = headend_policy_command(destination, representation, to_install, egress_interface)
    try:
        applied = run_in_node(container, command, check=True)
    except NodeCommandError as exc:
        raise InstallError(f"could not install the headend policy at {headend}: {exc}") from exc

    show = ["ip", "-6", "route", "show", f"{destination}/128"]
    try:
        result = run_in_node(container, show, check=True)
    except NodeCommandError as exc:
        raise InstallError(f"could not query the headend's forwarding table: {exc}") from exc

    installed = _encap_segment_list(result.stdout)
    installed_mode = _encap_mode(result.stdout)
    expected_mode = ENCAP_MODE[representation]

    try:
        matches = (
            installed is not None
            and [_as_address(s) for s in installed] == [_as_address(s) for s in to_install]
        )
    except ValueError as exc:
        raise InstallError(
            f"{container}: could not read the installed segment list out of "
            f"{result.stdout.strip()!r}: {exc}"
        ) from exc
    if not matches:
        raise InstallError(
            f"{container}: installed segment list {installed!r} does not match "
            f"the intended list {to_install!r} for {destination}/128"
        )
    if installed_mode != expected_mode:
        raise InstallError(
            f"{container}: headend is in seg6 mode {installed_mode!r} but representation "
            f"{representation!r} requires {expected_mode!r} (author decision D1). Eq. "
            f"{'4.5' if representation == 'classic' else '4.6'} does not describe the "
            "installed mode, so the run would compare a prediction against a substrate "
            "it does not model."
        )

    return {
        "action": "install_headend_policy",
        "node": headend,
        "container": container,
        "representation": representation,
        "encapsulation_mode": expected_mode,
        "mode_rationale": (
            "classic uses `mode encap` so all n segments occupy the SRH (Eq. 4.5); "
            "usid uses `mode encap.red` so only the m-1 non-active carriers do (Eq. 4.6). "
            "Author decision D1."
        ),
        "install_command": " ".join(command),
        "install_stdout": applied.stdout,
        "confirm_command": " ".join(show),
        "raw_output": result.stdout,
        "declared_segments": declared,
        "intended_segments": to_install,
        "installed_segments": installed,
        "installed_mode": installed_mode,
        "fault_mutation": mutation,
        "match": True,
    }


def main() -> None:
    raise NotImplementedError(
        "install.py has no standalone CLI; it is called from srv6obs.run as part of one run"
    )


if __name__ == "__main__":
    main()
