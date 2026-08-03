"""Specification validator for the network program definitions.

A program definition is admitted for execution only if it is well-formed in
two independent senses:

  specification constraints  the program is expressible under RFC 9800 /
                             RFC 8986 / RFC 8754 — the locator lies in the
                             lab block and is the right length, the flavor
                             is defined for the behavior, CSID 0000 is not
                             claimed, unused Argument bits are zero, no
                             non-zero CSID follows the end marker, and
                             Segments Left does not exceed Last Entry;

  experiment completeness    the program states what experiment it defines —
                             objective, topology, source and destination —
                             and its declared source agrees with the node the
                             probe is actually injected from.

Both are checked before deployment, so a definition that could not describe a
valid experiment is rejected rather than executed and interpreted afterwards.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path

from .catalog import behavior_files, load_behavior
from .lab import ROOT, load_lab


FRR_STATIC_SIDS = {"uN", "uA", "uDT4", "uDT6", "uDT46"}
NEXT_CSID_BEHAVIORS = {"End", "End.X", "End.T", "End.B6.Encaps",
                       "End.B6.Encaps.Red", "End.BM"}
REPLACE_CSID_BEHAVIORS = NEXT_CSID_BEHAVIORS | {
    "End.DX6", "End.DX4", "End.DT6", "End.DT4", "End.DT46",
    "End.DX2", "End.DX2V", "End.DT2U", "End.DT2M",
}


def _addr(value: str) -> ipaddress.IPv6Address:
    return ipaddress.IPv6Address(value)


def _net(value: str) -> ipaddress.IPv6Network:
    return ipaddress.IPv6Network(value, strict=False)


def _arg_int(addr: str, lbl: int, lnfl: int) -> int:
    arg_len = 128 - lbl - lnfl
    if arg_len <= 0:
        return 0
    return int(_addr(addr)) & ((1 << arg_len) - 1)


def _unused_arg_bits_zero(addr: str, lbl: int, lnfl: int) -> bool:
    # RFC 9800 §6.3 rule 4: bits after complete LNFL-sized CSID slots
    # in the Argument field are unused and must be zero.
    arg_len = 128 - lbl - lnfl
    unused = arg_len % lnfl
    if unused == 0:
        return True
    return (int(_addr(addr)) & ((1 << unused) - 1)) == 0


def _csids(addr: str, lbl: int, lnfl: int) -> list[int]:
    bits = int(_addr(addr))
    values = []
    for offset in range(lbl, 128, lnfl):
        if offset + lnfl > 128:
            break
        shift = 128 - offset - lnfl
        values.append((bits >> shift) & ((1 << lnfl) - 1))
    return values


def _zero_marker_valid(values: list[int]) -> bool:
    """RFC 9800 §5 reserves CSID 0 as the end-of-container marker.

    In a NEXT-CSID container, zeroes after that marker are padding.  The
    invalid shape is a non-zero CSID appearing after the first zero.
    """
    seen_zero = False
    for value in values:
        if value == 0:
            seen_zero = True
        elif seen_zero:
            return False
    return True


def _sl_ok(probe: dict) -> bool:
    srh = probe.get("packet", {}).get("srh")
    if not srh or srh == "none":
        return True
    n = len(srh.get("segments", []))
    return 0 <= int(srh.get("segments_left", -1)) <= n - 1


def _scan_frr_locator(conf: str) -> tuple[str | None, int | None, int | None]:
    m = re.search(r"prefix\s+(\S+)\s+block-len\s+(\d+)\s+node-len\s+(\d+)", conf)
    prefix = m.group(1) if m else None
    lbl = int(m.group(2)) if m else None
    lnfl = 16 if "format usid-f3216" in conf else None
    return prefix, lbl, lnfl


PROGRAM_FIELDS = ("objective", "topology", "source", "destination")


def validate_program(behavior: dict, lab: dict) -> list[str]:
    """Experiment completeness: does the definition state what it evaluates?

    Separate from the specification constraints because it fails for a
    different reason. A program can be perfectly legal under RFC 9800 and
    still not say what experiment it defines, and such a definition cannot
    be cited later as the specification the execution was run against.
    """
    program = behavior.get("program")
    if not isinstance(program, dict):
        return [f"{behavior['id']}: no program block; a definition must state "
                f"{', '.join(PROGRAM_FIELDS)}"]

    errors = []
    for field in PROGRAM_FIELDS:
        value = program.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{behavior['id']}: program.{field} is missing or empty")

    # The declared source must be the node the probe is actually injected
    # from, or the definition describes a different experiment than the one
    # that runs.
    injected = lab.get("inject", {}).get("node")
    declared = program.get("source")
    if injected and declared and declared != injected:
        errors.append(f"{behavior['id']}: program.source is {declared} but the "
                      f"probe is injected from {injected} (lab.yaml)")
    return errors


def validate_behavior(behavior: dict, lab: dict) -> list[str]:
    errors: list[str] = validate_program(behavior, lab)
    usid = lab["usid"]
    block = _net(usid["block"])
    lbl = int(usid["lbl"])
    lnfl = int(usid["lnfl"])
    locator_bits = int(usid.get("locator_function_bits", lbl + lnfl))

    if int(usid.get("argument_length", 128 - lbl - lnfl)) != 128 - lbl - lnfl:
        errors.append("lab.yaml usid.argument_length must equal 128-LBL-LNFL (RFC 9800 §4.1/§4.2)")
    if lbl != 32 or lnfl != 16:
        errors.append("this NEXT-CSID lab must use LBL=32 and LNFL=16 (RFC 9800 §4.1 mandatory support)")

    locator = _net(behavior["locator"])
    if not locator.subnet_of(block):
        errors.append(f"{behavior['id']}: locator {locator} is outside lab block {block}")
    if locator.prefixlen != locator_bits:
        errors.append(f"{behavior['id']}: locator {locator} must match Locator+Function /{locator_bits} (RFC 9800 §5.3)")

    base = behavior.get("behavior", {})
    rfc_name = base.get("rfc_name")
    flavor = base.get("flavor")
    if flavor == "NEXT-CSID" and rfc_name not in NEXT_CSID_BEHAVIORS:
        errors.append(f"{behavior['id']}: RFC 9800 §4.1 defines no NEXT-CSID flavor for {rfc_name}")
    if flavor == "REPLACE-CSID" and rfc_name not in REPLACE_CSID_BEHAVIORS:
        errors.append(f"{behavior['id']}: RFC 9800 §4.2 defines no REPLACE-CSID flavor for {rfc_name}")

    frr = behavior.get("frr", {})
    if frr.get("installable"):
        alias = frr.get("alias")
        if alias not in FRR_STATIC_SIDS:
            errors.append(f"{behavior['id']}: FRR static-sids supports only {sorted(FRR_STATIC_SIDS)}, not {alias}")
        if alias in {"uDT4", "uDT6", "uDT46"} and not frr.get("vrf"):
            errors.append(f"{behavior['id']}: FRR {alias} requires a VRF")
        if alias == "uA" and not frr.get("interface"):
            errors.append(f"{behavior['id']}: FRR uA requires an outgoing interface")

    if frr.get("config"):
        conf = Path(behavior["_dir"], frr["config"]).read_text()
        frr_prefix, frr_lbl, frr_lnfl = _scan_frr_locator(conf)
        if frr_prefix and _net(frr_prefix) != locator:
            errors.append(f"{behavior['id']}: frr.conf locator {frr_prefix} disagrees with behavior locator {locator}")
        if frr_lbl and frr_lbl != lbl:
            errors.append(f"{behavior['id']}: frr.conf block-len {frr_lbl} disagrees with lab LBL {lbl}")
        if frr_lnfl and frr_lnfl != lnfl:
            errors.append(f"{behavior['id']}: frr.conf usid format disagrees with lab LNFL {lnfl}")

    assigned = behavior.get("usid", {}).get("function")
    if assigned in {"0000", 0, "0"}:
        errors.append(f"{behavior['id']}: CSID value 0000 is reserved by RFC 9800 §5")

    for probe in behavior.get("probes", []):
        pname = probe.get("name", "<unnamed>")
        packet = probe.get("packet", {})
        outer_dst = packet.get("outer", {}).get("dst")
        if outer_dst and _addr(outer_dst) in block:
            if not _unused_arg_bits_zero(outer_dst, lbl, lnfl):
                errors.append(f"{behavior['id']}/{pname}: unused Argument bits are non-zero (RFC 9800 §6.3 rule 4)")
            if not _zero_marker_valid(_csids(outer_dst, lbl, lnfl)):
                errors.append(f"{behavior['id']}/{pname}: non-zero CSID appears after the 0000 end marker (RFC 9800 §5)")
        if not _sl_ok(probe):
            errors.append(f"{behavior['id']}/{pname}: Segments Left exceeds Last Entry (RFC 8754 §4.3.1.1)")
        expect = probe.get("expect", {})
        if expect.get("next_csid_shift") and outer_dst and _arg_int(outer_dst, lbl, lnfl) == 0:
            errors.append(f"{behavior['id']}/{pname}: shift expectation has DA.Argument == 0 (RFC 9800 §4.1.1 N01 false)")
        if expect.get("argument_zero_fallback") and outer_dst and _arg_int(outer_dst, lbl, lnfl) != 0:
            errors.append(f"{behavior['id']}/{pname}: argument-zero fallback expectation has non-zero DA.Argument")

    return errors


def validate_all(root: Path | None = None) -> list[str]:
    lab = load_lab()
    paths = behavior_files(root or ROOT / "behaviors")
    errors: list[str] = []
    seen = set()
    for path in paths:
        behavior = load_behavior(path)
        if behavior["id"] in seen:
            errors.append(f"duplicate behavior id {behavior['id']}")
        seen.add(behavior["id"])
        errors.extend(validate_behavior(behavior, lab))
    if not paths:
        errors.append("no behavior folders containing behavior.yaml were found")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Phase 2 behavior catalogue")
    parser.add_argument("root", nargs="?", default=str(ROOT / "behaviors"))
    args = parser.parse_args(argv)
    errors = validate_all(Path(args.root))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("Phase 2 validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
