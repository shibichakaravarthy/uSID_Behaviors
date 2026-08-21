#!/usr/bin/env python3
"""The closed-form cost of a segment list, and its agreement with measurement.

A model is only worth carrying if it can be wrong. This one predicts the routing
header size, the number of uSID containers, the slot utilisation and the
effective MTU of a program of k waypoints, and `validate()` checks those
predictions against the bytes actually captured on the wire. A residual other
than zero is a finding - either the model is wrong about the encoding or the
laboratory is not doing what the encoding requires - and either way the number
belongs in the results rather than in a comment.

Definitions, for a program of k waypoints (the egress node included), a
Locator-Block of B bits and uSIDs of N bits:

    slots(k)   = k + 1                        waypoints plus the terminal function
    per(B,N)   = floor((128 - B) / N)         uSID slots one container holds
    m(k)       = ceil(slots(k) / per)         containers the program needs

    H_srv6(k)  = 8 + 16k                      SRH: fixed part plus one 128-bit SID each
    H_usid(k)  = 8 + 16 m(k)                  SRH: fixed part plus one container each

    saving(k)      = 1 - H_usid(k) / H_srv6(k)
    utilisation(k) = slots(k) / (per * m(k))
    effMTU(k)      = link_mtu - 40 - H(k)     outer IPv6 header plus the SRH

The utilisation term is what makes the carrier boundary legible: it climbs to
1.0 as a container fills and then collapses when the next one opens, which is
the same event that makes the saving curve non-monotone.

Reference: RFC 8754 section 2 (SRH layout); RFC 9800 section 4.1 (container
geometry).
"""

import csv
import math
from pathlib import Path

DEFAULT_BLOCK_LEN = 32
DEFAULT_NODE_LEN = 16
IPV6_HEADER = 40
SRH_FIXED = 8
SID_BYTES = 16


def slots_per_container(block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """How many uSIDs one 128-bit container holds."""
    return (128 - block_len) // node_len


def containers(k, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """Containers needed for k waypoints plus the terminal function."""
    per = slots_per_container(block_len, node_len)
    return math.ceil((k + 1) / per) if per else None


def srh_bytes(k, encoding, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """Routing-header size for a program of k waypoints under one encoding."""
    if encoding == "uncompressed":
        return SRH_FIXED + SID_BYTES * k
    return SRH_FIXED + SID_BYTES * containers(k, block_len, node_len)


def utilisation(k, block_len=DEFAULT_BLOCK_LEN, node_len=DEFAULT_NODE_LEN):
    """Share of the allocated container slots the program actually uses."""
    per = slots_per_container(block_len, node_len)
    count = containers(k, block_len, node_len)
    if not per or not count:
        return None
    return (k + 1) / (per * count)


def effective_mtu(k, encoding, link_mtu=9500, **geometry):
    """What the path can still carry once the encapsulation is accounted for."""
    return link_mtu - IPV6_HEADER - srh_bytes(k, encoding, **geometry)


def saving(k, **geometry):
    """Fraction of the uncompressed routing header that compression removes."""
    plain = srh_bytes(k, "uncompressed", **geometry)
    return 1 - srh_bytes(k, "compressed", **geometry) / plain if plain else None


def describe(k, encoding, link_mtu=9500, **geometry):
    """Every derived quantity for one program length, with its raw inputs.

    Raw values travel beside the derived ones deliberately: a percentage with no
    byte count behind it cannot be checked, and the checking is the point.
    """
    return {
        "waypoints": k,
        "encoding": encoding,
        "slots_required": k + 1,
        "slots_per_container": slots_per_container(**geometry),
        "containers": containers(k, **geometry) if encoding != "uncompressed" else k,
        "srh_bytes": srh_bytes(k, encoding, **geometry),
        "encapsulation_bytes": IPV6_HEADER + srh_bytes(k, encoding, **geometry),
        "utilisation": utilisation(k, **geometry) if encoding != "uncompressed" else 1.0,
        "effective_mtu": effective_mtu(k, encoding, link_mtu, **geometry),
        "saving_vs_uncompressed": saving(k, **geometry) if encoding != "uncompressed" else 0.0,
    }


def validate(csv_path, link_mtu=9500, **geometry):
    """Model against measurement, one row per measured configuration.

    Reads a scalability campaign's own results and reports the residual for the
    two quantities the model claims to predict. A non-zero residual is returned
    rather than raised: it is a result about the encoding or the laboratory, and
    the caller decides what it means.
    """
    rows = []
    path = Path(csv_path)
    if not path.exists():
        return rows

    with open(path, "r", encoding="utf-8", newline="") as handle:
        for record in csv.DictReader(handle):
            encoding = ("uncompressed" if record.get("type", "").strip().upper() == "SRV6"
                        else "compressed")
            try:
                k = int(record["segments"])
                measured_srh = int(record["srh_bytes"])
                measured_mtu = int(record["effective_mtu"])
            except (KeyError, TypeError, ValueError):
                continue

            predicted = describe(k, encoding, link_mtu, **geometry)
            rows.append({
                "type": record.get("type"),
                "waypoints": k,
                "srh_measured": measured_srh,
                "srh_model": predicted["srh_bytes"],
                "srh_residual": measured_srh - predicted["srh_bytes"],
                "mtu_measured": measured_mtu,
                "mtu_model": predicted["effective_mtu"],
                "mtu_residual": measured_mtu - predicted["effective_mtu"],
                "containers": predicted["containers"],
                "utilisation": predicted["utilisation"],
                "saving": predicted["saving_vs_uncompressed"],
            })
    return rows


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", default="scalability/output/scalability_results.csv",
                        help="a scalability campaign's measured results")
    parser.add_argument("--link-mtu", type=int, default=9500)
    arguments = parser.parse_args()

    rows = validate(arguments.results, link_mtu=arguments.link_mtu)
    if not rows:
        print(f"no measured results read from {arguments.results}")
        return 1

    header = (f"{'type':6s}{'k':>3s}{'SRH meas':>10s}{'model':>7s}{'res':>5s}"
              f"{'MTU meas':>10s}{'model':>7s}{'res':>5s}{'cont':>6s}{'util':>8s}{'saving':>8s}")
    print(header)
    print("-" * len(header))
    worst = 0
    for row in rows:
        worst = max(worst, abs(row["srh_residual"]), abs(row["mtu_residual"]))
        print(f"{row['type']:6s}{row['waypoints']:>3d}{row['srh_measured']:>10d}"
              f"{row['srh_model']:>7d}{row['srh_residual']:>5d}"
              f"{row['mtu_measured']:>10d}{row['mtu_model']:>7d}{row['mtu_residual']:>5d}"
              f"{row['containers']:>6d}{row['utilisation']:>8.2f}{row['saving']:>8.1%}")
    print("-" * len(header))
    print(f"{len(rows)} configurations, largest residual {worst} byte(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
