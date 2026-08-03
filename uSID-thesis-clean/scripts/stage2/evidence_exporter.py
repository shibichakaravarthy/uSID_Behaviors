#!/usr/bin/env python3
"""Stage 2 - evidence export.

Writes exactly two things: `evidence_package.yaml` and the `pcaps/` directory
beside it. The package records what was looked for, what was sent, and what was
captured - and stops there. It contains no verdict: no 'observed', no
'verified', no 'complete'. Stage 3 reads this file plus Stage 1's plan and does
the comparing.

The `planned_execution_path` block is the one part derived rather than
measured: the hop model Stage 2 resolved in order to know where to point
tcpdump. It is carried here so Stage 3 has something to compare the captures
against without re-parsing router config. It is deliberately not called an
*expected* path - what is expected, and whether the evidence meets it, is
Stage 3's vocabulary.
"""

from __future__ import annotations

import datetime
from pathlib import Path

import yaml


def _relative(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def build_evidence_package(
    plan_path: Path,
    repo_root: Path,
    output_dir: Path,
    pcap_dir: Path,
    journeys,
    traffic_results,
    records: dict,
) -> dict:
    results_by_journey = {result.journey_id: result for result in traffic_results}

    journey_blocks = []
    for journey in journeys:
        result = results_by_journey.get(journey.id)
        traffic = dict(journey.traffic)
        if result:
            traffic.update({
                "echo_requests_sent": result.requested,
                "echo_replies_received": result.replies,
                "ping_exit_code": result.exit_code,
            })

        journey_blocks.append({
            "id": journey.id,
            "policy": journey.policy,
            "traffic": traffic,
            "planned_execution_path": {
                "derived_from": "declared configuration in the observation plan",
                "hops": journey.hops,
            },
            "observation_points": {
                "all": [capture.point for capture in journey.capture_points],
                "mandatory": sorted(journey.mandatory_points),
                "ecmp_alternatives": [
                    [sorted(branch) for branch in group]
                    for group in journey.alternative_groups
                ],
            },
        })

    capture_blocks = []
    for point in sorted(records):
        record = records[point]
        capture_blocks.append({
            "point": point,
            "node": record.interface.node,
            "interface": record.interface.interface,
            "file": _relative(record.output_path, output_dir),
            "file_created": record.file_created,
            "packet_count": record.packet_count,
            "destination_addresses": dict(sorted(record.dst_addrs.items())),
            "error": record.error,
        })

    return {
        "evidence_package": {
            "stage": "Stage 2 - Evidence Collection",
            "produced_by": "scripts/stage2/observer.py",
            "input": _relative(plan_path, repo_root),
            "generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "pcap_dir": _relative(pcap_dir, output_dir),
            "note": "Captured evidence only; nothing here is compared against expectation.",
        },
        "journeys": journey_blocks,
        "captures": capture_blocks,
    }


def write_evidence_package(
    plan_path: Path,
    repo_root: Path,
    output_dir: Path,
    pcap_dir: Path,
    journeys,
    traffic_results,
    records: dict,
) -> Path:
    package = build_evidence_package(
        plan_path, repo_root, output_dir, pcap_dir, journeys, traffic_results, records
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    package_path = output_dir / "evidence_package.yaml"
    package_path.write_text(
        yaml.safe_dump(package, sort_keys=False, default_flow_style=False, width=100),
        encoding="utf-8",
    )
    return package_path


def print_summary(journeys, records: dict, traffic_results, package_path: Path) -> None:
    """A factual tally of the collection run - counts, not conclusions."""
    results_by_journey = {result.journey_id: result for result in traffic_results}
    files_written = sum(1 for record in records.values() if record.file_created)
    total_packets = sum(record.packet_count for record in records.values())

    print("=" * 60)
    print("Stage 2 - Evidence Collected")
    print("=" * 60)
    print(f"Evidence package  : {package_path}")
    print(f"Capture points    : {len(records)}")
    print(f"PCAP files written: {files_written}/{len(records)}")
    print(f"Packets recorded  : {total_packets}")
    print("-" * 60)

    for journey in journeys:
        result = results_by_journey.get(journey.id)
        exchanges = f"{result.replies}/{result.requested} replies" if result else "not run"
        hop_nodes = " -> ".join(hop["node"] for hop in journey.hops)
        print(f"{journey.id:<10} {exchanges:<18} {hop_nodes}")

    print("-" * 60)
    print(f"{'Capture point':<22} {'Packets':>9}  Destinations")
    for point in sorted(records):
        record = records[point]
        if not record.file_created:
            detail = f"no capture file ({record.error or 'unknown'})"
        else:
            detail = ", ".join(sorted(record.dst_addrs)) or "none"
        print(f"{point:<22} {record.packet_count:>9}  {detail}")
    print("=" * 60)
