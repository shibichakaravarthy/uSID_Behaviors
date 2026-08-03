#!/usr/bin/env python3

import re
import time
from datetime import datetime, timezone

from lab import node_exec

# Some node images ship iproute2's `ping` and some only busybox `ping6`;
# try the first and fall back, rather than assuming an image.
PING_TEMPLATE = ("ping -6 -c {count} -i {interval} -W {timeout} {target} 2>&1 || "
                 "ping6 -c {count} -i {interval} -W {timeout} {target} 2>&1")

SENT_PATTERN = re.compile(r"(\d+) packets transmitted")
RECEIVED_PATTERN = re.compile(r"(\d+) (?:packets )?received")


def parse_ping(output: str):
    """(sent, received) from ping summary output; None where not reported."""
    sent = SENT_PATTERN.search(output)
    received = RECEIVED_PATTERN.search(output)
    return (int(sent.group(1)) if sent else None,
            int(received.group(1)) if received else None)


def execute(prefix: str, program: dict, count: int = 20,
            interval: float = 0.2, timeout: int = 2) -> dict:
    """Run one network program and record the outcome.

    Status is one of:
        EXECUTED      traffic was sent and replies returned
        NO_RESPONSE   traffic was sent, nothing came back
        FAILED        the traffic could not be sent at all
    """
    traffic = program["traffic"]
    source = traffic["source"]
    target = traffic["destination_address"]

    command = PING_TEMPLATE.format(count=count, interval=interval,
                                   timeout=timeout, target=target)

    started = datetime.now(timezone.utc)
    clock = time.monotonic()
    rc, output = node_exec(prefix, source, ["sh", "-c", command],
                           timeout=int(count * interval) + timeout * 4 + 30)
    duration = time.monotonic() - clock

    sent, received = parse_ping(output)
    errors = []

    if sent is None:
        status = "FAILED"
        errors.append(f"no traffic sent from {source}: {output.strip()[-200:]}")
    elif received:
        status = "EXECUTED"
    else:
        status = "NO_RESPONSE"
        errors.append(f"{sent} packets sent from {source} to {target}, "
                      f"none returned")

    return {
        "status": status,
        "started_utc": started.isoformat(),
        "duration_s": round(duration, 2),
        "source": source,
        "destination": traffic["destination"],
        "destination_address": target,
        "traffic_type": "ICMPv6 echo",
        "packets_sent": sent,
        "packets_received": received,
        "loss_percent": (round((sent - received) * 100.0 / sent, 1)
                         if sent and received is not None else None),
        "exit_code": rc,
        "errors": errors,
    }


def not_executed(program: dict, reason: str) -> dict:
    """Record for a program that was never run, with the reason why."""
    return {
        "status": "NOT_EXECUTED",
        "started_utc": None,
        "duration_s": 0.0,
        "source": (program.get("traffic") or {}).get("source"),
        "destination": (program.get("traffic") or {}).get("destination"),
        "destination_address": (program.get("traffic") or {}).get("destination_address"),
        "traffic_type": None,
        "packets_sent": None,
        "packets_received": None,
        "loss_percent": None,
        "exit_code": None,
        "errors": [reason],
    }
