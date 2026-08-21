#!/usr/bin/env python3
"""Experiment setup validation - run this before any capture.

The framework's later stages are patient: Stage 2 collects whatever is there and
Stage 3 reports honestly that the evidence was incomplete. That is the right
behaviour for a verification pipeline, but it means a lab that was never
properly deployed costs a full observation run before saying so, and then says
it in the vocabulary of missing evidence rather than of a missing local SID.

This program asks the questions whose answers must be yes before an experiment
is worth running, and asks them in about a second:

    declared    does the topology parse, and does every file it mounts exist
                and carry something?
    built       are the images it names present?
    deployed    is every node running?
    converged   is IS-IS up on every declared interface?
    programmed  is every declared local SID and steering policy actually in the
                kernel?
    consistent  do the control plane and the data plane agree about which
                variant this is?

It changes nothing. Like Stage 2 it only reads, and like Stage 3 it separates a
contradiction (FAIL) from a question it could not answer (WARN).

    python3 scripts/preflight/preflight.py
    python3 scripts/preflight/preflight.py --topology "topology/IPv6 only.yml"
    python3 scripts/preflight/preflight.py --report runs/<id>/preflight.yaml
"""

import argparse
import sys
from pathlib import Path

import yaml

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _SCRIPTS_ROOT.parent
for _path in (_SCRIPTS_ROOT, _SCRIPTS_ROOT / "declaration",
              _SCRIPTS_ROOT / "collectors", _SCRIPTS_ROOT / "collectors" / "cli"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from common import environment  # noqa: E402
from experiment_runner import run_command  # noqa: E402
# Stage 1 already knows how to read a containerlab topology, including that the
# lab files carry a second YAML document holding the fiber model. Reusing its
# reader keeps preflight and the plan looking at the same thing.
from info_collector import read_topology_file  # noqa: E402

from common.lab import lab_prefix as _lab_prefix  # noqa: E402
from common.status import FAIL, PASS, PREFLIGHT_SEVERITY, WARN  # noqa: E402
from common.status import worst as _worst_status  # noqa: E402

# Worst-first, so a report's status is the worst of the checks beneath it.
SEVERITY = PREFLIGHT_SEVERITY

DEFAULT_TOPOLOGY = _REPO_ROOT / "topology" / "uSID.yml"
DEFAULT_PLAN = _SCRIPTS_ROOT / "declaration" / "observation_plan.yaml"


class Check:
    """One question, its answer, and the detail behind it."""

    def __init__(self, name, status, summary, details=None):
        self.name = name
        self.status = status
        self.summary = summary
        if details is None:
            details = {}
        self.details = details

    def as_document(self):
        record = {"status": self.status, "summary": self.summary}
        if self.details:
            record["details"] = self.details
        return record


def worst(statuses):
    return _worst_status(statuses, SEVERITY)


# -- Reading what was declared -----------------------------------------------

def read_topology(path):
    """The lab definition, as Stage 1 reads it."""
    return read_topology_file(path)


def lab_prefix(document, path):
    """The container-name prefix containerlab gives this lab's nodes.

    Shared with Stage 2 - see common/lab.py. Preflight can fall back to the
    topology's filename because it is validating a file it was handed, whereas
    Stage 2 is resolving a name the plan already recorded.
    """
    return _lab_prefix(document.get("name") or path.stem, path.parent)


# -- The checks ---------------------------------------------------------------

def check_declared_files(document, topology_path):
    """Every file the topology mounts exists and carries something.

    An empty bind is the failure that motivated this check: a provisioning
    script of zero bytes mounts cleanly, the container starts, the lab
    converges, and nothing is programmed. Containerlab reports no error, and
    neither does anything downstream until the evidence turns out to describe a
    lab that never ran a network program.
    """
    base = topology_path.parent
    missing = []
    empty = []
    checked = 0

    for node_name, node in (document["topology"]["nodes"] or {}).items():
        for bind in ((node or {}).get("binds") or []):
            source = bind.split(":")[0]
            path = (base / source).resolve()
            checked = checked + 1
            if not path.exists():
                missing.append(node_name + ": " + source)
            elif path.is_file() and path.stat().st_size == 0:
                empty.append(node_name + ": " + source)

    details = {"binds_checked": checked}
    if missing:
        details["missing"] = sorted(missing)
    if empty:
        details["empty"] = sorted(empty)

    if missing:
        return Check("declared_files", FAIL,
                     str(len(missing)) + " bind mount(s) name a file that does not exist, "
                     "first " + sorted(missing)[0], details)
    if empty:
        return Check("declared_files", FAIL,
                     str(len(empty)) + " bind mount(s) name an empty file, first "
                     + sorted(empty)[0] + "; it will mount cleanly and program nothing",
                     details)
    return Check("declared_files", PASS,
                 "all " + str(checked) + " bind mount(s) exist and carry content", details)


def check_images(document):
    """Every image the topology names is present locally."""
    wanted = []
    defaults = document.get("topology", {}).get("defaults") or {}
    if defaults.get("image"):
        wanted.append(defaults["image"])
    for node in (document["topology"]["nodes"] or {}).values():
        image = (node or {}).get("image")
        if image and image not in wanted:
            wanted.append(image)

    identities = []
    absent = []
    for image in sorted(wanted):
        identity = environment.image_identity(image)
        identities.append(identity)
        if not identity.get("present"):
            absent.append(image)

    details = {"images": identities}
    if absent:
        return Check("images", FAIL,
                     str(len(absent)) + " image(s) named by the topology are not built: "
                     + ", ".join(absent), details)
    return Check("images", PASS,
                 "all " + str(len(identities)) + " image(s) are present, recorded by digest",
                 details)


def running_containers():
    proc = run_command(
        ["docker", "ps", "--filter", "label=containerlab", "--format", "{{.Names}}"],
        timeout=30, check=False)
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def check_deployment(document, prefix, running):
    """Every node the topology declares is running."""
    declared = sorted(document["topology"]["nodes"] or {})
    absent = []
    for node in declared:
        if (prefix + node) not in running:
            absent.append(node)

    details = {"nodes_declared": len(declared), "prefix": prefix}
    if absent:
        details["not_running"] = absent
        return Check("deployment", FAIL,
                     str(len(absent)) + " of " + str(len(declared)) + " declared node(s) "
                     "are not running: " + ", ".join(absent[:6])
                     + "; deploy the lab before observing it", details)
    return Check("deployment", PASS,
                 "all " + str(len(declared)) + " declared node(s) are running", details)


def _vtysh(container, command, timeout=45):
    proc = run_command(["docker", "exec", container, "vtysh", "-c", command],
                       timeout=timeout, check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def check_adjacencies(plan, prefix, running):
    """IS-IS is up on every interface a router declares it on.

    A converged IGP is what makes the locators routable, so an experiment run
    before convergence observes a path the plan does not describe. Read from the
    plan, because the plan is where the declared interfaces are.
    """
    routers = ((plan.get("environment") or {}).get("routing") or {}).get("routers") or {}
    if not routers:
        return Check("adjacencies", WARN,
                     "the plan declares no routers, so no adjacency could be checked", {})

    down = []
    unreachable = []
    checked = 0
    per_node = {}

    for node in sorted(routers):
        declared = routers[node].get("isis_interfaces") or []
        # A loopback carries no adjacency; it is enabled for IS-IS so the
        # locator is advertised, not so it forms a neighbour.
        declared = [i for i in declared if i != "lo"]
        if not declared:
            continue

        container = prefix + node
        if container not in running:
            unreachable.append(node)
            continue

        output = _vtysh(container, "show isis neighbor")
        if output is None:
            unreachable.append(node)
            continue

        up_interfaces = set()
        for line in output.splitlines():
            fields = line.split()
            # "System Id  Interface  L  State  Holdtime  SNPA"
            if len(fields) >= 4 and "Up" in fields:
                up_interfaces.add(fields[1])

        per_node[node] = sorted(up_interfaces)
        for interface in declared:
            checked = checked + 1
            if interface not in up_interfaces:
                down.append(node + ":" + interface)

    details = {"adjacencies_up": per_node, "interfaces_checked": checked}
    if unreachable:
        details["not_queried"] = sorted(unreachable)

    if down:
        details["down"] = sorted(down)
        return Check("adjacencies", FAIL,
                     str(len(down)) + " of " + str(checked) + " declared IS-IS interface(s) "
                     "have no adjacency: " + ", ".join(sorted(down)[:6])
                     + "; the IGP has not converged", details)
    if unreachable:
        return Check("adjacencies", WARN,
                     str(len(unreachable)) + " router(s) could not be asked about their "
                     "adjacencies: " + ", ".join(sorted(unreachable)[:6]), details)
    return Check("adjacencies", PASS,
                 "all " + str(checked) + " declared IS-IS interface(s) have an adjacency",
                 details)


def _kernel_routes(container):
    """Every route the node holds, as one entry per element.

    `ip -6 route` wraps a long entry across lines, and a seg6local route is
    always long. Entries are rejoined here so a route can be matched as a whole:
    asking whether the destination and the encapsulation appear in the same
    entry, rather than merely somewhere in the same table.
    """
    proc = run_command(["docker", "exec", container, "ip", "-6", "route", "show",
                        "table", "all"], timeout=45, check=False)
    if proc.returncode != 0:
        return None

    entries = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        # A continuation line is indented; a new entry starts at column zero.
        if line[0].isspace() and entries:
            entries[-1] = entries[-1] + " " + line.strip()
        else:
            entries.append(line.strip())
    return entries


def _route_for(entries, destination, encapsulation):
    """The entry installing `destination` with `encapsulation`, or None.

    Matching on the entry rather than the whole table matters: every node learns
    its neighbours' locators by IS-IS, so the prefix of a local SID is present in
    the table whether or not the node installed the SID itself. Only the entry
    that carries the encapsulation is the local SID.
    """
    if not destination:
        return None
    bare = destination.split("/")[0]
    for entry in entries:
        if encapsulation not in entry:
            continue
        head = entry.split()[0] if entry.split() else ""
        if head == destination or head.split("/")[0] == bare:
            return entry
    return None


def check_local_sids(plan, prefix, running):
    """Every declared local SID is present in the kernel that declares it.

    This is the check that separates "the script was mounted" from "the kernel
    accepted it". A malformed `ip -6 route add` fails at container start with
    its output going nowhere anyone reads.
    """
    localsids = ((plan.get("environment") or {}).get("srv6") or {}).get("localsids") or {}
    if not localsids:
        return Check("local_sids", PASS,
                     "the plan declares no local SID, so there is none to install", {})

    missing = []
    conditional_absent = []
    unreachable = []
    installed = 0

    for node in sorted(localsids):
        container = prefix + node
        if container not in running:
            unreachable.append(node)
            continue

        routes = _kernel_routes(container)
        if routes is None:
            unreachable.append(node)
            continue

        for entry in localsids[node]["localsids"]:
            sid = entry.get("sid")
            if not sid:
                continue
            if _route_for(routes, sid, "seg6local"):
                installed = installed + 1
            elif entry.get("install") == "conditional":
                # The service nodes install their uN in nftables when the kernel
                # has no usable seg6local, and their provisioning script says so
                # as it runs. Absence from the route table is the declared
                # fallback, not a failure - but it is worth naming, because the
                # node is then a plain IPv6 transit and the packet evidence will
                # show it behaving as one.
                conditional_absent.append(node + ": " + sid)
            else:
                missing.append(node + ": " + sid)

    details = {"local_sids_installed": installed}
    if unreachable:
        details["not_queried"] = sorted(unreachable)
    if conditional_absent:
        details["conditional_not_in_kernel"] = sorted(conditional_absent)
    if missing:
        details["missing"] = sorted(missing)
        return Check("local_sids", FAIL,
                     str(len(missing)) + " declared local SID(s) are not in the kernel, "
                     "first " + sorted(missing)[0]
                     + "; the provisioning script did not take effect", details)
    if unreachable:
        return Check("local_sids", WARN,
                     str(len(unreachable)) + " node(s) could not be asked for their "
                     "forwarding state: " + ", ".join(sorted(unreachable)[:6]), details)
    if conditional_absent:
        return Check("local_sids", WARN,
                     "all " + str(installed) + " unconditional local SID(s) are installed; "
                     + str(len(conditional_absent)) + " conditionally-installed SID(s) are "
                     "not kernel routes, so those nodes forward as plain IPv6 transit: "
                     + ", ".join(sorted(conditional_absent)), details)
    return Check("local_sids", PASS,
                 "all " + str(installed) + " declared local SID(s) are installed in the "
                 "kernel", details)


def check_policies(plan, prefix, running):
    """Every declared steering policy is present at its headend."""
    policies = ((plan.get("environment") or {}).get("srv6") or {}).get("policies") or {}
    if not policies:
        return Check("policies", PASS,
                     "the plan declares no steering policy, so there is none to install", {})

    missing = []
    unreachable = []
    installed = 0

    for node in sorted(policies):
        container = prefix + node
        if container not in running:
            unreachable.append(node)
            continue
        routes = _kernel_routes(container)
        if routes is None:
            unreachable.append(node)
            continue

        for policy in policies[node]["policies"]:
            destination = policy.get("destination")
            if _route_for(routes, destination, "encap seg6 "):
                installed = installed + 1
            else:
                missing.append(node + ": " + str(destination))

    details = {"policies_installed": installed}
    if unreachable:
        details["not_queried"] = sorted(unreachable)
    if missing:
        details["missing"] = sorted(missing)
        return Check("policies", FAIL,
                     str(len(missing)) + " declared steering policy/policies are not "
                     "installed, first " + sorted(missing)[0], details)
    if unreachable:
        return Check("policies", WARN,
                     str(len(unreachable)) + " headend(s) could not be queried: "
                     + ", ".join(sorted(unreachable)[:6]), details)
    return Check("policies", PASS,
                 "all " + str(installed) + " declared steering policy/policies are "
                 "installed", details)


def check_mode(plan):
    """The control plane and the data plane agree about which variant this is."""
    mode = (plan.get("environment") or {}).get("mode")
    if not mode:
        return Check("mode", WARN,
                     "the plan records no mode; regenerate it with the current Stage 1", {})

    details = {k: v for k, v in mode.items() if k != "determined_by"}
    if mode.get("inconsistency"):
        return Check("mode", FAIL, mode["inconsistency"], details)
    return Check("mode", PASS,
                 "the lab is a consistent " + str(mode["name"]) + " deployment - "
                 + str(mode["determined_by"]), details)


# -- Assembly -----------------------------------------------------------------

def run_checks(topology_path, plan_path):
    document = read_topology(topology_path)
    prefix = lab_prefix(document, topology_path)

    if plan_path.exists():
        plan = yaml.safe_load(plan_path.read_text(encoding="utf-8")) or {}
    else:
        plan = {}

    checks = [
        check_declared_files(document, topology_path),
        check_images(document),
    ]

    running = running_containers()
    checks.append(check_deployment(document, prefix, running))

    if plan:
        checks.append(check_mode(plan))
        checks.append(check_adjacencies(plan, prefix, running))
        checks.append(check_local_sids(plan, prefix, running))
        checks.append(check_policies(plan, prefix, running))
    else:
        checks.append(Check(
            "plan", WARN,
            "no observation plan at " + str(plan_path) + "; run Stage 1 first to check "
            "the lab against what it declares", {}))

    return document, prefix, checks, running


def build_report(topology_path, plan_path, document, prefix, checks, running):
    images = []
    defaults = document.get("topology", {}).get("defaults") or {}
    if defaults.get("image"):
        images.append(defaults["image"])
    for node in (document["topology"]["nodes"] or {}).values():
        image = (node or {}).get("image")
        if image and image not in images:
            images.append(image)

    sample = None
    for name in sorted(running):
        if name.startswith(prefix):
            sample = name
            break

    return {
        "preflight": {
            "produced_by": "scripts/preflight/preflight.py",
            "question": "Is this lab in a state worth observing?",
            "note": ("PASS: the lab is as declared. FAIL: it contradicts the declaration. "
                     "WARN: the question could not be answered."),
            "topology": str(topology_path),
            "observation_plan": str(plan_path),
            "lab_prefix": prefix,
            "status": worst([check.status for check in checks]),
        },
        "checks": {check.name: check.as_document() for check in checks},
        "environment": environment.capture(images=images, sample_container=sample),
    }


def print_summary(report, checks):
    header = report["preflight"]
    print("=" * 78)
    print("Experiment Setup - Preflight")
    print("=" * 78)
    print("Topology          : " + header["topology"])
    print("Lab prefix        : " + header["lab_prefix"])
    print("Overall           : " + header["status"])
    print("-" * 78)
    for check in checks:
        print("{:<18}{:<7}{}".format(check.name, check.status, check.summary))
    print("=" * 78)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Validate that the lab is deployed, converged and programmed as "
                    "declared, before any experiment is run against it.")
    parser.add_argument("-t", "--topology", type=Path, default=DEFAULT_TOPOLOGY,
                        help="Containerlab topology to validate")
    parser.add_argument("-p", "--plan", type=Path, default=DEFAULT_PLAN,
                        help="Stage 1 observation plan to validate the lab against")
    parser.add_argument("-r", "--report", type=Path,
                        help="write the preflight report here as YAML")
    parser.add_argument("--warn-only", action="store_true",
                        help="exit 0 even when a check fails (report only)")
    return parser.parse_args()


def main():
    arguments = parse_args()

    if not arguments.topology.exists():
        print("error: topology not found: " + str(arguments.topology), file=sys.stderr)
        return 2

    document, prefix, checks, running = run_checks(arguments.topology, arguments.plan)
    report = build_report(arguments.topology, arguments.plan, document, prefix,
                          checks, running)
    print_summary(report, checks)

    if arguments.report:
        arguments.report.parent.mkdir(parents=True, exist_ok=True)
        arguments.report.write_text(
            yaml.safe_dump(report, sort_keys=False, width=100), encoding="utf-8")
        print("report written to " + str(arguments.report))

    if arguments.warn_only:
        return 0
    if report["preflight"]["status"] == FAIL:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
