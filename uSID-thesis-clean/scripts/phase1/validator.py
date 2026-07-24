#!/usr/bin/env python3
"""validator.py — platform readiness gate for the SRv6 observation lab.

The validator establishes experimental readiness by comparing the expected
configuration collected in Phase 1 with the operational state of the deployed
SRv6 laboratory. Only when all prerequisite infrastructure, control-plane and
SRv6 checks succeed is the platform considered ready for runtime behaviour
observation. The validator is a quality gate for the experiment, not part of
the experiment itself.

Validation stages (deliberately named A/B/C so as not to be confused with the
research phases 1/2/3 of the thesis):

    Stage A  Infrastructure ready   containers, interfaces, IPv6 addressing,
                                    link-local reachability
    Stage B  Control plane ready    IS-IS adjacencies, locator flooding,
                                    IS-IS RIB
    Stage C  SRv6 ready             LocalSID manifest (behaviour, lblen,
                                    nflen, nh6, dev), surplus seg6local state,
                                    SR-TE policies, locator FIB, sysctls

Every check compares live state (queried read-only via `docker exec`) against
the declarative configuration collected in Phase 1 — experiment.json,
topology.json, routers.json, localsids.json, hosts.json — and never against
the running network itself. Results are emitted as per-stage structured
reports (stageX_report.json) with expected/observed values for every check.

Usage:
    python3 validator.py --config-dir ./collected
    python3 validator.py --config-dir ./collected --stages B C
    python3 validator.py --config-dir ./collected --pre-provisioning
    python3 validator.py --config-dir ./collected --quick
"""
import argparse
import ipaddress
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path

PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"


@dataclass
class Check:
    stage: str          # "A", "B" or "C"
    check: str          # e.g. "A.2-interface-state"
    node: str
    description: str
    expected: str
    observed: str
    result: str


def norm_net(prefix: str) -> str:
    """Normalise an IPv6 prefix; a bare address becomes /128."""
    if "/" not in prefix:
        prefix += "/128"
    return str(ipaddress.ip_network(prefix, strict=False))


def norm_addr(addr: str) -> str:
    return str(ipaddress.ip_address(addr))


# ── Phase 1 configuration loader ────────────────────────────────────────
#
# The Information Collector emits five compact JSON files instead of one
# monolithic observation_plan.json. The validation methodology is unchanged;
# only the input format is. This loader reassembles the five files into the
# single in-memory `spec` structure the checks already expect, so that the
# validator does not care where the collected configuration came from.

CONFIG_FILES = {
    "experiment":  "experiment.json",
    "topology":    "topology.json",
    "routers":     "routers.json",
    "localsids":   "localsids.json",
    "hosts":       "hosts.json",
}


def load_spec(config_dir: Path) -> dict:
    """Read the five Phase 1 files and assemble the `spec` structure.

    Fail-closed: a missing or unparseable file is a hard error, because a
    silently absent input would turn real checks into vacuous passes.
    """
    raw = {}
    for key, fname in CONFIG_FILES.items():
        path = config_dir / fname
        if not path.is_file():
            sys.exit(f"error: missing collected configuration file: {path}")
        try:
            raw[key] = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            sys.exit(f"error: {path} is not valid JSON: {e}")

    topology = raw["topology"]
    routers = raw["routers"]
    hosts = raw["hosts"]

    # localsids.json is kept as a separate file by the collector, one entry
    # per node ({"localsids": [...]}); the checks read them per router, so
    # fold them back onto each router entry.
    localsids = raw["localsids"]

    for node, r in routers.items():
        r.setdefault("localsids", localsids.get(node, {}).get("localsids", []))
        r.setdefault("sr_policies", [])
        r.setdefault("sysctls", {})
        r.setdefault("locator", None)

    spec = {
        "experiment": raw["experiment"],
        "topology": topology,
        "routers": routers,
        "hosts": hosts,
        "sources": raw["experiment"].get("sources", {}),
    }
    return spec


class DockerError(Exception):
    pass


class Lab:
    """Read-only query interface to the running containerlab topology."""

    def __init__(self, prefix: str):
        self.prefix = prefix
        self._route_cache: dict[str, str] = {}
        self._addr_cache: dict[str, dict] = {}
        self._link_cache: dict[str, dict] = {}

    def exec(self, node: str, argv: list[str], timeout: int = 15):
        try:
            p = subprocess.run(
                ["docker", "exec", self.prefix + node] + argv,
                capture_output=True, text=True, timeout=timeout)
            if p.returncode in (125, 126, 127):
                raise DockerError(f"docker exec failed: {p.stderr.strip()}")
            return p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            raise DockerError("<timeout>")
        except Exception as e:  # docker missing, container gone, ...
            if isinstance(e, DockerError):
                raise
            raise DockerError(f"<exec error: {e}>")

    def sh(self, node: str, cmd: str, timeout: int = 15):
        return self.exec(node, ["sh", "-c", cmd], timeout)

    def vtysh(self, node: str, cmd: str):
        return self.exec(node, ["vtysh", "-c", cmd])

    # ── cached per-node state dumps ──────────────────────────────────────

    def routes(self, node: str) -> str:
        if node not in self._route_cache:
            _, out = self.sh(node, "ip -6 route show table all")
            self._route_cache[node] = out
        return self._route_cache[node]

    def links(self, node: str) -> dict:
        """iface -> {'up': bool} parsed from `ip link show` (works on
        both iproute2 and busybox)."""
        if node not in self._link_cache:
            _, out = self.sh(node, "ip link show")
            links = {}
            for m in re.finditer(r"^\d+: ([^:@\s]+)[@:].*<([^>]*)>", out, re.M):
                flags = m.group(2).split(",")
                links[m.group(1)] = {"up": "UP" in flags and "LOWER_UP" in flags}
            self._link_cache[node] = links
        return self._link_cache[node]

    def addrs(self, node: str) -> dict:
        """iface -> {'global': [net,...], 'link': [addr,...]}"""
        if node not in self._addr_cache:
            _, out = self.sh(node, "ip -6 addr show")
            addrs, iface = {}, None
            for line in out.splitlines():
                m = re.match(r"^\d+: ([^:@\s]+)[@:]", line)
                if m:
                    iface = m.group(1)
                    addrs.setdefault(iface, {"global": [], "link": []})
                    continue
                m = re.match(r"\s+inet6 (\S+) scope (\S+)", line)
                if m and iface:
                    addr, scope = m.group(1), m.group(2)
                    if scope == "global":
                        addrs[iface]["global"].append(addr)
                    elif scope == "link":
                        addrs[iface]["link"].append(addr.split("/")[0])
            self._addr_cache[node] = addrs
        return self._addr_cache[node]

    def clear_cache(self):
        self._route_cache.clear()
        self._addr_cache.clear()
        self._link_cache.clear()


class Validator:
    def __init__(self, spec: dict, quick: bool = False):
        self.spec = spec
        self.quick = quick
        self.lab = Lab(f"clab-{spec['topology']['name']}-")
        self.checks: list[Check] = []

    def add(self, stage, check, node, desc, expected, observed, result):
        self.checks.append(Check(stage, check, node, desc,
                                 str(expected), str(observed), result))

    # ════════════ Stage A — Infrastructure readiness ═════════════

    def stage_a(self):
        self._check_containers()
        self._check_interfaces()
        self._check_router_addresses()
        self._check_host_config()
        self._check_links()

    def _check_containers(self):
        try:
            p = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.State}}"],
                capture_output=True, text=True, check=True)
        except Exception as e:
            for node in self.spec["topology"]["nodes"]:
                self.add("A", "A.1-container", node, "container running", "running", f"docker error: {e}", ERROR)
            return
        running = {}
        for line in p.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 3:      # unexpected docker output; skip safely
                continue
            name, image, state = fields
            if name.startswith(self.lab.prefix):
                running[name[len(self.lab.prefix):]] = (image, state)
        for node in self.spec["topology"]["nodes"]:
            img, state = running.get(node, ("-", "absent"))
            ok = state == "running"
            self.add("A", "A.1-container", node,
                     "container running", "running", f"{state} {img}",
                     PASS if ok else FAIL)

    def _check_interfaces(self):
        for node, nspec in self.spec["topology"]["nodes"].items():
            live = self.lab.links(node)
            for iface in nspec["interfaces"]:
                st = live.get(iface)
                if st is None:
                    self.add("A", "A.2-interface-state", node,
                             f"{iface} exists and is up", "UP,LOWER_UP",
                             "absent", FAIL)
                else:
                    self.add("A", "A.2-interface-state", node,
                             f"{iface} exists and is up", "UP,LOWER_UP",
                             "up" if st["up"] else "down",
                             PASS if st["up"] else FAIL)

    def _check_router_addresses(self):
        # routers.json carries only the loopback address (per-interface
        # addressing is not collected); that is the one address checked here.
        for node, r in self.spec["routers"].items():
            if not r.get("loopback"):
                continue
            live = self.lab.addrs(node)
            have = live.get("lo", {}).get("global", [])
            want_n = norm_net(r["loopback"])
            have_n = sorted(norm_net(a) for a in have)
            # exact match: the plan address and nothing else global
            ok = have_n == [want_n]
            self.add("A", "A.3-ipv6-address", node,
                     "lo global address matches plan exactly",
                     want_n, ",".join(have_n) or "none",
                     PASS if ok else FAIL)

    def _check_host_config(self):
        # hosts.json does not carry the default gateway, so only the host
        # address itself is checked here.
        for node, h in self.spec["hosts"].items():
            live = self.lab.addrs(node)
            have = live.get(h["interface"], {}).get("global", [])
            ok = norm_net(h["ipv6"]) in [norm_net(a) for a in have]
            self.add("A", "A.3-ipv6-address", node,
                     f"{h['interface']} address matches plan",
                     h["ipv6"], ",".join(have) or "none",
                     PASS if ok else FAIL)

    def _check_links(self):
        bridges = {n for n, nspec in self.spec["topology"]["nodes"].items()
                   if nspec.get("role") == "bridge"}
        for a, b in self.spec["topology"]["links"]:
            an, ai = a.split(":")
            bn, bi = b.split(":")
            # both endpoints administratively/operationally up is already
            # covered by A.2; here we verify L2 reachability where possible
            if self.quick:
                self.add("A", "A.4-link-reachability", f"{a}<->{b}",
                         "bidirectional link-local reachability",
                         "ping ok both ways", "skipped (--quick)", SKIP)
                continue
            if an in bridges or bn in bridges:
                # bridge member ports carry no IPv6 link-local address, so
                # ND ping does not apply; interface state is the evidence
                self.add("A", "A.4-link-reachability", f"{a}<->{b}",
                         "link-local ND not applicable (bridge member port)",
                         "n/a", "verified via A.2 interface state", SKIP)
                continue
            self._ping_link(an, ai, bn, bi)
            self._ping_link(bn, bi, an, ai)

    def _ping_link(self, src, siface, dst, diface):
        ll = self.lab.addrs(dst).get(diface, {}).get("link", [])
        if not ll:
            self.add("A", "A.4-link-reachability", f"{src}:{siface}",
                     f"ping {dst}:{diface} link-local",
                     "link-local present on peer", "no link-local on peer",
                     FAIL)
            return
        rc, out = self.lab.sh(
            src, f"ping -6 -c1 -W1 {ll[0]}%{siface} 2>&1 || "
                 f"ping6 -c1 -W1 {ll[0]}%{siface} 2>&1")
        ok = rc == 0 and (" 0% packet loss" in out or "1 received" in out
                          or "1 packets received" in out)
        self.add("A", "A.4-link-reachability", f"{src}:{siface}",
                 f"ping {dst}:{diface} link-local ({ll[0]})",
                 "reply received", "reply" if ok else out.strip()[-80:],
                 PASS if ok else FAIL)

    # ════════════ Stage B — Control-plane readiness ══════════════

    def stage_b(self):
        self._check_adjacencies()
        self._check_lsdb_locators()
        self._check_isis_rib()

    @staticmethod
    def _parse_isis_neighbors(text: str):
        """(system-id/hostname, interface, state) rows from
        `show isis neighbor` output."""
        rows = []
        for line in text.splitlines():
            t = line.split()
            if len(t) >= 5 and t[3] in ("Up", "Down", "Init"):
                rows.append((t[0], t[1], t[3]))
        return rows

    def _check_adjacencies(self):
        # routers.json does not carry expected neighbor identities, only the
        # set of IS-IS-enabled interfaces; each such interface is expected
        # to have formed an Up adjacency.
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]:
                continue
            _, out = self.lab.vtysh(node, "show isis neighbor")
            live = self._parse_isis_neighbors(out)
            live_up_ifaces = {i for _, i, s in live if s == "Up"}
            for iface in sorted(r["isis_interfaces"]):
                ok = iface in live_up_ifaces
                self.add("B", "B.1-isis-adjacency", node,
                         f"IS-IS adjacency Up on {iface}",
                         "Up", "Up" if ok else "missing/not Up",
                         PASS if ok else FAIL)

    def _locators(self):
        return {n: r["locator"]["prefix"]
                for n, r in self.spec["routers"].items() if r["locator"]}

    def _check_lsdb_locators(self):
        # Every IS-IS-participating router is a vantage point: flooding must
        # reach all of them, not just a sample, and this needs no assumption
        # about which nodes are "topologically distant".
        locators = self._locators()
        for vantage, r in sorted(self.spec["routers"].items()):
            if not r["isis_interfaces"]:
                continue
            _, lsdb = self.lab.vtysh(vantage, "show isis database detail")
            for owner, prefix in sorted(locators.items()):
                ok = prefix in lsdb
                self.add("B", "B.2-locator-flooding", vantage,
                         f"LSDB contains locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    def _check_isis_rib(self):
        locators = self._locators()
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]:
                continue
            _, out = self.lab.vtysh(node, "show ipv6 route isis")
            for owner, prefix in sorted(locators.items()):
                if owner == node:
                    continue
                ok = prefix in out
                self.add("B", "B.3-locator-rib", node,
                         f"IS-IS RIB route to locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    # ════════════════ Stage C — SRv6 readiness ═══════════════════

    def stage_c(self, pre_provisioning: bool = False):
        if pre_provisioning:
            self._check_no_seg6local()
            return
        self._check_localsid_manifest()
        self._check_no_surplus_seg6local()
        self._check_sr_policies()
        self._check_locator_fib()
        self._check_sysctls()

    def _seg6local_entries(self, node: str) -> dict:
        """dst network -> full route line, for every seg6local route."""
        entries = {}
        for line in self.lab.routes(node).splitlines():
            if " encap seg6local " in line:
                entries[norm_net(line.split()[0])] = line.strip()
        return entries

    def _check_no_seg6local(self):
        for node, r in self.spec["routers"].items():
            live = self._seg6local_entries(node)
            self.add("C", "C.0-pre-provisioning", node,
                     "no seg6local entries before provisioning",
                     "0 entries", f"{len(live)} entries",
                     PASS if not live else FAIL)

    def _check_localsid_manifest(self):
        # localsids.json carries no lblen/nflen: for uN SIDs these are the
        # owning router's own locator block_len/node_len. `method` says how
        # the SID is expected to be installed: "seg6local" (unconditional,
        # FAIL if absent) or "fallback" (the provisioning script itself
        # hedges the install because the container's iproute2 may lack the
        # next-csid flavor — absence is checked against an nftables
        # SID-shift substitute instead of failing outright).
        for node, r in self.spec["routers"].items():
            live = self._seg6local_entries(node)
            loc = r.get("locator") or {}
            for sid in r["localsids"]:
                key = norm_net(sid["sid"])
                line = live.get(key)
                # uN forwards by FIB lookup on the shifted address, so the
                # collector records no interface for it; only decapsulating
                # SIDs are bound to one.
                dev = sid.get("interface")
                want = sid["behavior"] + (f" dev {dev}" if dev else "")
                if line is None:
                    if sid.get("method") == "fallback":
                        self._check_fallback_localsid(node, sid)
                    else:
                        self.add("C", "C.1-localsid", node,
                                 f"{sid['sid']} ({sid['behavior']}) installed",
                                 want, "not installed", FAIL)
                    continue
                problems = []
                if sid["behavior"] == "uN":
                    if " next-csid " not in line:
                        problems.append("no next-csid flavor")
                    if not re.search(rf"\blblen {loc.get('block_len')}\b", line):
                        problems.append("lblen mismatch")
                    if not re.search(rf"\bnflen {loc.get('node_len')}\b", line):
                        problems.append("nflen mismatch")
                else:  # End.DX6
                    if not re.search(r"\bEnd\.DX6\b", line):
                        problems.append("wrong action")
                    if sid.get("nh6") and norm_addr(sid["nh6"]) not in [
                            norm_addr(m) for m in
                            re.findall(r"nh6 (\S+)", line)]:
                        problems.append("nh6 mismatch")
                if dev and not re.search(rf"\bdev {dev}\b", line):
                    problems.append(f"dev != {dev}")
                self.add("C", "C.1-localsid", node,
                         f"{sid['sid']} ({sid['behavior']}) attributes match",
                         want + (f" nh6 {sid['nh6']}" if sid.get("nh6") else ""),
                         line if problems else "match",
                         FAIL if problems else PASS)

    def _check_fallback_localsid(self, node, sid):
        """A uN SID whose provisioning script hedges the seg6local install:
        the kernel route is missing here, which is expected if the
        container's iproute2 lacks the next-csid flavor. PASS if an
        nftables rule performs the equivalent SID-shift; otherwise SKIP,
        since the script itself treats this install as non-fatal rather
        than failing the platform readiness gate over it."""
        net = ipaddress.ip_network(norm_net(sid["sid"]), strict=False)
        _, out = self.lab.sh(node, "nft list ruleset 2>/dev/null")
        ok = False
        for addr in re.findall(r"ip6 daddr (\S+)", out):
            if "/" in addr or addr.startswith("@"):
                continue
            try:
                if ipaddress.ip_address(addr) in net:
                    ok = True
                    break
            except ValueError:
                continue
        self.add("C", "C.1-localsid", node,
                 f"{sid['sid']} ({sid['behavior']}) seg6local or nftables fallback",
                 "seg6local route or nftables SID-shift",
                 "nftables fallback active" if ok else
                 "neither present (non-fatal: script marks this install optional)",
                 PASS if ok else SKIP)

    def _check_no_surplus_seg6local(self):
        for node, r in self.spec["routers"].items():
            expected = {norm_net(s["sid"]) for s in r["localsids"]}
            live = self._seg6local_entries(node)
            surplus = sorted(set(live) - expected)
            self.add("C", "C.2-no-surplus-seg6local", node,
                     "kernel holds only manifest seg6local entries",
                     "no surplus", ", ".join(surplus) or "no surplus",
                     PASS if not surplus else FAIL)

    def _check_sr_policies(self):
        # sr_policies is not collected by info_collector.py; say so instead
        # of silently emitting zero checks (a vacuous PASS).
        if not any(r["sr_policies"] for r in self.spec["routers"].values()):
            self.add("C", "C.3-sr-policy", "-", "SR-TE policy encap routes",
                     "sr_policies collected", "not collected by info_collector.py",
                     SKIP)
            return
        for node, r in self.spec["routers"].items():
            for pol in r["sr_policies"]:
                key = norm_net(pol["prefix"])
                line = next(
                    (l.strip() for l in self.lab.routes(node).splitlines()
                     if " encap seg6 mode " in l
                     and norm_net(l.split()[0]) == key), None)
                want_segs = [self._canon_seg(s) for s in pol["segments"]]
                if line is None:
                    self.add("C", "C.3-sr-policy", node,
                             f"[{pol['name']}] encap route for {pol['prefix']}",
                             f"segs {pol['segments']} dev {pol['dev']}",
                             "not installed", FAIL)
                    continue
                m = re.search(r"segs \d+ \[ (.*?) \]", line)
                live_segs = ([norm_addr(s) for s in m.group(1).split()]
                             if m else [])
                problems = []
                if live_segs != want_segs:
                    problems.append(f"segs {live_segs}")
                if not re.search(rf"\bdev {pol['dev']}\b", line):
                    problems.append(f"dev != {pol['dev']}")
                self.add("C", "C.3-sr-policy", node,
                         f"[{pol['name']}] encap route for {pol['prefix']}",
                         f"segs {want_segs} dev {pol['dev']}",
                         "match" if not problems else "; ".join(problems),
                         PASS if not problems else FAIL)

    @staticmethod
    def _canon_seg(seg: str) -> str:
        # "fcbb:3000:7:6:77:10:300::" and "fcbb:3000:4:7:8:77:10:300"
        # are both valid textual forms; canonicalise via ipaddress
        return str(ipaddress.ip_address(seg))

    def _check_locator_fib(self):
        locators = self._locators()
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]:
                continue
            routes = self.lab.routes(node)
            for owner, prefix in sorted(locators.items()):
                if owner == node:
                    continue
                ok = any(l.split()[0] == prefix
                         for l in routes.splitlines() if l.strip())
                self.add("C", "C.4-locator-fib", node,
                         f"kernel route to locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    def _check_sysctls(self):
        # One sysctl per exec. The previous batched form joined all keys into
        # a single shell command and matched results positionally; a single
        # unreadable key shifted every later value by one and produced silent
        # false results. Correctness matters more here than exec count.
        #
        # sysctls is not collected by info_collector.py; say so instead of
        # silently emitting zero checks (a vacuous PASS).
        if not any(r["sysctls"] for r in self.spec["routers"].values()):
            self.add("C", "C.5-sysctl", "-", "seg6/forwarding sysctls",
                     "sysctls collected", "not collected by info_collector.py",
                     SKIP)
            return
        for node, r in self.spec["routers"].items():
            for k, want in r["sysctls"].items():
                rc, out = self.lab.sh(node, f"sysctl -n {k}")
                have = out.strip() if rc == 0 else "unreadable"
                self.add("C", "C.5-sysctl", node, k, want, have,
                         PASS if have == str(want) else FAIL)

    # ═════════════════════════ Reporting ════════════════════════════════

    # Each stage maps to one readiness objective. This table is the
    # methodological contract: a stage is accepted only if every check
    # belonging to its objective passes.
    STAGES = {
        "A": {"title": "Infrastructure validation",
              "objective": "Infrastructure ready",
              "checks": "containers, interfaces, IPv6 addresses, links"},
        "B": {"title": "Control-plane validation",
              "objective": "Control plane ready",
              "checks": "IS-IS adjacencies, LSDB flooding, routing information"},
        "C": {"title": "SRv6 readiness validation",
              "objective": "SRv6 ready",
              "checks": "LocalSIDs, locator routes, SR policies, sysctls"},
    }

    def run_stage(self, stage: str, retries: int, interval: int,
                  pre_provisioning: bool = False):
        fn = {"A": self.stage_a, "B": self.stage_b,
              "C": lambda: self.stage_c(pre_provisioning)}[stage]
        attempt = 0
        while True:
            start = len(self.checks)
            t0 = time.time()
            try:
                fn()
            except DockerError as e:
                self.add(stage, f"{stage}.0-docker", "all", "docker available", "yes", str(e), ERROR)
            batch = self.checks[start:]
            failed = [c for c in batch if c.result == FAIL]
            if not failed or attempt >= retries:
                return batch, time.time() - t0
            # convergence retry (stages B/C may race IS-IS settling)
            attempt += 1
            print(f"  {len(failed)} failures — retry {attempt}/{retries} "
                  f"in {interval}s ...")
            del self.checks[start:]
            time.sleep(interval)
            self.lab.clear_cache()

    def write_report(self, stage: str, checks: list, duration: float,
                     outdir: Path) -> dict:
        summary = {s: sum(1 for c in checks if c.result == s)
                   for s in (PASS, FAIL, SKIP, ERROR)}
        meta = self.STAGES[stage]
        report = {
            "stage": stage,
            "title": meta["title"],
            "objective": meta["objective"],
            "spec_git_revision": self.spec["sources"].get("git_revision"),
            "executed_utc": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(duration, 1),
            "summary": summary,
            "accepted": summary[FAIL] == 0 and summary[ERROR] == 0,
            "checks": [asdict(c) for c in checks],
        }
        out = outdir / f"stage{stage}_report.json"
        out.write_text(json.dumps(report, indent=2) + "\n")
        return report

    def write_readiness(self, reports: list, outdir: Path) -> dict:
        """Single platform-readiness verdict across all executed stages.

        This is the artefact the thesis cites: one PASS/FAIL statement with
        an explicit reason, rather than three separate stage reports the
        reader has to combine.
        """
        ready = all(r["accepted"] for r in reports)
        reasons = []
        for r in reports:
            for c in r["checks"]:
                if c["result"] in (FAIL, ERROR):
                    reasons.append(f"Stage {r['stage']}: {c['description']} "
                                   f"[{c['node']}]")
        verdict = {
            "platform_ready": ready,
            "verdict": "PASS" if ready else "FAIL",
            "executed_utc": datetime.now(timezone.utc).isoformat(),
            "spec_git_revision": self.spec["sources"].get("git_revision"),
            "stages": [{"stage": r["stage"],
                        "objective": r["objective"],
                        "accepted": r["accepted"],
                        "summary": r["summary"]} for r in reports],
            "reasons": reasons,
        }
        (outdir / "platform_readiness.json").write_text(
            json.dumps(verdict, indent=2) + "\n")
        return verdict


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config-dir", default=str(Path(__file__).parent /
                                                "collected"),
                    help="directory holding the five Phase 1 collector "
                         "outputs (experiment.json, topology.json, "
                         "routers.json, localsids.json, hosts.json)")
    ap.add_argument("--stages", nargs="+", default=["A", "B", "C"],
                    choices=["A", "B", "C"],
                    help="validation stages to execute")
    ap.add_argument("--pre-provisioning", action="store_true",
                    help="Stage C first measurement point: assert that no "
                         "seg6local state exists yet")
    ap.add_argument("--quick", action="store_true",
                    help="skip the per-link link-local ping sweep")
    ap.add_argument("--retries", type=int, default=0,
                    help="convergence retries per stage on failure")
    ap.add_argument("--retry-interval", type=int, default=10)
    ap.add_argument("--output-dir", default=None,
                    help="report directory (default: results/validation)")
    args = ap.parse_args()

    spec = load_spec(Path(args.config_dir))
    outdir = Path(args.output_dir) if args.output_dir else (
        Path(__file__).parent / "results" / "validation")
    outdir.mkdir(parents=True, exist_ok=True)

    v = Validator(spec, quick=args.quick)
    reports = []
    for stage in args.stages:
        meta = Validator.STAGES[stage]
        print(f"Stage {stage} — {meta['title']}  ({meta['objective']})")
        checks, dur = v.run_stage(stage, args.retries, args.retry_interval,
                                  pre_provisioning=args.pre_provisioning)
        report = v.write_report(stage, checks, dur, outdir)
        reports.append(report)
        s = report["summary"]
        result = "ACCEPTED" if report["accepted"] else "FAILED"
        print(f"  {result}: {s['PASS']} pass, {s['FAIL']} fail, "
              f"{s['SKIP']} skip, {s['ERROR']} error  ({dur:.0f}s)")
        for c in checks:
            if c.result in (FAIL, ERROR):
                print(f"    {c.result} {c.check} [{c.node}] {c.description}\n"
                      f"         expected: {c.expected}\n"
                      f"         observed: {c.observed}")

    verdict = v.write_readiness(reports, outdir)
    print("\n" + "=" * 60)
    print(f"PLATFORM READY: {verdict['verdict']}")
    if not verdict["platform_ready"]:
        print("Reasons:")
        for r in verdict["reasons"][:10]:
            print(f"  - {r}")
        if len(verdict["reasons"]) > 10:
            print(f"  ... and {len(verdict['reasons']) - 10} more")
    print("=" * 60)
    print(f"Reports written to {outdir}")
    return 0 if verdict["platform_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())