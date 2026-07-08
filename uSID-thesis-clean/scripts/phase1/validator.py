#!/usr/bin/env python3
"""validator.py — platform validation Phases 1-3 against expected_state.json.

Implements the validation methodology of the platform-validation chapter:

    Phase 1  Infrastructure   containers, interfaces, IPv6 addressing, links
    Phase 2  Control plane    IS-IS adjacencies, locator flooding, IS-IS RIB
    Phase 3  Data plane       LocalSID manifest, surplus seg6local state,
                              SR-TE policies, locator FIB routes, sysctls

Every check compares live state (queried read-only via `docker exec`)
against the experiment specification `expected_state.json`, which is
generated from the declarative sources and never from the running network.
Results are emitted as per-phase structured reports (phaseN_report.json)
with expected/observed values for every check.

Usage:
    python3 validator.py                        # phases 1 2 3
    python3 validator.py --phases 2 3           # subset
    python3 validator.py --pre-provisioning     # phase 3 two-point check:
                                                # assert zero seg6local state
    python3 validator.py --quick                # skip link-local ping sweep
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

# LSDB flooding is verified from topologically distant vantage points.
LSDB_VANTAGE_POINTS = ["edge1", "edge4"]


@dataclass
class Check:
    phase: int
    check: str          # e.g. "1.2-interface-state"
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
            return p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            return 124, "<timeout>"
        except Exception as e:  # docker missing, container gone, ...
            return 125, f"<exec error: {e}>"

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

    def add(self, phase, check, node, desc, expected, observed, result):
        self.checks.append(Check(phase, check, node, desc,
                                 str(expected), str(observed), result))

    # ═════════════════════ Phase 1 — Infrastructure ═════════════════════

    def phase1(self):
        self._check_containers()
        self._check_interfaces()
        self._check_router_addresses()
        self._check_host_config()
        self._check_links()

    def _check_containers(self):
        p = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.State}}"],
            capture_output=True, text=True)
        running = {}
        for line in p.stdout.splitlines():
            name, image, state = line.split("\t")
            if name.startswith(self.lab.prefix):
                running[name[len(self.lab.prefix):]] = (image, state)
        for node, nspec in self.spec["topology"]["nodes"].items():
            img, state = running.get(node, ("-", "absent"))
            ok = state == "running" and img == nspec["image"]
            self.add(1, "1.1-container", node,
                     "container running with declared image",
                     f"running {nspec['image']}", f"{state} {img}",
                     PASS if ok else FAIL)

    def _check_interfaces(self):
        for node, nspec in self.spec["topology"]["nodes"].items():
            live = self.lab.links(node)
            for iface in nspec["interfaces"]:
                st = live.get(iface)
                if st is None:
                    self.add(1, "1.2-interface-state", node,
                             f"{iface} exists and is up", "UP,LOWER_UP",
                             "absent", FAIL)
                else:
                    self.add(1, "1.2-interface-state", node,
                             f"{iface} exists and is up", "UP,LOWER_UP",
                             "up" if st["up"] else "down",
                             PASS if st["up"] else FAIL)

    def _check_router_addresses(self):
        for node, r in self.spec["routers"].items():
            live = self.lab.addrs(node)
            expected = {i: v["ipv6"] for i, v in r["interfaces"].items()
                        if v.get("ipv6")}
            if r.get("loopback"):
                expected["lo"] = r["loopback"]
            for iface, want in expected.items():
                have = live.get(iface, {}).get("global", [])
                want_n = norm_net(want)
                have_n = sorted(norm_net(a) for a in have)
                # exact match: the plan address and nothing else global
                ok = have_n == [want_n]
                self.add(1, "1.3-ipv6-address", node,
                         f"{iface} global address matches plan exactly",
                         want_n, ",".join(have_n) or "none",
                         PASS if ok else FAIL)

    def _check_host_config(self):
        for node, h in self.spec["hosts"].items():
            live = self.lab.addrs(node)
            have = live.get(h["interface"], {}).get("global", [])
            ok = norm_net(h["ipv6"]) in [norm_net(a) for a in have]
            self.add(1, "1.3-ipv6-address", node,
                     f"{h['interface']} address matches plan",
                     h["ipv6"], ",".join(have) or "none",
                     PASS if ok else FAIL)
            _, out = self.lab.sh(node, "ip -6 route show default")
            m = re.search(r"default via (\S+)", out)
            ok = bool(m) and norm_addr(m.group(1)) == norm_addr(h["gateway"])
            self.add(1, "1.3-default-gateway", node,
                     "default route via expected gateway",
                     h["gateway"], m.group(1) if m else "none",
                     PASS if ok else FAIL)

    def _check_links(self):
        bridges = set(self.spec["bridges"])
        for a, b in self.spec["topology"]["links"]:
            an, ai = a.split(":")
            bn, bi = b.split(":")
            # both endpoints administratively/operationally up is already
            # covered by 1.2; here we verify L2 reachability where possible
            if self.quick:
                self.add(1, "1.4-link-reachability", f"{a}<->{b}",
                         "bidirectional link-local reachability",
                         "ping ok both ways", "skipped (--quick)", SKIP)
                continue
            if an in bridges or bn in bridges:
                # bridge member ports carry no IPv6 link-local address, so
                # ND ping does not apply; interface state is the evidence
                self.add(1, "1.4-link-reachability", f"{a}<->{b}",
                         "link-local ND not applicable (bridge member port)",
                         "n/a", "verified via 1.2 interface state", SKIP)
                continue
            self._ping_link(an, ai, bn, bi)
            self._ping_link(bn, bi, an, ai)

    def _ping_link(self, src, siface, dst, diface):
        ll = self.lab.addrs(dst).get(diface, {}).get("link", [])
        if not ll:
            self.add(1, "1.4-link-reachability", f"{src}:{siface}",
                     f"ping {dst}:{diface} link-local",
                     "link-local present on peer", "no link-local on peer",
                     FAIL)
            return
        rc, out = self.lab.sh(
            src, f"ping -6 -c1 -W1 {ll[0]}%{siface} 2>&1 || "
                 f"ping6 -c1 -W1 {ll[0]}%{siface} 2>&1")
        ok = rc == 0 and (" 0% packet loss" in out or "1 received" in out
                          or "1 packets received" in out)
        self.add(1, "1.4-link-reachability", f"{src}:{siface}",
                 f"ping {dst}:{diface} link-local ({ll[0]})",
                 "reply received", "reply" if ok else out.strip()[-80:],
                 PASS if ok else FAIL)

    # ═════════════════════ Phase 2 — Control plane ══════════════════════

    def phase2(self):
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
        # Neighbors are identified by node name: the IS-IS dynamic-hostname
        # TLV follows the system hostname (set by containerlab to the node
        # name), not the FRR `hostname` statement — verified empirically.
        for node, r in self.spec["routers"].items():
            if not r["isis_neighbors"]:
                continue
            _, out = self.lab.vtysh(node, "show isis neighbor")
            live = self._parse_isis_neighbors(out)
            live_up = {(h, i) for h, i, s in live if s == "Up"}
            expected = {(n["neighbor"], n["local_interface"])
                        for n in r["isis_neighbors"]}
            for adj in sorted(expected):
                ok = adj in live_up
                self.add(2, "2.1-isis-adjacency", node,
                         f"adjacency to {adj[0]} on {adj[1]} is Up",
                         "Up", "Up" if ok else "missing/not Up",
                         PASS if ok else FAIL)
            for extra in sorted(live_up - expected):
                self.add(2, "2.1-isis-adjacency", node,
                         f"unexpected adjacency {extra[0]} on {extra[1]}",
                         "absent", "Up", FAIL)

    def _locators(self):
        return {n: r["locator"]["prefix"]
                for n, r in self.spec["routers"].items() if r["locator"]}

    def _check_lsdb_locators(self):
        locators = self._locators()
        for vantage in LSDB_VANTAGE_POINTS:
            _, lsdb = self.lab.vtysh(vantage, "show isis database detail")
            for owner, prefix in sorted(locators.items()):
                ok = prefix in lsdb
                self.add(2, "2.2-locator-flooding", vantage,
                         f"LSDB contains locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    def _check_isis_rib(self):
        locators = self._locators()
        for node, r in self.spec["routers"].items():
            if not r["isis_neighbors"]:
                continue
            _, out = self.lab.vtysh(node, "show ipv6 route isis")
            for owner, prefix in sorted(locators.items()):
                if owner == node:
                    continue
                ok = prefix in out
                self.add(2, "2.3-locator-rib", node,
                         f"IS-IS RIB route to locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    # ═══════════════════════ Phase 3 — Data plane ═══════════════════════

    def phase3(self, pre_provisioning: bool = False):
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
            if "seg6local" in line:
                entries[norm_net(line.split()[0])] = line.strip()
        return entries

    def _check_no_seg6local(self):
        for node, r in self.spec["routers"].items():
            live = self._seg6local_entries(node)
            self.add(3, "3.0-pre-provisioning", node,
                     "no seg6local entries before provisioning",
                     "0 entries", f"{len(live)} entries",
                     PASS if not live else FAIL)

    def _check_localsid_manifest(self):
        for node, r in self.spec["routers"].items():
            live = self._seg6local_entries(node)
            for sid in r["localsids"]:
                key = norm_net(sid["sid"])
                line = live.get(key)
                conditional = sid["install"] == "conditional"
                if line is None:
                    self.add(3, "3.1-localsid", node,
                             f"{sid['sid']} ({sid['behavior']}) installed",
                             f"{sid['behavior']} dev {sid['interface']}",
                             "not installed",
                             SKIP if conditional else FAIL)
                    continue
                problems = []
                if sid["behavior"] == "uN":
                    if "next-csid" not in line:
                        problems.append("no next-csid flavor")
                    if f"lblen {sid['lblen']}" not in line:
                        problems.append("lblen mismatch")
                    if f"nflen {sid['nflen']}" not in line:
                        problems.append("nflen mismatch")
                else:  # End.DX6
                    if "End.DX6" not in line:
                        problems.append("wrong action")
                    if sid.get("nh6") and norm_addr(sid["nh6"]) not in [
                            norm_addr(m) for m in
                            re.findall(r"nh6 (\S+)", line)]:
                        problems.append("nh6 mismatch")
                if f"dev {sid['interface']}" not in line:
                    problems.append(f"dev != {sid['interface']}")
                self.add(3, "3.1-localsid", node,
                         f"{sid['sid']} ({sid['behavior']}) attributes match",
                         f"{sid['behavior']} dev {sid['interface']}"
                         + (f" nh6 {sid['nh6']}" if sid.get("nh6") else ""),
                         line if problems else "match",
                         FAIL if problems else PASS)

    def _check_no_surplus_seg6local(self):
        for node, r in self.spec["routers"].items():
            expected = {norm_net(s["sid"]) for s in r["localsids"]}
            live = self._seg6local_entries(node)
            surplus = sorted(set(live) - expected)
            self.add(3, "3.2-no-surplus-seg6local", node,
                     "kernel holds only manifest seg6local entries",
                     "no surplus", ", ".join(surplus) or "no surplus",
                     PASS if not surplus else FAIL)

    def _check_sr_policies(self):
        for node, r in self.spec["routers"].items():
            for pol in r["sr_policies"]:
                key = norm_net(pol["prefix"])
                line = next(
                    (l.strip() for l in self.lab.routes(node).splitlines()
                     if "seg6 mode" in l
                     and norm_net(l.split()[0]) == key), None)
                want_segs = [self._canon_seg(s) for s in pol["segments"]]
                if line is None:
                    self.add(3, "3.3-sr-policy", node,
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
                if f"dev {pol['dev']}" not in line:
                    problems.append(f"dev != {pol['dev']}")
                self.add(3, "3.3-sr-policy", node,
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
            if not r["isis_neighbors"]:
                continue
            routes = self.lab.routes(node)
            for owner, prefix in sorted(locators.items()):
                if owner == node:
                    continue
                ok = any(l.split()[0] == prefix
                         for l in routes.splitlines() if l.strip())
                self.add(3, "3.4-locator-fib", node,
                         f"kernel route to locator of {owner}",
                         prefix, "present" if ok else "absent",
                         PASS if ok else FAIL)

    def _check_sysctls(self):
        for node, r in self.spec["routers"].items():
            keys = list(r["sysctls"])
            _, out = self.lab.sh(
                node, ";".join(f"sysctl -n {k}" for k in keys))
            values = out.split()
            for idx, (k, want) in enumerate(r["sysctls"].items()):
                have = values[idx] if idx < len(values) else "?"
                self.add(3, "3.5-sysctl", node, k, want, have,
                         PASS if have == str(want) else FAIL)

    # ═════════════════════════ Reporting ════════════════════════════════

    PHASE_TITLES = {1: "Infrastructure validation",
                    2: "Control-plane validation",
                    3: "Data-plane validation"}

    def run_phase(self, phase: int, retries: int, interval: int,
                  pre_provisioning: bool = False):
        fn = {1: self.phase1, 2: self.phase2,
              3: lambda: self.phase3(pre_provisioning)}[phase]
        attempt = 0
        while True:
            start = len(self.checks)
            t0 = time.time()
            fn()
            batch = self.checks[start:]
            failed = [c for c in batch if c.result == FAIL]
            if not failed or attempt >= retries:
                return batch, time.time() - t0
            # convergence retry (phase 2/3 may race IS-IS settling)
            attempt += 1
            print(f"  {len(failed)} failures — retry {attempt}/{retries} "
                  f"in {interval}s ...")
            del self.checks[start:]
            time.sleep(interval)
            self.lab.clear_cache()

    def write_report(self, phase: int, checks: list, duration: float,
                     outdir: Path) -> dict:
        summary = {s: sum(1 for c in checks if c.result == s)
                   for s in (PASS, FAIL, SKIP, ERROR)}
        report = {
            "phase": phase,
            "title": self.PHASE_TITLES[phase],
            "spec_git_revision": self.spec["sources"]["git_revision"],
            "executed_utc": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(duration, 1),
            "summary": summary,
            "accepted": summary[FAIL] == 0 and summary[ERROR] == 0,
            "checks": [asdict(c) for c in checks],
        }
        out = outdir / f"phase{phase}_report.json"
        out.write_text(json.dumps(report, indent=2) + "\n")
        return report


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--spec", default=str(Path(__file__).parent /
                                          "expected_state.json"))
    ap.add_argument("--phases", nargs="+", type=int, default=[1, 2, 3],
                    choices=[1, 2, 3])
    ap.add_argument("--pre-provisioning", action="store_true",
                    help="phase 3 first measurement point: assert that no "
                         "seg6local state exists yet")
    ap.add_argument("--quick", action="store_true",
                    help="skip the per-link link-local ping sweep")
    ap.add_argument("--retries", type=int, default=0,
                    help="convergence retries per phase on failure")
    ap.add_argument("--retry-interval", type=int, default=10)
    ap.add_argument("--output-dir", default=None,
                    help="report directory (default: results/validation_<utc>)")
    args = ap.parse_args()

    spec = json.loads(Path(args.spec).read_text())
    outdir = Path(args.output_dir) if args.output_dir else (
        Path(__file__).parent / "results" /
        datetime.now(timezone.utc).strftime("validation_%Y%m%dT%H%M%SZ"))
    outdir.mkdir(parents=True, exist_ok=True)

    v = Validator(spec, quick=args.quick)
    all_accepted = True
    for phase in args.phases:
        print(f"Phase {phase} — {Validator.PHASE_TITLES[phase]}")
        checks, dur = v.run_phase(phase, args.retries, args.retry_interval,
                                  pre_provisioning=args.pre_provisioning)
        report = v.write_report(phase, checks, dur, outdir)
        s = report["summary"]
        verdict = "ACCEPTED" if report["accepted"] else "FAILED"
        print(f"  {verdict}: {s['PASS']} pass, {s['FAIL']} fail, "
              f"{s['SKIP']} skip, {s['ERROR']} error  ({dur:.0f}s)")
        for c in checks:
            if c.result in (FAIL, ERROR):
                print(f"    {c.result} {c.check} [{c.node}] {c.description}\n"
                      f"         expected: {c.expected}\n"
                      f"         observed: {c.observed}")
        all_accepted &= report["accepted"]

    print(f"\nReports written to {outdir}")
    return 0 if all_accepted else 1


if __name__ == "__main__":
    sys.exit(main())
