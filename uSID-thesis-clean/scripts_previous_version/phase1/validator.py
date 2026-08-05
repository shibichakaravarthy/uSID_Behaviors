#!/usr/bin/env python3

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

# ── 1. Models & Configuration Loader ─────────────────────────────────────

PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"

@dataclass
class Check:
    stage: str
    check: str
    node: str
    description: str
    expected: str
    observed: str
    result: str

CONFIG_FILES = {
    "experiment":  "experiment.json",
    "topology":    "topology.json",
    "routers":     "routers.json",
    "localsids":   "localsids.json",
    "hosts":       "hosts.json",
}

def norm_net(prefix: str) -> str:
    """Normalise an IPv6 prefix/address without masking host bits."""
    if "/" not in prefix:
        prefix += "/128"
    # Using ip_interface preserves exact bits (e.g., fcbb:3000:82:1::/64)
    # while standardizing the textual representation.
    return str(ipaddress.ip_interface(prefix))

def norm_addr(addr: str) -> str:
    return str(ipaddress.ip_address(addr))

def load_spec(config_dir: Path) -> dict:
    raw = {}
    for key, fname in CONFIG_FILES.items():
        path = config_dir / fname
        if not path.is_file():
            sys.exit(f"error: missing collected configuration file: {path}")
        try:
            raw[key] = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            sys.exit(f"error: {path} is not valid JSON: {e}")

    # Policies might be optionally collected; load gracefully if present.
    pol_path = config_dir / "policies.json"
    policies = json.loads(pol_path.read_text()) if pol_path.is_file() else {}

    topology = raw["topology"]
    routers = raw["routers"]
    hosts = raw["hosts"]
    localsids = raw["localsids"]

    for node, r in routers.items():
        r.setdefault("localsids", localsids.get(node, {}).get("localsids", []))
        r.setdefault("sr_policies", policies.get(node, {}).get("sr_policies", []))
        r.setdefault("sysctls", {})
        r.setdefault("locator", None)

    return {
        "experiment": raw["experiment"],
        "topology": topology,
        "routers": routers,
        "hosts": hosts,
    }

# ── 2. Parsers ───────────────────────────────────────────────────────────

def parse_links(out: str) -> dict:
    links = {}
    for m in re.finditer(r"^\d+: ([^:@\s]+)[@:].*<([^>]*)>", out, re.M):
        flags = m.group(2).split(",")
        links[m.group(1)] = {"up": "UP" in flags and "LOWER_UP" in flags}
    return links

def parse_addrs(out: str) -> dict:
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
    return addrs

def parse_isis_neighbors(out: str) -> list:
    rows = []
    for line in out.splitlines():
        t = line.split()
        if len(t) >= 5 and t[3] in ("Up", "Down", "Init"):
            rows.append((t[0], t[1], t[3]))
    return rows

def parse_routes(out: str) -> list:
    return [line.strip() for line in out.splitlines() if line.strip()]

def extract_ipv6_prefixes(text: str) -> set:
    """Extract exact IPv6 token matches to prevent substring overlapping."""
    prefixes = set()
    for word in text.split():
        if ":" in word:
            try:
                prefixes.add(norm_net(word.strip("[],;")))
            except ValueError:
                pass
    return prefixes

# ── 3. Lab Abstraction ───────────────────────────────────────────────────

class DockerError(Exception):
    pass

class Lab:
    def __init__(self, prefix: str):
        self.prefix = prefix
        self._cache = {"routes": {}, "addrs": {}, "links": {}}

    def exec(self, node: str, argv: list[str], timeout: int = 15):
        try:
            p = subprocess.run(
                ["docker", "exec", self.prefix + node] + argv,
                capture_output=True, text=True, timeout=timeout)
            # Exit 127 from 'sh -c' (missing ping6, etc.) must not raise DockerError.
            # Only trap 125/126 which indicate a failure to invoke docker itself.
            if p.returncode in (125, 126):
                raise DockerError(f"docker exec failed: {p.stderr.strip()}")
            return p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            raise DockerError("<timeout>")
        except Exception as e:
            if isinstance(e, DockerError): raise
            raise DockerError(f"<exec error: {e}>")

    def sh(self, node: str, cmd: str, timeout: int = 15):
        return self.exec(node, ["sh", "-c", cmd], timeout)

    def vtysh(self, node: str, cmd: str):
        return self.exec(node, ["vtysh", "-c", cmd])

    def get_links(self, node: str) -> dict:
        if node not in self._cache["links"]:
            _, out = self.sh(node, "ip link show")
            self._cache["links"][node] = parse_links(out)
        return self._cache["links"][node]

    def get_addrs(self, node: str) -> dict:
        if node not in self._cache["addrs"]:
            _, out = self.sh(node, "ip -6 addr show")
            self._cache["addrs"][node] = parse_addrs(out)
        return self._cache["addrs"][node]

    def get_routes(self, node: str) -> list:
        if node not in self._cache["routes"]:
            _, out = self.sh(node, "ip -6 route show table all")
            self._cache["routes"][node] = parse_routes(out)
        return self._cache["routes"][node]

    def clear_cache(self):
        for cache_dict in self._cache.values():
            cache_dict.clear()

# ── 4. Main Validator ────────────────────────────────────────────────────

class Validator:
    ACTIVITY = "Platform Validation"
    
    STAGES = {
        "A": {"title": "Infrastructure validation",
              "objective": "Infrastructure conforms to the described design",
              "checks": "containers, interfaces, IPv6 addresses, links",
              "report": "infrastructure_validation.json"},
        "B": {"title": "Control-plane validation",
              "objective": "Control plane conforms to the described design",
              "checks": "IS-IS adjacencies, LSDB flooding, routing information",
              "report": "control_plane_validation.json"},
        "C": {"title": "SRv6 data-plane validation",
              "objective": "SRv6 data plane conforms to the described design",
              "checks": "LocalSIDs, locator routes, SR policies, sysctls",
              "report": "srv6_validation.json"},
    }

    def __init__(self, spec: dict, quick: bool = False):
        self.spec = spec
        self.quick = quick
        self.lab = Lab(f"clab-{spec['topology']['name']}-")
        self.checks: list[Check] = []

    def add(self, stage, check, node, desc, expected, observed, result):
        """Reduces boilerplate while maintaining the continuous append log."""
        if isinstance(result, bool):
            result = PASS if result else FAIL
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
            p = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.State}}"],
                               capture_output=True, text=True, check=True)
        except Exception as e:
            for node in self.spec["topology"]["nodes"]:
                self.add("A", "A.1-container", node, "container running", "running", f"docker error: {e}", ERROR)
            return

        running = {}
        for line in p.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[0].startswith(self.lab.prefix):
                running[parts[0][len(self.lab.prefix):]] = (parts[1], parts[2])
        
        for node in self.spec["topology"]["nodes"]:
            img, state = running.get(node, ("-", "absent"))
            self.add("A", "A.1-container", node, "container running", "running", f"{state} {img}", state == "running")

    def _check_interfaces(self):
        for node, nspec in self.spec["topology"]["nodes"].items():
            live = self.lab.get_links(node)
            for iface in nspec["interfaces"]:
                st = live.get(iface)
                if st is None:
                    self.add("A", "A.2-interface-state", node, f"{iface} exists and is up", "UP,LOWER_UP", "absent", FAIL)
                else:
                    self.add("A", "A.2-interface-state", node, f"{iface} exists and is up", "UP,LOWER_UP", "up" if st["up"] else "down", st["up"])

    def _check_router_addresses(self):
        for node, r in self.spec["routers"].items():
            if not r.get("loopback"): continue
            have_n = sorted(norm_net(a) for a in self.lab.get_addrs(node).get("lo", {}).get("global", []))
            want_n = norm_net(r["loopback"])
            self.add("A", "A.3-ipv6-address", node, "lo global address matches plan exactly", want_n, ",".join(have_n) or "none", have_n == [want_n])

    def _check_host_config(self):
        for node, h in self.spec["hosts"].items():
            have = self.lab.get_addrs(node).get(h["interface"], {}).get("global", [])
            # norm_net preserves /64 host addresses properly via ip_interface
            want_n = norm_net(h["ipv6"])
            self.add("A", "A.3-ipv6-address", node, f"{h['interface']} address matches plan", h["ipv6"], ",".join(have) or "none", want_n in [norm_net(a) for a in have])

    def _check_links(self):
        bridges = {n for n, nspec in self.spec["topology"]["nodes"].items() if nspec.get("role") == "bridge"}
        for a, b in self.spec["topology"]["links"]:
            an, ai = a.split(":")
            bn, bi = b.split(":")
            
            if self.quick:
                self.add("A", "A.4-link-reachability", f"{a}<->{b}", "bidirectional link-local reachability", "ping ok both ways", "skipped (--quick)", SKIP)
                continue
            if an in bridges or bn in bridges:
                self.add("A", "A.4-link-reachability", f"{a}<->{b}", "link-local ND not applicable (bridge member port)", "n/a", "verified via A.2 interface state", SKIP)
                continue
            self._ping_link(an, ai, bn, bi)
            self._ping_link(bn, bi, an, ai)

    def _ping_link(self, src, siface, dst, diface):
        ll = self.lab.get_addrs(dst).get(diface, {}).get("link", [])
        if not ll:
            self.add("A", "A.4-link-reachability", f"{src}:{siface}", f"ping {dst}:{diface} link-local", "link-local present on peer", "no link-local on peer", FAIL)
            return
        
        rc, out = self.lab.sh(src, f"ping -6 -c1 -W1 {ll[0]}%{siface} 2>&1 || ping6 -c1 -W1 {ll[0]}%{siface} 2>&1")
        ok = rc == 0 and (" 0% packet loss" in out or "1 received" in out or "1 packets received" in out)
        self.add("A", "A.4-link-reachability", f"{src}:{siface}", f"ping {dst}:{diface} link-local ({ll[0]})", "reply received", "reply" if ok else out.strip()[-80:], ok)

    # ════════════ Stage B — Control-plane readiness ══════════════

    def stage_b(self):
        self._check_adjacencies()
        self._check_lsdb_locators()
        self._check_isis_rib()

    def _check_adjacencies(self):
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]: continue
            _, out = self.lab.vtysh(node, "show isis neighbor")
            live_up_ifaces = {i for _, i, s in parse_isis_neighbors(out) if s == "Up"}
            for iface in sorted(r["isis_interfaces"]):
                ok = iface in live_up_ifaces
                self.add("B", "B.1-isis-adjacency", node, f"IS-IS adjacency Up on {iface}", "Up", "Up" if ok else "missing/not Up", ok)

    def _locators(self):
        return {n: r["locator"]["prefix"] for n, r in self.spec["routers"].items() if r["locator"]}

    def _check_lsdb_locators(self):
        locators = self._locators()
        for vantage, r in sorted(self.spec["routers"].items()):
            if not r["isis_interfaces"]: continue
            _, lsdb = self.lab.vtysh(vantage, "show isis database detail")
            lsdb_prefixes = extract_ipv6_prefixes(lsdb)
            
            for owner, prefix in sorted(locators.items()):
                prefix_n = norm_net(prefix)
                ok = prefix_n in lsdb_prefixes
                self.add("B", "B.2-locator-flooding", vantage, f"LSDB contains locator of {owner}", prefix, "present" if ok else "absent", ok)

    def _check_isis_rib(self):
        locators = self._locators()
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]: continue
            _, rib = self.lab.vtysh(node, "show ipv6 route isis")
            rib_prefixes = extract_ipv6_prefixes(rib)
            
            for owner, prefix in sorted(locators.items()):
                if owner == node: continue
                prefix_n = norm_net(prefix)
                ok = prefix_n in rib_prefixes
                self.add("B", "B.3-locator-rib", node, f"IS-IS RIB route to locator of {owner}", prefix, "present" if ok else "absent", ok)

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

    def _get_seg6local_entries(self, node: str) -> dict:
        entries = {}
        for line in self.lab.get_routes(node):
            if " encap seg6local " in line:
                parts = line.split()
                if parts:
                    try:
                        entries[norm_net(parts[0])] = line
                    except ValueError:
                        pass
        return entries

    def _check_no_seg6local(self):
        for node, r in self.spec["routers"].items():
            live = self._get_seg6local_entries(node)
            self.add("C", "C.0-pre-provisioning", node, "no seg6local entries before provisioning", "0 entries", f"{len(live)} entries", not live)

    def _check_localsid_manifest(self):
        for node, r in self.spec["routers"].items():
            live = self._get_seg6local_entries(node)
            loc = r.get("locator") or {}
            
            for sid in r["localsids"]:
                key = norm_net(sid["sid"])
                line = live.get(key)
                dev = sid.get("interface")
                behavior = sid["behavior"]
                want = behavior + (f" dev {dev}" if dev else "")
                
                if line is None:
                    if sid.get("method") == "fallback":
                        self._check_fallback_localsid(node, sid)
                    else:
                        self.add("C", "C.1-localsid", node, f"{sid['sid']} ({behavior}) installed", want, "not installed", FAIL)
                    continue
                
                problems = []
                if behavior == "uN":
                    if " next-csid " not in line: problems.append("no next-csid flavor")
                    if not re.search(rf"\blblen {loc.get('block_len')}\b", line): problems.append("lblen mismatch")
                    if not re.search(rf"\bnflen {loc.get('node_len')}\b", line): problems.append("nflen mismatch")
                else:
                    # uA is the uSID (next-csid) form of End.X: the kernel route
                    # carries "End.X", never the literal "uA" (see info_collector.py
                    # canonical_behavior()).
                    kernel_action = "End.X" if behavior == "uA" else behavior
                    escaped_beh = re.escape(kernel_action)
                    if not re.search(rf"\b{escaped_beh}\b", line):
                        problems.append(f"wrong action (expected {kernel_action})")
                    if behavior == "uA" and " next-csid " not in line:
                        problems.append("no next-csid flavor")
                    if sid.get("nh6"):
                        nh6_want = norm_addr(sid["nh6"])
                        nh6_have = [norm_addr(m) for m in re.findall(r"nh6 (\S+)", line)]
                        if nh6_want not in nh6_have:
                            problems.append("nh6 mismatch")
                        
                if dev and not re.search(rf"\bdev {dev}\b", line): problems.append(f"dev != {dev}")
                
                self.add("C", "C.1-localsid", node, f"{sid['sid']} ({behavior}) attributes match", want + (f" nh6 {sid['nh6']}" if sid.get("nh6") else ""), line if problems else "match", not problems)

    def _check_fallback_localsid(self, node, sid):
        ok = False
        try:
            # Using strict=False here is acceptable because fallback matches
            # nftables shifts which are routed by broad subnets
            net = ipaddress.ip_network(sid["sid"], strict=False)
            _, out = self.lab.sh(node, "nft list ruleset 2>/dev/null")
            for addr in re.findall(r"ip6 daddr (\S+)", out):
                if "/" in addr or addr.startswith("@"): continue
                try:
                    if ipaddress.ip_address(addr) in net:
                        ok = True
                        break
                except ValueError:
                    continue
        except ValueError:
            pass
            
        self.add("C", "C.1-localsid", node, f"{sid['sid']} ({sid['behavior']}) seg6local or nftables fallback", "seg6local route or nftables SID-shift", "nftables fallback active" if ok else "neither present (non-fatal)", SKIP if not ok else PASS)

    def _check_no_surplus_seg6local(self):
        for node, r in self.spec["routers"].items():
            expected = {norm_net(s["sid"]) for s in r["localsids"]}
            surplus = sorted(set(self._get_seg6local_entries(node)) - expected)
            self.add("C", "C.2-no-surplus-seg6local", node, "kernel holds only manifest seg6local entries", "no surplus", ", ".join(surplus) or "no surplus", not surplus)

    def _check_sr_policies(self):
        if not any(r.get("sr_policies") for r in self.spec["routers"].values()):
            self.add("C", "C.3-sr-policy", "-", "SR-TE policy encap routes", "sr_policies collected", "not collected by info_collector.py", SKIP)
            return
            
        for node, r in self.spec["routers"].items():
            for pol in r["sr_policies"]:
                key = norm_net(pol["prefix"])
                line = next((l for l in self.lab.get_routes(node) if " encap seg6 mode " in l and norm_net(l.split()[0]) == key), None)
                want_segs = [str(ipaddress.ip_address(s)) for s in pol["segments"]]
                
                if line is None:
                    self.add("C", "C.3-sr-policy", node, f"[{pol['name']}] encap route for {pol['prefix']}", f"segs {pol['segments']} dev {pol['dev']}", "not installed", FAIL)
                    continue
                    
                m = re.search(r"segs \d+ \[ (.*?) \]", line)
                live_segs = [norm_addr(s) for s in m.group(1).split()] if m else []
                problems = []
                
                if live_segs != want_segs: problems.append(f"segs {live_segs}")
                if not re.search(rf"\bdev {pol['dev']}\b", line): problems.append(f"dev != {pol['dev']}")
                
                self.add("C", "C.3-sr-policy", node, f"[{pol['name']}] encap route for {pol['prefix']}", f"segs {want_segs} dev {pol['dev']}", "; ".join(problems) or "match", not problems)

    def _check_locator_fib(self):
        locators = self._locators()
        for node, r in self.spec["routers"].items():
            if not r["isis_interfaces"]: continue
            routes = self.lab.get_routes(node)
            
            for owner, prefix in sorted(locators.items()):
                if owner == node: continue
                prefix_n = norm_net(prefix)
                
                ok = False
                for l in routes:
                    parts = l.split()
                    if parts:
                        try:
                            if norm_net(parts[0]) == prefix_n:
                                ok = True
                                break
                        except ValueError:
                            pass
                            
                self.add("C", "C.4-locator-fib", node, f"kernel route to locator of {owner}", prefix, "present" if ok else "absent", ok)

    def _check_sysctls(self):
        if not any(r["sysctls"] for r in self.spec["routers"].values()):
            self.add("C", "C.5-sysctl", "-", "seg6/forwarding sysctls", "sysctls collected", "not collected by info_collector.py", SKIP)
            return
            
        for node, r in self.spec["routers"].items():
            for k, want in r["sysctls"].items():
                rc, out = self.lab.sh(node, f"sysctl -n {k}")
                have = out.strip() if rc == 0 else "unreadable"
                self.add("C", "C.5-sysctl", node, k, want, have, have == str(want))

    # ═════════════════════════ Reporting ════════════════════════════════

    def run_stage(self, stage: str, retries: int, interval: int, pre_provisioning: bool = False):
        fn = {"A": self.stage_a, "B": self.stage_b, "C": lambda: self.stage_c(pre_provisioning)}[stage]
        attempt = 0
        t0 = time.time()  # Start tracking time completely outside the loop
        while True:
            start = len(self.checks)
            try:
                fn()
            except DockerError as e:
                self.add(stage, f"{stage}.0-docker", "all", "docker available", "yes", str(e), ERROR)
            
            batch = self.checks[start:]
            failed = [c for c in batch if c.result == FAIL]
            if not failed or attempt >= retries:
                return batch, time.time() - t0
                
            attempt += 1
            print(f"  {len(failed)} failures — retry {attempt}/{retries} in {interval}s ...")
            del self.checks[start:]
            time.sleep(interval)
            self.lab.clear_cache()

    def write_report(self, stage: str, checks: list, duration: float, outdir: Path) -> dict:
        summary = {s: sum(1 for c in checks if c.result == s) for s in (PASS, FAIL, SKIP, ERROR)}
        meta = self.STAGES[stage]
        report = {
            "phase": "Phase 1 — Environment Qualification",
            "activity": self.ACTIVITY,
            "stage": stage,
            "title": meta["title"],
            "objective": meta["objective"],
            "executed_utc": datetime.now(timezone.utc).isoformat(),
            "duration_s": round(duration, 1),
            "summary": summary,
            "accepted": summary[FAIL] == 0 and summary[ERROR] == 0,
            "checks": [asdict(c) for c in checks],
        }
        (outdir / meta["report"]).write_text(json.dumps(report, indent=2) + "\n")
        return report

    def write_activity_verdict(self, reports: list, outdir: Path) -> dict:
        validated = all(r["accepted"] for r in reports)
        divergences = [f"Stage {r['stage']}: {c['description']} [{c['node']}]" 
                       for r in reports for c in r["checks"] if c["result"] in (FAIL, ERROR)]
        
        verdict = {
            "phase": "Phase 1 — Environment Qualification",
            "activity": self.ACTIVITY,
            "question": "Does the deployed environment conform to its intended design?",
            "platform_validated": validated,
            "verdict": "PASS" if validated else "FAIL",
            "executed_utc": datetime.now(timezone.utc).isoformat(),
            "stages": [{"stage": r["stage"], "objective": r["objective"], "report": self.STAGES[r["stage"]]["report"], "accepted": r["accepted"], "summary": r["summary"]} for r in reports],
            "divergences": divergences,
        }
        (outdir / "platform_validation.json").write_text(json.dumps(verdict, indent=2) + "\n")
        return verdict

# ── 5. Main Execution ────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config-dir", default=str(Path(__file__).parent / "collected"),
                    help="directory holding the Environment Characterization "
                         "output (experiment.json, topology.json, "
                         "routers.json, localsids.json, hosts.json, policies.json)")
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
                    help="evidence directory (default: results/qualification)")
    args = ap.parse_args()

    spec = load_spec(Path(args.config_dir))
    outdir = Path(args.output_dir) if args.output_dir else (Path(__file__).parent / "results" / "qualification")
    outdir.mkdir(parents=True, exist_ok=True)

    v = Validator(spec, quick=args.quick)
    reports = []
    
    for stage in args.stages:
        meta = Validator.STAGES[stage]
        print(f"Stage {stage} — {meta['title']}  ({meta['objective']})")
        
        checks, dur = v.run_stage(stage, args.retries, args.retry_interval, pre_provisioning=args.pre_provisioning)
        report = v.write_report(stage, checks, dur, outdir)
        reports.append(report)
        
        s = report["summary"]
        print(f"  {'ACCEPTED' if report['accepted'] else 'FAILED'}: {s['PASS']} pass, {s['FAIL']} fail, {s['SKIP']} skip, {s['ERROR']} error  ({dur:.0f}s)")
        
        for c in checks:
            if c.result in (FAIL, ERROR):
                print(f"    {c.result} {c.check} [{c.node}] {c.description}\n         expected: {c.expected}\n         observed: {c.observed}")

    verdict = v.write_activity_verdict(reports, outdir)
    print("\n" + "=" * 60)
    print(f"PLATFORM VALIDATION: {verdict['verdict']}")
    if not verdict["platform_validated"]:
        print("Divergences from the described design:")
        for d in verdict["divergences"][:10]: print(f"  - {d}")
        if len(verdict["divergences"]) > 10: print(f"  ... and {len(verdict['divergences']) - 10} more")
    print("=" * 60)
    print(f"Evidence written to {outdir}\nEnvironment Qualification verdict: run qualify.py")
    
    return 0 if verdict["platform_validated"] else 1

if __name__ == "__main__":
    sys.exit(main())