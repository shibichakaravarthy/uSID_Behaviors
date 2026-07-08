# Phase 2 Testing Guide — Step-by-Step Protocol

A lab-protocol style guide for executing the BH001 (uN) verification
experiment on the SRv6 Behavior Verification Environment. Every step
gives the command, the expected outcome, and a checkpoint before you
proceed. All commands run from:

```bash
cd ~/Networking/uSID_Behaviors/uSID-thesis-clean/scripts/phase2
```

No sudo is needed: your user is in the `clab_admins` and `docker`
groups, so containerlab and docker run directly.

> **Current state note (2026-07-07):** steps 0–2 were already executed
> and verified during framework validation; the rig is deployed and
> healthy. You can start at Step 3, or run `containerlab destroy -t
> topology/behavior_lab.clab.yml --cleanup` first and follow the guide
> from scratch.

---

## Step 0 — Pre-flight checks

```bash
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'frr-usid|netshoot'
docker ps -a --format '{{.Names}}' | grep -E '^clab-bve|^bve-' || echo clean
```

**Expect:** `frr-usid:10.6.0` and `nicolaka/netshoot:latest` listed;
`clean` (no leftover containers).

**Checkpoint:** if stale `clab-bve-*` containers exist, destroy first:
`containerlab destroy -t topology/behavior_lab.clab.yml --cleanup`.

---

## Step 1 — Framework self-test (no lab involved)

Validates the analytical pipeline (generation → characterization →
verification → reporting) against synthetic evidence before any
hardware-facing step.

```bash
python3 -m orchestration.selftest_offline
```

**Expect (exactly):**

```
positive-control: verdict VERIFIED (expected VERIFIED) OK
negative-control: verdict FAILED (expected FAILED) OK
```

**Checkpoint:** both lines say OK. The negative control proves the
framework fails only on deliberately corrupted evidence — if either line
differs, stop; the pipeline itself is broken and no lab result would be
trustworthy.

---

## Step 2 — Deploy the rig

```bash
containerlab deploy -t topology/behavior_lab.clab.yml
docker ps --format '{{.Names}} {{.Status}}' | grep clab-bve
```

**Expect:** three `Created link` lines, ~17 `Executed command` lines
with empty stdout, and four containers Up: `clab-bve-tester`,
`clab-bve-dut`, `clab-bve-helper`, `clab-bve-sink`.

Health check:

```bash
docker exec clab-bve-tester ping -6 -c 2 2001:db8:100::1      # tester → dut
docker exec clab-bve-dut ip -6 route get fcbb:3000:2::        # post-shift SID
docker exec clab-bve-dut vtysh -c 'show version' | head -1    # FRR alive
```

**Expect:** 0% packet loss; the SID resolves `via 2001:db8:101::2 dev
eth2`; `FRRouting 10.6.0-usid`.

**Checkpoint:** the rig must boot **behavior-free** — verify no
seg6local state yet: `docker exec clab-bve-dut ip -6 route show | grep
seg6local` must print nothing.

---

## Step 3 — Run B: kernel installation (expected verdict: VERIFIED)

This is the run that validates the entire pipeline on live traffic.

```bash
python3 -m orchestration.run_behavior BH001 --method iproute2
```

What happens (~30–60 s, all logged to the console and `logs.txt`):

1. experiment + expected model generated
2. topology/system snapshots, manifest written
3. seg6local route installed on the DUT via iproute2
4. installation gate (3 checks) — must PASS
5. routing/interface pre-snapshots; tcpdump sidecars start on dut:eth1
   and dut:eth2
6. 25 crafted packets replayed from the tester (10 shift + 10
   end-of-container + 5 negative)
7. captures collected; post-snapshots
8. characterization → verification → evidence index → report → library
9. behavior state cleaned from the DUT

**Expect the last log lines:**

```
... installation gate: PASSED
... injection done: 3 vectors, all replay rc=0: True
... characterization written
... verdict: VERIFIED  (report: results/BH001/<timestamp>_iproute2/report.md)
... behavior state cleaned from DUT
```

**Checkpoint:** verdict VERIFIED. If it is FAILED or
PARTIALLY_VERIFIED, see Troubleshooting; keep the run directory — it
contains everything needed to diagnose.

---

## Step 4 — Read the Run B results

The run directory printed at the end holds all evidence. Fastest tour:

```bash
RUN=$(ls -td results/BH001/*_iproute2 | head -1)   # newest Run B

cat $RUN/report.md            # verdict, gate table, invariant tables
cat $RUN/behavior_trace.md    # human-readable execution reconstruction
python3 -m json.tool $RUN/comparison.json | less   # per-check detail
cat results/library.md        # the Verified Behavior Library matrix
```

What each artifact is:

| File | Content | Open with |
|---|---|---|
| `report.md` | full rendered report (gate + invariants + trace) | any editor / VSCode preview |
| `behavior_trace.md` | what the DUT observably did, no judgments | editor |
| `comparison.json` | verdict, confidence, per-check expected/observed | `python3 -m json.tool` |
| `characterized.json` | expectation-blind observed model | `python3 -m json.tool` |
| `expected.json` | generated expected model (invariant refs) | `python3 -m json.tool` |
| `pcaps/dut_eth1.pcap` | ingress packets (DA `fcbb:3000:1:2::`) | Wireshark / `tcpdump -r` |
| `pcaps/dut_eth2.pcap` | egress packets (DA `fcbb:3000:2::`, HL−1) | Wireshark / `tcpdump -r` |
| `injection/*.pcap` | the exact frames offered per vector | Wireshark |
| `state/*.json` | routing/interfaces/system/topology pre+post | editor |
| `deployment.json`, `install_verification.json` | how the behavior was installed and gated | editor |
| `manifest.json` | kernel/FRR/image/clab/git context | editor |
| `evidence.json` | sha256 + size of every artifact above | editor |
| `logs.txt` | orchestrator timeline | editor |

See the uSID shift with your own eyes (thesis screenshot material):

```bash
tcpdump -nr $RUN/pcaps/dut_eth1.pcap ip6 2>/dev/null | grep -m2 fcbb
tcpdump -nr $RUN/pcaps/dut_eth2.pcap ip6 2>/dev/null | grep -m2 fcbb
```

Ingress shows `> fcbb:3000:1:2::`, egress shows `> fcbb:3000:2::` — the
16-bit shift, directly observable.

---

## Step 5 — Run A: FRR-managed installation (expected: NOT_SUPPORTED)

The gap probe. A NOT_SUPPORTED verdict here is the research finding
(FRR 10.6.0 accepts the uSID locator but does not program the End
NEXT-C-SID kernel route), not an error.

```bash
python3 -m orchestration.run_behavior BH001 --method frr
```

**Expect:**

```
... installation gate: FAILED
... gate failed: skipping traffic (verdict will be NOT_SUPPORTED); deployment evidence retained
... verdict: NOT_SUPPORTED
```

Inspect the discrepancy evidence:

```bash
RUN=$(ls -td results/BH001/*_frr | head -1)
python3 -m json.tool $RUN/install_verification.json   # which gate failed, expected vs observed
python3 -m json.tool $RUN/deployment.json             # the vtysh commands FRR accepted
```

`deployment.json` shows FRR accepted the configuration (rc 0);
`install_verification.json` shows gate-1 found no kernel route — that
pair of artifacts *is* the machine-readable finding.

> If this run comes back VERIFIED instead: even better — document it as
> "FRR 10.6.0-usid build programs uN correctly", and the library records
> both methods as working. Either outcome is a valid result.

---

## Step 6 — The deliverable

```bash
cat results/library.md
```

**Expect two rows:**

| Behavior | Install method | Installed | Executed | Verdict | Confidence |
|---|---|---|---|---|---|
| BH001 | iproute2 | ✓ | ✓ | VERIFIED | HIGH |
| BH001 | frr | ✗ | ✗ | NOT_SUPPORTED | LOW |

This matrix plus the run directories under `results/BH001/` are the
Phase 2 evidence set: every cell traceable through `comparison.json` →
`evidence.json` (sha256) → raw pcaps and state snapshots.

---

## Step 7 — Tear down (when finished)

```bash
containerlab destroy -t topology/behavior_lab.clab.yml --cleanup
docker ps -a --format '{{.Names}}' | grep '^bve-cap-' | xargs -r docker rm -f   # stray capture sidecars, if any
```

Results persist in `results/` — only the rig is removed.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| deploy: `cannot run : /etc/frr/daemons does not exist` | frr-usid entrypoint needs the daemons file on every node | already fixed: topology binds it via `defaults`; pull latest topology file |
| deploy: permission denied | user not in `clab_admins`/`docker` groups | run with `sudo containerlab ...` |
| `rig not fully running` from run_behavior | rig not deployed / container restarting | Step 2; `docker ps -a` to see which node |
| gate-2 fails but gate-1 passes | route installed with wrong `dev` (e.g. lo) or shadowed by a more specific route | check `ip -6 route show table all` on dut; this is exactly the trap the gate exists for |
| `pair_completeness` FAIL, 0 egress | DUT dropped everything: check gate really passed, `seg6_enabled` on eth1, and HL>1 in ingress pcap | inspect `state/routing_post.json` route_get + `pcaps/dut_eth1.pcap` |
| replay_rc≠0 in injection.json | AF_PACKET denied or iface mismatch in tester | preflight diagnostics name the cause; check CAP_NET_RAW + tester iface eth1 |
| stray `bve-cap-*` containers after a crashed run | capture sidecars not collected | `docker rm -f $(docker ps -aq --filter name=bve-cap-)` |
| verdict PARTIALLY_VERIFIED | some evidence class missing (see `evidence_classes_present` in comparison.json) | check which observer failed in logs.txt; re-run |
| self-test fails after code edits | analytical pipeline regression | fix before any lab run — lab results are untrustworthy otherwise |

If a run misbehaves, keep the whole run directory (`results/BH001/...`)
— it is self-contained and sufficient to diagnose everything offline.
