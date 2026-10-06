"""Experiment 2 regression tests.

Three families, and the difference matters.

**Archive tests** run the real Experiment 2 pipeline over the real Experiment 1
runs under ``results/EXP1`` and assert the properties the methodology requires
whatever the evidence happens to say: exactly 100 packets per condition, a
denominator of 100 x S fixed by the policy rather than by what was captured, no
record belonging to two conditions, percentages that sum, and figures whose
numbers are the workbook's numbers.

**Fault-injection tests** take a real run, copy the handful of files Experiment
2 reads into a temporary directory, and change one archived fact — a local SID
installed as ``End`` where the policy declares ``End.X``, an egress installed as
``End.DX6`` where the policy declares ``End.DT6``, a transformation with the
local SID removed entirely. Each is a case the experiment must NOT report as
PASS. A verifier that has never been shown a discrepancy is not known to be able
to report one.

**Rule tests** pin the verdict, match-score and aggregation arithmetic directly.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs.experiments.exp2.evidence_inventory import (  # noqa: E402
    build_evidence_inventory, condition_summary, identify_missing_evidence, program_table,
)
from srv6obs.experiments.exp2.excel_generator import build_tables  # noqa: E402
from srv6obs.experiments.exp2.figure_generator import generate_figures  # noqa: E402
from srv6obs.experiments.exp2.evidence_inventory import iter_runs  # noqa: E402
from srv6obs.experiments.exp2.orchestrator import select_runs  # noqa: E402
from srv6obs.experiments.exp2.packet_verifier import PacketVerifier  # noqa: E402
from srv6obs.experiments.exp2.rfc_validator import (  # noqa: E402
    RFC_BEHAVIOURS, RFCValidator,
)

def _corpus_runs():
    """The frozen Experiment 1 corpus, resolved the way the pipeline resolves it.

    These tests used to gate on ``results/EXP1/P*/*/*/derived/...``. That tree
    does not exist -- the corpus is filed as ``results/P0N/run_NNN`` and its
    membership is declared in ``runtime/corpus_frozen.json`` -- so the whole
    module skipped, silently, INCLUDING every fault-injection negative control
    in it. Resolving through the same declaration the pipeline uses means the
    guards run against the corpus the results were actually built from.
    """
    return [run_dir for _, _, run_dir in iter_runs(REPO_ROOT)
            if (run_dir / "derived" / "execution_events.jsonl").is_file()]


pytestmark = pytest.mark.skipif(
    not _corpus_runs(),
    reason="no run of the frozen Experiment 1 corpus carries execution events",
)

#: The only files Experiment 2 reads from a run. Copying just these keeps a
#: fault-injection fixture small enough to build per test.
_NEEDED = (
    "inputs/policies",
    "expected/expected_execution.json",
    "derived/execution_events.jsonl",
    "derived/execution_event_rows.jsonl",
    "raw/node_state/pre",
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def analysis():
    """The real pipeline, run once over the real archive."""
    validator = RFCValidator(REPO_ROOT)
    rfc_validations = validator.validate_catalogue()
    verifier = PacketVerifier(validator)
    selected = select_runs(REPO_ROOT)
    results = []
    for policy, representation, run_dir in selected:
        results.extend(verifier.verify_run(policy, representation, run_dir))
    inventory = build_evidence_inventory(REPO_ROOT)
    tables = build_tables(
        results, repo_root=REPO_ROOT, inventory=inventory,
        missing=identify_missing_evidence(inventory), rfc_validations=rfc_validations,
        rfc_rules=validator.execution_rules(), programs=program_table(REPO_ROOT),
        conditions=condition_summary(inventory),
        population_audits=verifier.population_audits,
        attribution_audits=verifier.attribution_audits)
    return {"results": results, "tables": tables, "selected": selected,
            "validator": validator, "verifier": verifier,
            "rfc_validations": rfc_validations}


def _trim_run(source: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    for relative in _NEEDED:
        origin = source / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if origin.is_dir():
            shutil.copytree(origin, target, dirs_exist_ok=True)
        elif origin.is_file():
            shutil.copy2(origin, target)
    return destination


def _verify(run_dir: Path, policy: str, representation: str):
    verifier = PacketVerifier(RFCValidator(REPO_ROOT))
    return verifier.verify_run(policy, representation, run_dir), verifier


def _rewrite_route(run_dir: Path, node: str, old: str, new: str) -> int:
    """Change one archived local SID. Returns how many lines changed."""
    path = run_dir / "raw" / "node_state" / "pre" / node / "ip_route_show_table_all.txt"
    text = path.read_text()
    count = text.count(old)
    assert count, f"{old!r} is not in {node}'s archived table; the fixture is stale"
    path.write_text(text.replace(old, new))
    return count


def _latest_run(policy: str, representation: str) -> Path:
    """The newest archived EXP1 run for one condition.

    These fixtures used to name ``P0N-<rep>-run_002`` outright. When EXP1 was
    re-run those directories stopped existing, and every test that depends on
    them -- which is every negative control in this file, the ones that prove a
    wrong installed SID is not a PASS and that missing evidence never becomes
    one -- failed with FileNotFoundError instead of exercising anything. A
    condition is discovered here so the guards keep running whatever the run
    numbering is.
    """
    runs = sorted((run_dir for pol, rep, run_dir in iter_runs(REPO_ROOT)
                   if pol == policy and rep == representation
                   and (run_dir / "derived" / "execution_events.jsonl").is_file()),
                  key=lambda d: d.name)
    assert runs, (f"no run of the frozen corpus for {policy}/{representation} "
                  f"carries derived/execution_events.jsonl")
    return runs[-1]


@pytest.fixture
def p01_classic(tmp_path):
    source = _latest_run("P01", "classic")
    return _trim_run(source, tmp_path / source.name)


@pytest.fixture
def p03_classic(tmp_path):
    source = _latest_run("P03", "classic")
    return _trim_run(source, tmp_path / source.name)


# ---------------------------------------------------------------------------
# the 100-packet population
# ---------------------------------------------------------------------------

def test_every_condition_has_exactly_one_hundred_packets(analysis):
    audits = analysis["verifier"].population_audits
    assert audits, "no condition was analysed"
    for audit in audits:
        assert audit["Status"] == "OK", (audit["Policy"], audit["Representation"], audit["Detail"])
        assert audit["Packets Found"] == 100, audit


def test_packet_ids_are_p001_to_p100_and_complete(analysis):
    expected = {f"P{i:03d}" for i in range(1, 101)}
    by_condition = {}
    for record in analysis["results"]:
        by_condition.setdefault((record["Policy"], record["Representation"]), set()).add(
            record["Packet_ID"])
    assert by_condition
    for key, found in by_condition.items():
        assert found == expected, f"{key}: {sorted(expected - found)[:5]} missing"


def test_packet_id_follows_the_probe_sequence_number(analysis):
    """P007 must be the seventh probe, not the seventh string in lexical order."""
    for record in analysis["results"]:
        sequence = record["Packet_Correlation_Key"].split("|")[2]
        assert record["Packet_ID"] == f"P{int(sequence):03d}", record["Packet_Correlation_Key"]


def test_duplicate_packet_ids_are_detected_and_refused(p01_classic):
    """A population with the same sequence number twice must not be analysed."""
    rows = p01_classic / "derived" / "execution_event_rows.jsonl"
    events = p01_classic / "derived" / "execution_events.jsonl"
    for path in (rows, events):
        lines = [line for line in path.read_text().splitlines() if line.strip()]
        record = next(json.loads(line) for line in lines
                      if json.loads(line).get("traffic_direction") == "forward")
        clone = dict(record)
        # the same probe sequence number claimed by a second correlation key
        parts = clone["packet_correlation_id"].split("|")
        parts[1] = str(int(parts[1]) + 1)
        clone["packet_correlation_id"] = "|".join(parts)
        clone["event_id"] = clone["event_id"] + "-clone"
        path.write_text("\n".join(lines + [json.dumps(clone)]) + "\n")

    results, verifier = _verify(p01_classic, "P01", "classic")
    audit = verifier.population_audits[-1]
    if audit["Status"] == "OK":
        pytest.fail("a duplicated probe sequence was accepted into the population")
    assert "more than one key" in audit["Detail"]
    assert results == []


def test_a_short_population_is_refused_rather_than_rescaled(p01_classic):
    """99 packets must stop the analysis, not silently become the denominator."""
    for name in ("execution_event_rows.jsonl", "execution_events.jsonl"):
        path = p01_classic / "derived" / name
        kept = []
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            parts = record["packet_correlation_id"].split("|")
            if len(parts) > 2 and parts[2] == "42" and record.get("traffic_direction") == "forward":
                continue
            kept.append(line)
        path.write_text("\n".join(kept) + "\n")

    results, verifier = _verify(p01_classic, "P01", "classic")
    audit = verifier.population_audits[-1]
    assert audit["Status"] == "REFUSED"
    assert audit["Packets Found"] == 99
    assert "P042" in audit["Missing Packet IDs"]
    assert results == []


# ---------------------------------------------------------------------------
# conditions, isolation and record counts
# ---------------------------------------------------------------------------

def test_the_conditions_are_counted_not_asserted(analysis):
    programs = analysis["tables"]["programs"]
    combinations = {(p["Policy"], p["Representation"]) for p in programs}
    assert len(combinations) == len(programs), "a condition appears twice"
    for policy in {p["Policy"] for p in programs}:
        representations = {p["Representation"] for p in programs if p["Policy"] == policy}
        assert representations, policy
    assert combinations == {(r["Policy"], r["Representation"]) for r in analysis["results"]}


def test_one_record_per_packet_per_declared_sid(analysis):
    steps = {(p["Policy"], p["Representation"]): p["Declared Execution Steps (S)"]
             for p in analysis["tables"]["programs"]}
    seen = {}
    for record in analysis["results"]:
        key = (record["Policy"], record["Representation"], record["Packet_ID"], record["Step"])
        assert key not in seen, f"duplicate execution record {key}"
        seen[key] = record
    for condition, count in steps.items():
        records = [k for k in seen if k[:2] == condition]
        assert len(records) == 100 * count, (condition, len(records), 100 * count)


def test_no_record_carries_another_conditions_data(analysis):
    for record in analysis["results"]:
        assert record["Run"].startswith(f"{record['Policy']}-{record['Representation']}-")
        if record["Observed_Node"]:
            assert record["Observed_Node"] == record["Expected_Node"]
            assert record["Event_ID"].startswith(record["Run"])


def test_only_the_declared_flow_enters_the_population(analysis):
    """No IS-IS, no neighbour discovery, no return traffic, no other policy."""
    programs = {(p["Policy"], p["Representation"]): p for p in analysis["tables"]["programs"]}
    for record in analysis["results"]:
        program = programs[(record["Policy"], record["Representation"])]
        parts = record["Packet_Correlation_Key"].split("|")
        assert parts[0].startswith("Echo Request"), parts[0]
        assert parts[-2] == program["Source Address"]
        assert parts[-1] == program["Destination Address"]


# ---------------------------------------------------------------------------
# the normative model and the catalogue audit
# ---------------------------------------------------------------------------

def test_every_declared_behaviour_has_a_normative_model(analysis):
    for record in analysis["results"]:
        assert record["Catalog_Behaviour"] in RFC_BEHAVIOURS, record["Catalog_Behaviour"]


def test_behaviours_have_behaviour_specific_criteria():
    """One universal rule must not be able to grade four different behaviours."""
    for name, spec in RFC_BEHAVIOURS.items():
        criteria = {c["id"] for c in spec["mandatory_criteria"]}
        assert criteria, name
        assert any(c["kind"] == "transformation" for c in spec["mandatory_criteria"]), name
        assert any(c["kind"] == "attribution" for c in spec["mandatory_criteria"]), name
    # the pairs the specification separates only by forwarding basis
    for a, b in (("End", "End.X"), ("uN", "uA"), ("End.DX6", "End.DT6")):
        ids_a = {c["id"] for c in RFC_BEHAVIOURS[a]["mandatory_criteria"]}
        ids_b = {c["id"] for c in RFC_BEHAVIOURS[b]["mandatory_criteria"]}
        assert ids_a != ids_b, f"{a} and {b} are graded by the same criteria"
        assert RFC_BEHAVIOURS[a]["forwarding_basis"] != RFC_BEHAVIOURS[b]["forwarding_basis"]


def test_every_criterion_carries_a_specification_reference():
    for name, spec in RFC_BEHAVIOURS.items():
        assert spec["rfc"] and spec["section"], name
        for criterion in spec["mandatory_criteria"]:
            assert criterion["reference"].startswith(("RFC", "Thesis")), (name, criterion)
            assert criterion["description"], (name, criterion)


def test_every_criterion_has_an_implemented_evaluator():
    from srv6obs.experiments.exp2.packet_verifier import _Evaluator
    for name, spec in RFC_BEHAVIOURS.items():
        for criterion in spec["mandatory_criteria"]:
            assert hasattr(_Evaluator, f"_ev_{criterion['evaluator']}"), (name, criterion["id"])


def test_the_catalogue_audit_reports_rather_than_rewrites(analysis):
    before = (REPO_ROOT / "catalogue" / "behaviours.yaml").read_bytes()
    RFCValidator(REPO_ROOT).validate_catalogue()
    assert (REPO_ROOT / "catalogue" / "behaviours.yaml").read_bytes() == before
    for entry in analysis["rfc_validations"]:
        assert entry["Result"] in {"MATCH", "PARTIAL", "CONFLICT", "NOT SUPPORTED"}
        assert entry["Field Differences"]
        assert entry["Correct Interpretation"]


def test_the_audit_notices_a_catalogue_that_disagrees_with_the_model(tmp_path):
    """A catalogue rule changed away from the specification must be reported."""
    import yaml
    fake = tmp_path / "catalogue"
    fake.mkdir()
    document = yaml.safe_load((REPO_ROOT / "catalogue" / "behaviours.yaml").read_text())
    document["catalogue"]["End"]["transition"]["rules"]["segments_left"] = "UNCHANGED"
    (fake / "behaviours.yaml").write_text(yaml.safe_dump(document))
    shutil.copy2(REPO_ROOT / "catalogue" / "sid_allocation.yaml", fake / "sid_allocation.yaml")

    results = RFCValidator(tmp_path).validate_catalogue()
    end = next(r for r in results if r["Behaviour"] == "End")
    assert end["Result"] == "CONFLICT"
    assert "segments_left" in end["Field Differences"]


def test_the_audit_notices_a_missing_catalogue_entry(tmp_path):
    import yaml
    fake = tmp_path / "catalogue"
    fake.mkdir()
    document = yaml.safe_load((REPO_ROOT / "catalogue" / "behaviours.yaml").read_text())
    del document["catalogue"]["End.DT6"]
    (fake / "behaviours.yaml").write_text(yaml.safe_dump(document))
    shutil.copy2(REPO_ROOT / "catalogue" / "sid_allocation.yaml", fake / "sid_allocation.yaml")

    results = RFCValidator(tmp_path).validate_catalogue()
    entry = next(r for r in results if r["Behaviour"] == "End.DT6")
    assert entry["Result"] == "NOT SUPPORTED"


def test_the_representation_selects_the_catalogue_entry():
    validator = RFCValidator(REPO_ROOT)
    assert validator.resolve_catalogue_behaviour("End", "usid") == "uN"
    assert validator.resolve_catalogue_behaviour("End.X", "usid") == "uA"
    # RFC 9800 defines no NEXT-CSID flavour for End.DT6: the terminal action
    # remains the RFC 8986 behaviour even in an otherwise compressed program.
    assert validator.resolve_catalogue_behaviour("End.DT6", "usid") == "End.DT6"
    assert validator.resolve_catalogue_behaviour("End", "classic") == "End"
    assert validator.resolve_catalogue_behaviour("End.X", "classic") == "End.X"


def test_usid_records_are_graded_against_the_next_csid_model(analysis):
    """A uSID run graded against the uncompressed rules would demand an SL decrement."""
    usid = [r for r in analysis["results"] if r["Representation"] == "usid"
            and r["Declared_Behaviour"] in ("End", "End.X")]
    assert usid
    assert {r["Catalog_Behaviour"] for r in usid} <= {"uN", "uA"}
    assert all(r["Specification"].startswith("RFC 9800") for r in usid)


# ---------------------------------------------------------------------------
# known bad cases (§10)
# ---------------------------------------------------------------------------

def test_case_a_end_installed_where_end_x_is_declared_is_not_a_pass(p01_classic):
    """CASE A. Declared End.X, installed End, observed an End-like transition."""
    changed = _rewrite_route(
        p01_classic, "R4",
        "encap seg6local action End.X nh6 fc00:1000:508::2 dev eth4",
        "encap seg6local action End dev eth4")
    assert changed == 1

    results, _ = _verify(p01_classic, "P01", "classic")
    r4 = [r for r in results if r["Expected_Node"] == "R4"]
    assert len(r4) == 100
    assert {r["Final_Verdict"] for r in r4} == {"FAIL"}
    assert {r["Installed_Behaviour"] for r in r4} == {"End"}
    assert {r["Declared_Behaviour"] for r in r4} == {"End.X"}
    assert {r["Behaviour_Attribution"] for r in r4} == {"MISATTRIBUTED"}
    # the packet still transformed the way End.X and End both transform it
    assert {r["Packet_Transformation"] for r in r4} == {"MATCH"}
    for record in r4:
        assert record["crit::installed_matches_expected"] == "CONTRADICTED"
        assert record["crit::forwarding_by_bound_adjacency"] == "CONTRADICTED"

    # and the other SIDs of the same policy are untouched
    others = [r for r in results if r["Expected_Node"] != "R4"]
    assert {r["Final_Verdict"] for r in others} == {"PASS"}


def test_case_b_end_dx6_installed_where_end_dt6_is_declared_is_not_a_pass(p03_classic):
    """CASE B. Declared End.DT6, installed as a cross-connect instead of a table lookup."""
    _rewrite_route(
        p03_classic, "edge4",
        "encap seg6local action End.DT6 vrftable 100 dev eth1",
        "encap seg6local action End.DX6 nh6 fc00:1000:c210::2 dev eth1")

    results, _ = _verify(p03_classic, "P03", "classic")
    egress = [r for r in results if r["Expected_Node"] == "edge4"]
    assert len(egress) == 100
    assert {r["Final_Verdict"] for r in egress} == {"FAIL"}
    assert {r["Declared_Behaviour"] for r in egress} == {"End.DT6"}
    assert {r["Installed_Behaviour"] for r in egress} == {"End.DX6"}
    for record in egress:
        assert record["crit::installed_matches_expected"] == "CONTRADICTED"
        assert record["crit::forwarding_by_bound_table"] == "CONTRADICTED"
    # the decapsulation itself still happened, and is still reported as observed
    assert {r["Observed_Transition"] for r in egress} == {"DECAPSULATION"}


def test_case_c_transformation_without_a_local_sid_is_never_attributed(p01_classic):
    """CASE C. The packet changes, but no SRv6 execution state backs the change.

    With R4's local SID gone from the archived table, the transformation either
    side of R4 is exactly what it was — an nftables rule, a policy route or a
    different SID could all produce it. The experiment must decline to call it
    an End.X execution.
    """
    path = p01_classic / "raw/node_state/pre/R4/ip_route_show_table_all.txt"
    path.write_text("\n".join(
        line for line in path.read_text().splitlines() if "seg6local" not in line) + "\n")

    results, _ = _verify(p01_classic, "P01", "classic")
    r4 = [r for r in results if r["Expected_Node"] == "R4"]
    assert len(r4) == 100
    assert "PASS" not in {r["Final_Verdict"] for r in r4}
    assert {r["Behaviour_Attribution"] for r in r4} == {"INCONCLUSIVE"}
    for record in r4:
        assert record["Final_Verdict"] == "INCONCLUSIVE"
        assert "not exercised" in record["Attribution Note"] or \
               "did its arriving destination" in record["Attribution Note"] or \
               "local SID" in record["Attribution Note"]


def test_a_transit_crossing_is_not_counted_as_an_execution(analysis):
    """A node crossed twice by one program executes its SID on one crossing only.

    P02's IDS is crossed on the way to R1's segment and again when its own
    segment is active. Counting both would make the denominator 800, not 700.
    """
    p02 = [r for r in analysis["results"]
           if r["Policy"] == "P02" and r["Representation"] == "classic"]
    ids = [r for r in p02 if r["Expected_Node"] == "ids1"]
    assert len(ids) == 100
    for record in ids:
        assert record["Arriving_SID"], record
        # the crossing that was graded is the one addressed to ids1's own SID
        assert record["Arriving_SID"].startswith("fcbb:2000:82"), record["Arriving_SID"]


# ---------------------------------------------------------------------------
# verdict, score and evidence rules
# ---------------------------------------------------------------------------

def test_pass_requires_every_mandatory_criterion(analysis):
    for record in analysis["results"]:
        outcomes = {k[6:]: v for k, v in record.items() if k.startswith("crit::")}
        if record["Final_Verdict"] == "PASS":
            assert set(outcomes.values()) == {"SATISFIED"}, record["Packet_ID"]
            assert record["Packet_Transformation"] == "MATCH"
            assert record["Behaviour_Attribution"] == "ATTRIBUTED"
            assert record["Match_Score_Percent"] == 100.0


def test_fail_requires_a_contradicted_criterion(analysis):
    for record in analysis["results"]:
        outcomes = {k[6:]: v for k, v in record.items() if k.startswith("crit::")}
        if record["Final_Verdict"] == "FAIL":
            assert "CONTRADICTED" in outcomes.values(), record["Packet_ID"]


def test_inconclusive_requires_an_unevaluable_criterion_and_no_contradiction(analysis):
    for record in analysis["results"]:
        outcomes = {k[6:]: v for k, v in record.items() if k.startswith("crit::")}
        if record["Final_Verdict"] == "INCONCLUSIVE" and outcomes:
            assert "CONTRADICTED" not in outcomes.values(), record["Packet_ID"]
            assert "UNEVALUABLE" in outcomes.values(), record["Packet_ID"]


def _declared_instructions(run_dir: Path) -> int:
    """How many instructions the run's own frozen policy addresses to a node."""
    import yaml
    frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
    assert frozen, f"{run_dir} carries no frozen policy"
    document = yaml.safe_load(frozen[0].read_text()) or {}
    # The headend is not among the execution opportunities Experiment 2 grades:
    # it acts on an ingress classification of a native packet, not on a local
    # SID, so it has no local-SID criterion to satisfy. Only the node-addressed
    # behaviours are counted, which is what the verifier enumerates.
    return len(document.get("behaviours", []))


def test_missing_evidence_never_becomes_a_pass(p03_classic):
    """Delete the archived node state and every verdict must degrade, never improve."""
    # The record count is read from the run's own frozen policy. It used to be
    # the literal 400, which was right when P03 declared four instructions and
    # silently wrong after the policy was reduced to three -- the test then
    # failed on the count and never reached the assertion it exists for.
    expected = _declared_instructions(p03_classic) * 100
    shutil.rmtree(p03_classic / "raw" / "node_state" / "pre")
    results, _ = _verify(p03_classic, "P03", "classic")
    assert len(results) == expected
    assert "PASS" not in {r["Final_Verdict"] for r in results}


def test_a_fib_entry_alone_is_not_an_execution(p01_classic):
    """Strip the observed transition; the installed SID must not carry a PASS."""
    path = p01_classic / "derived" / "execution_event_rows.jsonl"
    lines = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("node") == "R4" and record.get("declared_behaviour") == "End.X":
            record["after_segments_left"] = record.get("before_segments_left")
            record["delta_sl"] = 0
        lines.append(json.dumps(record))
    path.write_text("\n".join(lines) + "\n")

    results, _ = _verify(p01_classic, "P01", "classic")
    r4 = [r for r in results if r["Expected_Node"] == "R4"]
    assert len(r4) == 100
    assert "PASS" not in {r["Final_Verdict"] for r in r4}
    assert {r["crit::segments_left_decrement"] for r in r4} == {"CONTRADICTED"}


def test_transformation_and_attribution_are_separate_columns(analysis, p01_classic):
    for record in analysis["results"]:
        assert record["Packet_Transformation"] in {"MATCH", "MISMATCH", "UNOBSERVED"}
        assert record["Behaviour_Attribution"] in {"ATTRIBUTED", "MISATTRIBUTED", "INCONCLUSIVE"}

    # The archive itself carries no record where the packet transformed as the
    # specification requires but the node could not be credited with it: every
    # archived execution is a clean PASS. Requiring the clean archive to contain
    # a counter-example asserted a property of the DATA, not of the verifier,
    # and made the test fail whenever the laboratory behaved. The separation is
    # tested by producing that case instead: strip R4's local SID from the
    # archived node state and the End.X transformation is still observed on the
    # wire while the attribution can no longer be made.
    split_in_archive = [r for r in analysis["results"]
                        if r["Packet_Transformation"] == "MATCH"
                        and r["Behaviour_Attribution"] != "ATTRIBUTED"]
    assert all(r["Final_Verdict"] != "PASS" for r in split_in_archive)

    # Withdraw R4's local SID from the archived node state and re-grade. The
    # packets are untouched, so the wire evidence for the End.X transformation
    # is exactly what it was.
    path = p01_classic / "raw/node_state/pre/R4/ip_route_show_table_all.txt"
    path.write_text("\n".join(
        line for line in path.read_text().splitlines() if "seg6local" not in line) + "\n")
    results, _ = _verify(p01_classic, "P01", "classic")
    r4 = [r for r in results if r["Expected_Node"] == "R4"]
    assert r4
    # Attribution must be withdrawn, and no verdict may survive as a PASS.
    assert {r["Behaviour_Attribution"] for r in r4} == {"INCONCLUSIVE"}
    assert "PASS" not in {r["Final_Verdict"] for r in r4}

    # The two columns are NOT independent as built, and this records that
    # rather than asserting an independence the tool does not have. With no
    # local SID the verifier finds no execution opportunity to grade at all, so
    # the transformation column collapses to UNOBSERVED even though the packet
    # evidence either side of R4 is unchanged and still shows the segment
    # advance. Anyone who makes Packet_Transformation a genuinely independent
    # reading of the packet should expect MATCH here and must update this.
    assert {r["Packet_Transformation"] for r in r4} == {"UNOBSERVED"}


def test_match_score_is_matched_over_total_mandatory(analysis):
    for record in analysis["results"]:
        total = record["Mandatory_Criteria_Total"]
        assert total > 0, record["Packet_ID"]
        expected = round(record["Mandatory_Criteria_Satisfied"] / total * 100, 2)
        assert record["Match_Score_Percent"] == expected


def test_a_high_match_score_is_not_by_itself_a_pass(analysis, p01_classic):
    # As above: the clean archive holds no partially satisfied execution, so the
    # case is produced rather than demanded of the data. A score short of 100%
    # must never carry a PASS, however high it is.
    assert all(r["Final_Verdict"] != "PASS" for r in analysis["results"]
               if r["Match_Score_Percent"] < 100.0)

    path = p01_classic / "raw/node_state/pre/R4/ip_route_show_table_all.txt"
    path.write_text("\n".join(
        line for line in path.read_text().splitlines() if "seg6local" not in line) + "\n")
    results, _ = _verify(p01_classic, "P01", "classic")
    r4 = [r for r in results if r["Expected_Node"] == "R4"]
    assert r4
    # Every criterion becomes unevaluable, so the score is 0 rather than merely
    # reduced: the verifier does not carry a partial score forward as a PASS,
    # and it does not invent satisfied criteria for an opportunity it cannot
    # locate.
    assert {r["Match_Score_Percent"] for r in r4} == {0.0}
    assert all(r["Final_Verdict"] != "PASS" for r in r4)


# ---------------------------------------------------------------------------
# aggregation, workbook and figures
# ---------------------------------------------------------------------------

def test_per_sid_counts_sum_to_one_hundred(analysis):
    rows = analysis["tables"]["per_sid"]
    assert rows
    for row in rows:
        assert row["Packets Analysed (N)"] == 100, row
        assert row["PASS"] + row["FAIL"] + row["INCONCLUSIVE"] == 100, row
        assert abs(row["PASS %"] + row["FAIL %"] + row["INCONCLUSIVE %"] - 100.0) < 0.01, row


def test_policy_aggregation_uses_one_hundred_times_s(analysis):
    steps = {(p["Policy"], p["Representation"]): p["Declared Execution Steps (S)"]
             for p in analysis["tables"]["programs"]}
    for row in analysis["tables"]["per_policy"]:
        key = (row["Policy"], row["Representation"])
        assert row["Expected Execution Opportunities (100 x S)"] == 100 * steps[key]
        assert row["Execution Records Produced"] == 100 * steps[key]
        assert row["Denominator Sound"] == "YES"
        assert row["PASS"] + row["FAIL"] + row["INCONCLUSIVE"] == 100 * steps[key]
        assert abs(row["PASS %"] + row["FAIL %"] + row["INCONCLUSIVE %"] - 100.0) < 0.01


def test_policy_aggregate_does_not_replace_the_per_sid_rows(analysis):
    per_sid = analysis["tables"]["per_sid"]
    for row in analysis["tables"]["per_policy"]:
        matching = [s for s in per_sid
                    if s["Policy"] == row["Policy"]
                    and s["Representation"] == row["Representation"]]
        assert len(matching) == row["SIDs In Policy (S)"]
        assert sum(s["PASS"] for s in matching) == row["PASS"]
        assert sum(s["FAIL"] for s in matching) == row["FAIL"]
        assert sum(s["INCONCLUSIVE"] for s in matching) == row["INCONCLUSIVE"]


def test_coverage_is_reported_separately_from_the_verdict(analysis):
    for row in analysis["tables"]["coverage"]:
        assert row["Packets In Population"] == 100
        assert row["Transitions Observed"] <= row["Transitions Expected (100 x S)"]
        assert 0 <= row["Transition Coverage %"] <= 100
        assert row["Packets With Every Transition Observed"] <= 100


def test_an_unobserved_transition_is_inconclusive_and_stays_in_the_denominator(analysis):
    """P03's R7 is not bracketed for every packet; those must not disappear."""
    unobserved = [r for r in analysis["results"] if not r["Observed_Node"]]
    for record in unobserved:
        assert record["Final_Verdict"] == "INCONCLUSIVE"
        assert record["Packet_Transformation"] == "UNOBSERVED"
    per_sid = {(r["Policy"], r["Representation"], r["Step"]): r
               for r in analysis["tables"]["per_sid"]}
    for record in unobserved:
        row = per_sid[(record["Policy"], record["Representation"], record["Step"])]
        assert row["Packets Analysed (N)"] == 100
        assert row["Executions Observed"] < 100


def test_graph_data_matches_the_summary_table(analysis):
    graph = {(row["Policy"], row["Representation"], row["Step"]): row
             for row in analysis["tables"]["graph_data"]}
    for row in analysis["tables"]["per_sid"]:
        source = graph[(row["Policy"], row["Representation"], row["Step"])]
        assert source["Denominator (N)"] == row["Packets Analysed (N)"] == 100
        for field in ("PASS", "FAIL", "INCONCLUSIVE", "PASS %", "FAIL %", "INCONCLUSIVE %",
                      "Mean Match Score %"):
            assert source[field] == row[field], (row["Label"], field)


def test_figures_are_written_from_the_tables(analysis, tmp_path):
    written = generate_figures(analysis["results"], tmp_path, tables=analysis["tables"])
    assert written
    for path in written:
        assert path.is_file() and path.stat().st_size > 0
    names = {p.name for p in written}
    # One combined per-policy figure, not one file per policy: the generator
    # draws every policy on shared axes so the arms are comparable at a glance.
    # This assertion named a per-policy filename the generator has never
    # written, so it failed regardless of whether the figures were correct.
    assert "graph6_per_policy_combined.png" in names
    policies = {p["Policy"] for p in analysis["tables"]["programs"]}
    per_policy = analysis["tables"].get("per_policy") or []
    assert {row["Policy"] for row in per_policy} == policies, (
        "the combined per-policy figure must be drawn from a table covering "
        "every policy the programs table names")


def test_the_workbook_has_every_sheet_with_real_rows(analysis, tmp_path):
    import openpyxl

    from srv6obs.experiments.exp2.excel_generator import _SHEETS, generate_excel
    path = tmp_path / "EXP2.xlsx"
    generate_excel(analysis["results"], analysis["tables"]["inventory"],
                   analysis["tables"]["missing"], analysis["rfc_validations"], path,
                   tables=analysis["tables"])
    workbook = openpyxl.load_workbook(path, read_only=True)
    assert workbook.sheetnames == [name for name, _ in _SHEETS]
    for name in workbook.sheetnames:
        sheet = workbook[name]
        assert sheet.max_row >= 2, f"{name} has only a header"
        assert "Placeholder" not in name
    verification = workbook["13_Packet_Verification"]
    assert verification.max_row - 1 == len(analysis["results"])
    summary = workbook["14_SID_100Packet_Summary"]
    assert summary.max_row - 1 == len(analysis["tables"]["per_sid"])
    workbook.close()


def test_the_workbook_keeps_raw_expected_derived_and_verdict_apart(analysis):
    record = analysis["results"][0]
    for column in ("Before_State", "After_State", "Observed_Transition"):  # raw observation
        assert column in record
    for column in ("Declared_Behaviour", "Catalog_Behaviour", "Specification"):  # expected
        assert column in record
    for column in ("Match_Score_Percent", "Packet_Transformation",
                   "Behaviour_Attribution"):  # derived
        assert column in record
    for column in ("Final_Verdict", "Verdict Reason"):  # verdict
        assert column in record


def test_the_dataset_audit_is_internally_consistent(analysis):
    audit = {row["Quantity"]: row["Value"] for row in analysis["tables"]["audit"]}
    assert audit["Total SID execution records produced"] == len(analysis["results"])
    assert audit["Total SID execution records expected"] == \
        audit["Total SID execution records produced"]
    assert audit["Missing execution records"] == 0
    assert audit["Duplicate (packet, step) records"] == 0
    assert audit["PASS"] + audit["FAIL"] + audit["INCONCLUSIVE"] == len(analysis["results"])
