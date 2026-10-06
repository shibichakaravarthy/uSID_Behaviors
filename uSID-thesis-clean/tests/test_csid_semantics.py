from pathlib import Path

from srv6obs.core.csid import parse_active_da, policy_model
from srv6obs.policy import Instruction, LogicalProgram
from srv6obs.represent import load_allocation


ROOT = Path(__file__).resolve().parents[1]
ALLOCATION = load_allocation(ROOT / "catalogue" / "sid_allocation.yaml")


def program(identifier, instructions):
    return LogicalProgram(
        identifier=identifier,
        endpoints={"source": "fc00::1", "destination": "fc00::2"},
        headend="edge1", instructions=tuple(instructions), traffic={})


def ins(node, behaviour):
    return Instruction(node=node, behaviour=behaviour, arguments={})


def widths(model):
    return [row["configured_lnfl_consumed"] for row in model["instructions"]]


def test_all_16_bit_program_counts_logical_instructions_and_groups_separately():
    model = policy_model(program("all16", [ins("R1", "End"), ins("R2", "End"),
                                             ins("R3", "End")]), ALLOCATION)
    assert widths(model) == [16, 16, 16]
    parsed = parse_active_da(model["instructions"][0]["expected_da"], model)
    assert parsed["logical_instructions_remaining"] == 3
    assert parsed["carrier_groups_16bit_remaining"] == 3


def test_all_32_bit_program_counts_one_instruction_per_two_groups():
    model = policy_model(program("all32", [ins("R4", "End.X"),
                                             ins("R7", "End.X")]), ALLOCATION)
    assert widths(model) == [32, 32]
    parsed = parse_active_da(model["instructions"][0]["expected_da"], model)
    assert parsed["logical_instructions_remaining"] == 2
    assert parsed["carrier_groups_16bit_remaining"] == 4


def test_mixed_16_32_program_uses_each_active_sid_width():
    model = policy_model(program("mixed", [ins("R6", "End"),
                                            ins("R7", "End.X"),
                                            ins("edge4", "End.DT6")]), ALLOCATION)
    assert widths(model) == [16, 32, 32]
    after_first = parse_active_da(model["instructions"][1]["expected_da"], model)
    assert after_first["logical_instructions_remaining"] == 2
    assert after_first["carrier_groups_16bit_remaining"] == 4


def test_terminal_sid_is_unflavoured_and_one_logical_32_bit_instruction():
    model = policy_model(program("terminal", [ins("R1", "End"),
                                               ins("edge4", "End.DX6")]), ALLOCATION)
    terminal = model["instructions"][-1]
    assert terminal["configured_lnfl_consumed"] == 32
    assert terminal["logical_instructions_remaining"] == 1
    assert terminal["carrier_groups_16bit_remaining"] == 2
    assert ALLOCATION["catalogue_entry"]["usid"]["End.DX6"] == "End.DX6"


def test_one_carrier_encap_red_has_no_srh():
    model = policy_model(program("single", [ins("R6", "End"),
                                             ins("R7", "End.X"),
                                             ins("edge4", "End.DT6")]), ALLOCATION)
    assert model["headend_mode"] == "encap.red"
    assert model["carrier_count"] == 1
    assert model["srh_at_ingress"] is False
    assert model["segments_left_at_ingress"] is None


def test_multi_carrier_encap_red_has_srh_for_residual_carriers():
    model = policy_model(program("multi", [ins("R4", "End.X"),
                                            ins("R7", "End.X"),
                                            ins("R6", "End.X"),
                                            ins("edge4", "End.DX6")]), ALLOCATION)
    assert model["carrier_count"] == 2
    assert model["srh_at_ingress"] is True
    assert model["segments_left_at_ingress"] == 1
