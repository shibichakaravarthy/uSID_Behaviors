"""Pure Stage 4 interpretation pipeline: consumes plan + verified results only."""

from dataclasses import asdict
from typing import Any

from behaviour_registry import BehaviourRegistry
from plan_loader import PlannedProgram
from report_loader import PASS, VerifiedExperiment


def _verified(experiment, rule):
    return experiment.rule_passed(rule)


def _sorted_unique(values):
    """Return the unique values, sorted. Mirrors sorted(set(values))."""
    unique_values = []
    for value in values:
        if value not in unique_values:
            unique_values.append(value)
    unique_values.sort()
    return unique_values


def interpret(plan, result, registry):
    # Executions are used only after Stage 3's behaviour rule passed.
    # If there are confirmed executions, use their behaviour names; otherwise
    # fall back to the plain list of declared behaviours.
    if result.confirmed_executions:
        names = []
        for execution in result.confirmed_executions:
            names.append(execution.behaviour)
    else:
        names = list(result.behaviours)

    # Resolve every behaviour name into its full definition.
    definitions = []
    for name in names:
        definitions.append(registry.resolve(name))

    # The forwarding path is only asserted when the path rule passed.
    if _verified(result, "path"):
        path = list(result.confirmed_path)
    else:
        path = []

    # Build the human-readable packet evolution, one line at a time.
    evolution = []

    if _verified(result, "behaviour_execution"):
        for execution in result.confirmed_executions:
            definition = registry.resolve(execution.behaviour)
            line = (execution.node + ": " + execution.behaviour + " — "
                    + definition.packet_transformation + ". "
                    + "Forwarding effect: " + definition.forwarding_semantics + ".")
            evolution.append(line)

    if _verified(result, "destination_address") and result.carrier_progression:
        progression = " → ".join(result.carrier_progression)
        evolution.append("Destination-address instruction progression: " + progression + ".")

    if _verified(result, "path") and result.confirmed_delivery:
        delivery = result.confirmed_delivery
        line = ("Program termination at " + delivery.node + ": " + delivery.behaviour
                + " delivered the exposed packet to " + delivery.inner_destination + ".")
        evolution.append(line)

    # Collect the unique programming categories, sorted.
    all_categories = []
    for definition in definitions:
        all_categories.append(definition.programming_category)
    categories = _sorted_unique(all_categories)

    # Collect the unique network functions, sorted, ignoring the generic one.
    named_functions = []
    for definition in definitions:
        if definition.network_function != "SRv6 service programming":
            named_functions.append(definition.network_function)
    functions = _sorted_unique(named_functions)

    if functions:
        function = "; ".join(functions)
    else:
        function = "SRv6 policy execution"

    # Build the instruction chain text from the behaviour names.
    if names:
        chain = " → ".join(names)
    else:
        chain = "No declared behaviour chain"

    # Default execution description, replaced when nothing was confirmed.
    execution = ("Program entry installs packet-carried instructions; each verified endpoint executes its local instruction; "
                 "the terminal behaviour returns the packet to native forwarding.")
    if not result.confirmed_executions:
        execution = "No behaviour execution is interpreted as established because Stage 3 did not PASS behaviour_execution."

    # Default research insight, replaced when Stage 3 did not fully PASS.
    insight = ("The verified execution demonstrates distributed programmable networking: forwarding intent travels with the packet, "
               "while each endpoint contributes one local instruction rather than requiring per-flow state across the domain.")
    if result.status != PASS:
        insight = "Interpretation is bounded by Stage 3's non-PASS verdict; this report does not infer execution beyond verified results."

    # Build the plan section. When there is no plan, record why.
    if plan:
        plan_section = {
            "policy": plan.policy,
            "intent": plan.intent,
            "headend": plan.headend,
            "segment_list": list(plan.segment_list),
        }
    else:
        plan_section = {"availability": "No matching Stage 1 experiment"}

    # Build the list of verification rules as simple dictionaries.
    verification_rules = []
    for r in result.rules:
        rule_entry = {"rule": r.name, "status": r.status, "reason": r.reason}
        verification_rules.append(rule_entry)

    # Turn every behaviour definition into a plain dictionary.
    behaviour_interpretations = []
    for definition in definitions:
        behaviour_interpretations.append(asdict(definition))

    # If nothing was added to the evolution list, use a placeholder line.
    if evolution:
        packet_evolution = evolution
    else:
        packet_evolution = ["No packet evolution is asserted without the relevant PASS verification rule."]

    return {
        "experiment": result.identifier,
        "plan": plan_section,
        "verification_status": result.status,
        "verification_rules": verification_rules,
        "network_program": {
            "instruction_chain": chain,
            "forwarding_path": path,
            "execution_semantics": execution,
            "network_function": function,
        },
        "behaviour_interpretations": behaviour_interpretations,
        "packet_evolution": packet_evolution,
        "program_categories": categories,
        "research_insight": insight,
    }