"""Legacy logical-program-v1 loader.

Retained for the historical ``experiments/programs/*.yaml`` declarations
that the pre-refactor runs in ``runs/`` were produced from, so those runs
stay readable. New work uses ``srv6obs.policy.load_policy``.
"""

from pathlib import Path
import yaml

from srv6obs.policy import Instruction, LogicalProgram

def load_logical_program(path: Path) -> LogicalProgram:
    """Load the one flat ``logical-program-v1`` declaration from *path*."""
    document = yaml.safe_load(path.read_text())
    if document.get("schema") != "logical-program-v1":
        raise ValueError(f"{path}: expected schema logical-program-v1")

    instructions = tuple(
        Instruction(
            node=item["node"],
            behaviour=item["behaviour"],
            arguments=dict(item.get("arguments", {})),
        )
        for item in document["instructions"]
    )
    if not instructions:
        raise ValueError(f"{path}: a logical program needs at least one instruction")

    return LogicalProgram(
        identifier=document["id"],
        endpoints=dict(document["endpoints"]),
        headend=document["headend"],
        instructions=instructions,
        traffic=dict(document["traffic"]),
    )
