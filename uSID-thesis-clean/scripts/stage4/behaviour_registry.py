
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any
import yaml


@dataclass(frozen=True)
class BehaviourDefinition:
    name: str
    rfc: str
    behaviour_type: str
    programming_category: str
    packet_transformation: str
    header_transformation: str
    forwarding_semantics: str
    program_semantics: str
    network_function: str
    execution_role: str


class BehaviourRegistry:
    def __init__(self, catalogue, rules):
        self.catalogue = catalogue
        self.defaults = rules.get("defaults", {})
        self.patterns = rules.get("patterns", [])

    @classmethod
    def load(cls, catalogue_path, registry_path):
        # Read both YAML files. If a file is empty, use an empty mapping instead.
        catalogue_doc = yaml.safe_load(catalogue_path.read_text(encoding="utf-8"))
        if catalogue_doc is None:
            catalogue_doc = {}
        registry_doc = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
        if registry_doc is None:
            registry_doc = {}
        catalogue = catalogue_doc.get("catalogue", {})
        registry = registry_doc.get("registry", {})
        return cls(catalogue, registry)

    def resolve(self, name):
        source = self.catalogue.get(name, {})

        # Start from the default metadata, then let matching patterns override it.
        metadata = dict(self.defaults)
        for rule in self.patterns:
            # `match` is a case-insensitive regular expression. If there is no
            # match key, the "(?!)" pattern never matches anything.
            pattern = str(rule.get("match", "(?!)"))
            if re.search(pattern, name, re.IGNORECASE):
                # Copy every key from this rule except the "match" key itself.
                for key in rule:
                    if key != "match":
                        metadata[key] = rule[key]

        # The catalogue is authoritative for RFC identity and role-like facts.
        compression = source.get("compression")
        if compression == "NEXT-CSID" or compression == "REPLACE-CSID":
            metadata["programming_category"] = "Compressed segment processing"
        if source.get("forwards_carrier") is False:
            # setdefault only fills this in if a pattern did not already set it.
            metadata.setdefault("execution_role", "egress")

        # The RFC identity comes from the catalogue; use a fallback when missing.
        rfc = str(source.get("specification", "Unregistered / extension"))

        return BehaviourDefinition(
            name=name,
            rfc=rfc,
            behaviour_type=str(metadata["behaviour_type"]),
            programming_category=str(metadata["programming_category"]),
            packet_transformation=str(metadata["packet_transformation"]),
            header_transformation=str(metadata["header_transformation"]),
            forwarding_semantics=str(metadata["forwarding_semantics"]),
            program_semantics=str(metadata["program_semantics"]),
            network_function=str(metadata["network_function"]),
            execution_role=str(metadata["execution_role"]),
        )