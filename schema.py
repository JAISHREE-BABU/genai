"""Data model for CyberForge.

Every module passes data around as these dataclasses and serialises them to
JSON with `dataclasses.asdict()`. Nothing here talks to disk, the GAN, or
Flask — it is the shared vocabulary the rest of the pipeline is built on.

Fields that are only known later in the pipeline (attack_chain, logs,
narrative, remediation, validation_report) default to an empty/None value so
a Scenario can be constructed and inspected at any intermediate stage, e.g.
right after corpus generation, before an attack chain exists.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional
import json


@dataclass
class Organisation:
    name: str
    sector: str
    size_profile: str  # "small" | "mid" | "enterprise"
    security_maturity: str  # "low" | "medium" | "high"


@dataclass
class Weakness:
    cve_id: str
    cwe_id: str
    description: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    affected_service: str


@dataclass
class Host:
    id: str
    hostname: str
    role: str
    segment: str
    os_family: str
    os_version: str
    services: list[str] = field(default_factory=list)
    patch_age_days: int = 0
    criticality: str = "low"  # "low" | "medium" | "high" | "critical"
    is_domain_joined: bool = False
    has_edr: bool = False
    weaknesses: list[Weakness] = field(default_factory=list)
    ip_address: str = ""  # assigned per-segment once topology is assembled; see generator.assign_ip_addresses


@dataclass
class AttackStep:
    order: int
    tactic: str
    technique_id: str
    technique_name: str
    source_host: str
    target_host: str
    rationale: str
    observables: list[str] = field(default_factory=list)
    missed_control: str = ""


@dataclass
class Scenario:
    id: str
    seed: int
    created_at: str
    difficulty: str  # "easy" | "medium" | "hard"
    organisation: Organisation
    hosts: list[Host] = field(default_factory=list)
    edges: list[tuple[str, str]] = field(default_factory=list)
    attack_chain: list[AttackStep] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    narrative: Optional[str] = None
    remediation: Optional[str] = None
    validation_report: Optional[dict] = None

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(asdict(self), indent=indent, default=str)
