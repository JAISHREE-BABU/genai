"""Procedural seed-data generator for CyberForge.

This is the reference distribution the GAN (generator.py) learns from, not
something a trainee ever sees directly. It builds ~200 fake company networks
across varied org profiles, flattens every host in every network to one row,
and writes them to data/hosts.csv.

The key design constraint: variance must live BETWEEN organisations, not
within one independently-randomised host at a time. A small-business org
with low security maturity should have old patches and no EDR *across most
of its hosts*; an enterprise with high maturity should have the opposite
pattern *across most of its hosts*. That correlation structure is exactly
what CTGAN needs something to discover — a hosts.csv where every column is
independently uniform-random has no structure to learn.

CTGAN needs flat columns, so services are one-hot binary flags
(svc_smb, svc_rdp, svc_http, svc_ssh, svc_mysql, svc_ldap) rather than a
list column. Everything else is a plain categorical or integer.
"""

from __future__ import annotations

import csv
import random
from dataclasses import dataclass, asdict
from pathlib import Path

from schema import Host, Organisation

SECTORS = [
    "finance", "healthcare", "retail", "manufacturing",
    "education", "government", "technology", "energy",
]

SIZE_PROFILES = {
    # name: (weight, host_count_range)
    "small": (0.4, (8, 16)),
    "mid": (0.4, (20, 35)),
    "enterprise": (0.2, (40, 60)),
}

MATURITY_LEVELS = ["low", "medium", "high"]

SEGMENTS = ["dmz", "internal", "data", "management", "guest"]

ROLES = [
    "workstation", "web_server", "db_server", "file_server",
    "domain_controller", "mail_server", "jump_host", "backup_server",
    "print_server", "firewall_gateway",
]

WINDOWS_CLIENT_VERSIONS = ["Windows 10", "Windows 11"]
WINDOWS_SERVER_VERSIONS = ["Windows Server 2016", "Windows Server 2019", "Windows Server 2022"]
WINDOWS_VERSIONS = WINDOWS_CLIENT_VERSIONS + WINDOWS_SERVER_VERSIONS
LINUX_VERSIONS = [
    "Ubuntu 18.04", "Ubuntu 20.04", "Ubuntu 22.04",
    "CentOS 7", "Debian 11", "Debian 12",
]

# Roles that run desktop OS builds rather than server builds when windows.
CLIENT_ROLES = {"workstation"}

SERVICE_FLAGS = ["svc_smb", "svc_rdp", "svc_http", "svc_ssh", "svc_mysql", "svc_ldap"]

CRITICALITY_LEVELS = ["low", "medium", "high", "critical"]

# Role -> (os_family weights, likely segment, likely services, base criticality)
ROLE_PROFILE = {
    "workstation":       (("windows", 0.9), "internal", ["svc_rdp"], "low"),
    "web_server":        (("linux", 0.6), "dmz", ["svc_http", "svc_ssh"], "high"),
    "db_server":         (("linux", 0.5), "data", ["svc_mysql", "svc_ssh"], "critical"),
    "file_server":       (("windows", 0.7), "internal", ["svc_smb"], "medium"),
    "domain_controller": (("windows", 1.0), "internal", ["svc_ldap", "svc_smb"], "critical"),
    "mail_server":       (("linux", 0.5), "dmz", ["svc_http", "svc_ssh"], "high"),
    "jump_host":         (("windows", 0.5), "management", ["svc_rdp", "svc_ssh"], "high"),
    "backup_server":     (("linux", 0.6), "data", ["svc_ssh", "svc_smb"], "high"),
    "print_server":      (("windows", 0.9), "internal", ["svc_smb"], "low"),
    "firewall_gateway":  (("linux", 0.9), "dmz", ["svc_ssh"], "high"),
}


def _weighted_choice(rng: random.Random, weighted: dict[str, tuple[float, tuple[int, int]]]) -> str:
    names = list(weighted.keys())
    weights = [weighted[n][0] for n in names]
    return rng.choices(names, weights=weights, k=1)[0]


def _pick_os(rng: random.Random, family_bias: tuple[str, float], role: str) -> tuple[str, str]:
    dominant_family, dominant_probability = family_bias
    use_dominant = rng.random() < dominant_probability
    family = dominant_family if use_dominant else ("linux" if dominant_family == "windows" else "windows")
    if family == "windows":
        pool = WINDOWS_CLIENT_VERSIONS if role in CLIENT_ROLES else WINDOWS_SERVER_VERSIONS
        return "windows", rng.choice(pool)
    return "linux", rng.choice(LINUX_VERSIONS)


# svc_rdp is a Windows-only precondition in this dataset (see
# validator.LINUX_INCOMPATIBLE_SERVICES). A role's default_services list is
# written for its *dominant* os_family, so on the minority draw where a host
# lands on the other family, offering it unfiltered would put RDP on a Linux
# host - exactly the incoherence the validator would otherwise have to
# repair on every single generated network, rather than seed data that was
# coherent from the start.
def _services_for_os_family(default_services: list[str], os_family: str) -> list[str]:
    if os_family != "linux":
        return default_services
    filtered = [s for s in default_services if s != "svc_rdp"]
    return filtered or ["svc_ssh"]


def _patch_age(rng: random.Random, maturity: str) -> int:
    # Low maturity orgs run old patches with high variance; high maturity
    # orgs patch often and consistently.
    if maturity == "low":
        return int(rng.triangular(30, 900, 400))
    if maturity == "medium":
        return int(rng.triangular(0, 400, 90))
    return int(rng.triangular(0, 120, 20))


def _has_edr(rng: random.Random, maturity: str, criticality: str) -> bool:
    base = {"low": 0.15, "medium": 0.55, "high": 0.9}[maturity]
    if criticality in ("high", "critical"):
        base = min(1.0, base + 0.1)
    return rng.random() < base


def _criticality(rng: random.Random, base: str) -> str:
    # Nudge criticality around the role's baseline rather than fixing it,
    # so the GAN sees a distribution rather than a lookup table.
    idx = CRITICALITY_LEVELS.index(base)
    shift = rng.choices([-1, 0, 1], weights=[0.15, 0.7, 0.15], k=1)[0]
    idx = max(0, min(len(CRITICALITY_LEVELS) - 1, idx + shift))
    return CRITICALITY_LEVELS[idx]


def generate_organisation(rng: random.Random, org_index: int) -> Organisation:
    sector = rng.choice(SECTORS)
    size_profile = _weighted_choice(rng, SIZE_PROFILES)
    security_maturity = rng.choices(
        MATURITY_LEVELS,
        weights=[0.4, 0.4, 0.2] if sector not in ("finance", "government") else [0.15, 0.45, 0.4],
        k=1,
    )[0]
    return Organisation(
        name=f"org-{org_index:04d}",
        sector=sector,
        size_profile=size_profile,
        security_maturity=security_maturity,
    )


def generate_hosts_for_org(rng: random.Random, org: Organisation, org_seq: int) -> list[Host]:
    _, host_range = SIZE_PROFILES[org.size_profile]
    host_count = rng.randint(*host_range)

    hosts: list[Host] = []
    # Every org gets exactly one domain controller once it's past a handful
    # of hosts, and a small fixed set of server roles before the rest of the
    # headcount is filled with workstations.
    role_sequence: list[str] = []
    if host_count >= 6:
        role_sequence.append("domain_controller")
    for r in ("web_server", "db_server", "file_server", "mail_server", "jump_host", "backup_server", "firewall_gateway"):
        if len(role_sequence) < host_count and rng.random() < 0.8:
            role_sequence.append(r)
    while len(role_sequence) < host_count:
        role_sequence.append("workstation")
    rng.shuffle(role_sequence)

    for i, role in enumerate(role_sequence):
        family_bias, default_segment, default_services, base_crit = ROLE_PROFILE[role]
        os_family, os_version = _pick_os(rng, family_bias, role)

        segment = default_segment
        # Low-maturity orgs segment poorly: everything bleeds into "internal".
        if org.security_maturity == "low" and rng.random() < 0.5 and segment != "data":
            segment = "internal"

        eligible_services = _services_for_os_family(default_services, os_family)
        services = [s for s in eligible_services if rng.random() < 0.9]
        if not services:
            fallback_pool = _services_for_os_family(SERVICE_FLAGS, os_family)
            services = [rng.choice(fallback_pool)]

        criticality = _criticality(rng, base_crit)
        patch_age_days = _patch_age(rng, org.security_maturity)
        has_edr = _has_edr(rng, org.security_maturity, criticality)
        is_domain_joined = os_family == "windows" and role != "firewall_gateway" and rng.random() < 0.85

        host = Host(
            id=f"{org.name}-h{i:03d}",
            hostname=f"{org.name}-{role}-{i:03d}".replace("_", "-"),
            role=role,
            segment=segment,
            os_family=os_family,
            os_version=os_version,
            services=services,
            patch_age_days=max(0, patch_age_days),
            criticality=criticality,
            is_domain_joined=is_domain_joined,
            has_edr=has_edr,
        )
        hosts.append(host)
    return hosts


def os_combo(os_family: str, os_version: str) -> str:
    return f"{os_family}|{os_version}"


def host_to_row(org: Organisation, host: Host) -> dict:
    row = {
        "org_name": org.name,
        "sector": org.sector,
        "size_profile": org.size_profile,
        "security_maturity": org.security_maturity,
        "host_id": host.id,
        "hostname": host.hostname,
        "role": host.role,
        "segment": host.segment,
        "os_family": host.os_family,
        "os_version": host.os_version,
        # os_family and os_version are near-deterministically paired (a
        # Windows Server build never appears with os_family='linux'). CTGAN
        # samples columns semi-independently, so training on them separately
        # lets it recombine them incoherently - see generator.py's docstring.
        # Combining them into one atomic categorical column for training
        # keeps hosts.csv itself readable while giving the GAN a single
        # value to sample instead of two that can drift apart.
        "os_combo": os_combo(host.os_family, host.os_version),
        "patch_age_days": host.patch_age_days,
        "criticality": host.criticality,
        "is_domain_joined": int(host.is_domain_joined),
        "has_edr": int(host.has_edr),
    }
    for flag in SERVICE_FLAGS:
        row[flag] = int(flag in host.services)
    return row


HOSTS_CSV_FIELDS = [
    "org_name", "sector", "size_profile", "security_maturity",
    "host_id", "hostname", "role", "segment", "os_family", "os_version", "os_combo",
    "patch_age_days", "criticality", "is_domain_joined", "has_edr",
    *SERVICE_FLAGS,
]

# Columns CTGAN should treat as discrete/categorical rather than continuous.
DISCRETE_COLUMNS = [
    "sector", "size_profile", "security_maturity", "role", "segment",
    "os_combo", "criticality", "is_domain_joined", "has_edr",
    *SERVICE_FLAGS,
]


def generate_corpus(n_orgs: int = 200, seed: int = 42) -> list[tuple[Organisation, list[Host]]]:
    rng = random.Random(seed)
    corpus = []
    for i in range(n_orgs):
        org = generate_organisation(rng, i)
        hosts = generate_hosts_for_org(rng, org, i)
        corpus.append((org, hosts))
    return corpus


def write_hosts_csv(corpus: list[tuple[Organisation, list[Host]]], out_path: str | Path) -> int:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    row_count = 0
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=HOSTS_CSV_FIELDS)
        writer.writeheader()
        for org, hosts in corpus:
            for host in hosts:
                writer.writerow(host_to_row(org, host))
                row_count += 1
    return row_count


def main() -> None:
    corpus = generate_corpus(n_orgs=200, seed=42)
    count = write_hosts_csv(corpus, "data/hosts.csv")
    print(f"Wrote {count} host rows across {len(corpus)} organisations to data/hosts.csv")


if __name__ == "__main__":
    main()
