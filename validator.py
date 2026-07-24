"""Realism rules and repair for CyberForge scenarios.

The GAN (generator.py) will emit configurations that are statistically
plausible but individually impossible — a domain-joined host with no path
to a domain controller, a DMZ web server wired straight into the data tier,
an RDP flag on a Linux box. This module is the gate between "sampled rows"
and "a network a trainee can actually be trained on."

Each rule is a small function: `rule(scenario) -> RuleResult`. A rule reads
`scenario.hosts` / `scenario.edges`, and if it finds a violation, MUTATES the
scenario to fix it (dropping a bad edge, clamping a value, flipping a flag)
and records what it did. `validate_and_repair()` runs every rule in order
and assembles a validation_report. The share of scenarios where every rule
already passed (repairs == []) is the repair rate the evaluation harness
(evaluate.py) tracks and reports.

Rules are ordered deliberately: structural integrity first (unique ids,
known segments, valid edges, sane numeric ranges), then topology shape
(connectivity, segment adjacency), then semantics (OS/service coherence,
CVE applicability, criticality), then the holistic "is this an attackable
network at all" check last, since it depends on the final repaired topology.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field, asdict
from pathlib import Path

import networkx as nx

from schema import Host, Scenario

KNOWN_SEGMENTS = {"dmz", "internal", "data", "management", "guest"}

# Segment pairs allowed to connect directly. Anything outside this set that
# shows up as an edge is a segmentation violation the corresponding rule
# will strip out.
ALLOWED_SEGMENT_ADJACENCY = {
    frozenset({"dmz", "internal"}),
    frozenset({"internal", "data"}),
    frozenset({"internal", "management"}),
    frozenset({"internal", "guest"}),
    frozenset({"dmz", "guest"}),
    frozenset({"internal"}),  # same-segment edge
    frozenset({"data"}),
    frozenset({"dmz"}),
    frozenset({"management"}),
    frozenset({"guest"}),
}

HIGH_VALUE_CRITICALITY = {"high", "critical"}
HIGH_VALUE_ROLES = {"domain_controller", "db_server", "backup_server"}

MAX_PLAUSIBLE_PATCH_AGE_DAYS = 1825  # 5 years


@dataclass
class RuleResult:
    rule: str
    passed: bool  # True: no violation found, nothing to repair
    repairs: list[str] = field(default_factory=list)
    fatal: bool = False  # True: violation found but could not be repaired


@dataclass
class ValidationReport:
    rule_results: list[RuleResult]
    needed_no_repair: bool
    total_repairs: int
    untrainable: bool

    def to_dict(self) -> dict:
        return asdict(self)


def load_cve_catalog(path: str | Path = "data/cve_catalog.csv") -> dict[str, dict]:
    """Index cve_catalog.csv by cve_id for the applicability check below."""
    catalog: dict[str, dict] = {}
    with Path(path).open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            row["affected_os_versions"] = set(row["affected_os_versions"].split("|"))
            row["min_patch_age_days"] = int(row["min_patch_age_days"])
            catalog[row["cve_id"]] = row
    return catalog


def build_graph(scenario: Scenario) -> nx.Graph:
    graph = nx.Graph()
    graph.add_nodes_from(h.id for h in scenario.hosts)
    graph.add_edges_from(scenario.edges)
    return graph


def _host_index(scenario: Scenario) -> dict[str, Host]:
    return {h.id: h for h in scenario.hosts}


# ---------------------------------------------------------------------------
# 1. Structural integrity
# ---------------------------------------------------------------------------

def rule_unique_host_ids(scenario: Scenario) -> RuleResult:
    seen: dict[str, int] = {}
    repairs = []
    for host in scenario.hosts:
        if host.id in seen:
            seen[host.id] += 1
            old_id = host.id
            host.id = f"{host.id}-dup{seen[old_id]}"
            scenario.edges = [
                (host.id if a == old_id else a, host.id if b == old_id else b)
                for a, b in scenario.edges
            ]
            repairs.append(f"renamed duplicate host id {old_id!r} -> {host.id!r}")
        else:
            seen[host.id] = 0
    return RuleResult("unique_host_ids", passed=not repairs, repairs=repairs)


def rule_known_segments(scenario: Scenario) -> RuleResult:
    repairs = []
    for host in scenario.hosts:
        if host.segment not in KNOWN_SEGMENTS:
            repairs.append(f"host {host.id}: unknown segment {host.segment!r} -> 'internal'")
            host.segment = "internal"
    return RuleResult("known_segments", passed=not repairs, repairs=repairs)


def rule_patch_age_bounds(scenario: Scenario) -> RuleResult:
    repairs = []
    for host in scenario.hosts:
        if host.patch_age_days < 0:
            repairs.append(f"host {host.id}: patch_age_days {host.patch_age_days} < 0 -> 0")
            host.patch_age_days = 0
        elif host.patch_age_days > MAX_PLAUSIBLE_PATCH_AGE_DAYS:
            repairs.append(
                f"host {host.id}: patch_age_days {host.patch_age_days} > "
                f"{MAX_PLAUSIBLE_PATCH_AGE_DAYS} -> clamped"
            )
            host.patch_age_days = MAX_PLAUSIBLE_PATCH_AGE_DAYS
    return RuleResult("patch_age_bounds", passed=not repairs, repairs=repairs)


def rule_edges_reference_existing_hosts(scenario: Scenario) -> RuleResult:
    valid_ids = {h.id for h in scenario.hosts}
    kept, repairs = [], []
    for a, b in scenario.edges:
        if a in valid_ids and b in valid_ids:
            kept.append((a, b))
        else:
            repairs.append(f"dropped edge {(a, b)}: references a non-existent host")
    scenario.edges = kept
    return RuleResult("edges_reference_existing_hosts", passed=not repairs, repairs=repairs)


# ---------------------------------------------------------------------------
# 2. Topology shape
# ---------------------------------------------------------------------------

def rule_graph_connected(scenario: Scenario) -> RuleResult:
    graph = build_graph(scenario)
    if graph.number_of_nodes() == 0:
        return RuleResult("graph_connected", passed=True)

    components = list(nx.connected_components(graph))
    if len(components) <= 1:
        return RuleResult("graph_connected", passed=True)

    repairs = []
    main = max(components, key=len)
    main_rep = next(iter(main))
    for component in components:
        if component is main:
            continue
        rep = next(iter(component))
        scenario.edges.append((main_rep, rep))
        repairs.append(f"connected orphaned component (e.g. host {rep}) to main network via {main_rep}")
    return RuleResult("graph_connected", passed=False, repairs=repairs)


def rule_dmz_not_direct_to_data(scenario: Scenario) -> RuleResult:
    hosts = _host_index(scenario)
    kept, repairs = [], []
    for a, b in scenario.edges:
        seg_a, seg_b = hosts[a].segment, hosts[b].segment
        if {seg_a, seg_b} == {"dmz", "data"}:
            repairs.append(f"removed direct dmz-data edge {(a, b)}")
            continue
        kept.append((a, b))
    scenario.edges = kept
    return RuleResult("dmz_not_direct_to_data", passed=not repairs, repairs=repairs)


def rule_management_isolated_from_dmz(scenario: Scenario) -> RuleResult:
    hosts = _host_index(scenario)
    kept, repairs = [], []
    for a, b in scenario.edges:
        seg_a, seg_b = hosts[a].segment, hosts[b].segment
        if {seg_a, seg_b} == {"dmz", "management"}:
            repairs.append(f"removed direct dmz-management edge {(a, b)}: management must route via internal")
            continue
        kept.append((a, b))
    scenario.edges = kept
    return RuleResult("management_isolated_from_dmz", passed=not repairs, repairs=repairs)


# ---------------------------------------------------------------------------
# 3. Semantics
# ---------------------------------------------------------------------------

def rule_domain_joined_reach_dc(scenario: Scenario) -> RuleResult:
    graph = build_graph(scenario)
    dc_ids = [h.id for h in scenario.hosts if h.role == "domain_controller"]
    repairs = []
    for host in scenario.hosts:
        if not host.is_domain_joined:
            continue
        reachable = any(
            dc_id in graph and nx.has_path(graph, host.id, dc_id)
            for dc_id in dc_ids
        )
        if not reachable:
            repairs.append(f"host {host.id}: domain-joined but cannot reach any domain controller -> is_domain_joined=False")
            host.is_domain_joined = False
    return RuleResult("domain_joined_reach_dc", passed=not repairs, repairs=repairs)


LINUX_INCOMPATIBLE_SERVICES = {"svc_rdp"}

# Independently-sampled columns (a GAN risk corpus.py's forced pairing never
# has to face) can produce os_family='windows' with os_version='Ubuntu 20.04'.
# Kept here as CLIENT_ROLES/WINDOWS_*/LINUX_VERSIONS constants would create a
# circular import from corpus, so the vocab is restated - it's small and
# stable enough that duplicating it is cheaper than restructuring imports.
WINDOWS_CLIENT_VERSIONS = {"Windows 10", "Windows 11"}
WINDOWS_SERVER_VERSIONS = {"Windows Server 2016", "Windows Server 2019", "Windows Server 2022"}
LINUX_VERSION_FALLBACK = "Ubuntu 22.04"
WINDOWS_CLIENT_FALLBACK = "Windows 10"
WINDOWS_SERVER_FALLBACK = "Windows Server 2019"
CLIENT_ROLES = {"workstation"}


def rule_service_os_coherence(scenario: Scenario) -> RuleResult:
    repairs = []
    for host in scenario.hosts:
        if host.os_family == "windows":
            valid_versions = WINDOWS_CLIENT_VERSIONS if host.role in CLIENT_ROLES else WINDOWS_SERVER_VERSIONS
            if host.os_version not in valid_versions:
                fallback = WINDOWS_CLIENT_FALLBACK if host.role in CLIENT_ROLES else WINDOWS_SERVER_FALLBACK
                repairs.append(f"host {host.id}: os_version {host.os_version!r} incoherent with windows/{host.role} -> {fallback!r}")
                host.os_version = fallback
        elif host.os_family == "linux" and host.os_version in (WINDOWS_CLIENT_VERSIONS | WINDOWS_SERVER_VERSIONS):
            repairs.append(f"host {host.id}: os_version {host.os_version!r} incoherent with linux -> {LINUX_VERSION_FALLBACK!r}")
            host.os_version = LINUX_VERSION_FALLBACK

        if host.os_family != "linux":
            continue
        bad = [s for s in host.services if s in LINUX_INCOMPATIBLE_SERVICES]
        if not bad:
            continue
        for svc in bad:
            host.services.remove(svc)
            repairs.append(f"host {host.id}: removed {svc} (incompatible with linux)")
        if not host.services:
            host.services.append("svc_ssh")
            repairs.append(f"host {host.id}: had no services left -> added svc_ssh")
    return RuleResult("service_os_coherence", passed=not repairs, repairs=repairs)


def rule_criticality_matches_role(scenario: Scenario) -> RuleResult:
    repairs = []
    for host in scenario.hosts:
        if host.role in HIGH_VALUE_ROLES and host.criticality not in HIGH_VALUE_CRITICALITY:
            repairs.append(f"host {host.id}: role {host.role} had criticality {host.criticality!r} -> 'high'")
            host.criticality = "high"
    return RuleResult("criticality_matches_role", passed=not repairs, repairs=repairs)


def rule_cve_matches_host_version(
    scenario: Scenario, cve_catalog: dict[str, dict] | None = None
) -> RuleResult:
    catalog = cve_catalog if cve_catalog is not None else load_cve_catalog()
    repairs = []
    for host in scenario.hosts:
        keep = []
        for weakness in host.weaknesses:
            entry = catalog.get(weakness.cve_id)
            plain_services = {s.removeprefix("svc_") for s in host.services}
            applies = (
                entry is not None
                and entry["affected_service"] in plain_services
                and entry["affected_os_family"] == host.os_family
                and host.os_version in entry["affected_os_versions"]
                and host.patch_age_days >= entry["min_patch_age_days"]
            )
            if applies:
                keep.append(weakness)
            else:
                repairs.append(
                    f"host {host.id}: removed weakness {weakness.cve_id} "
                    "(does not apply to this host's service/OS/version/patch age)"
                )
        host.weaknesses = keep
    return RuleResult("cve_matches_host_version", passed=not repairs, repairs=repairs)


# ---------------------------------------------------------------------------
# 4. Holistic trainability check
# ---------------------------------------------------------------------------

def rule_non_trivial_path_to_high_value_asset(scenario: Scenario) -> RuleResult:
    graph = build_graph(scenario)
    internet_facing = [h.id for h in scenario.hosts if h.segment == "dmz"]

    # A "high-value asset" must be a genuine crown-jewel target, not just
    # any host tagged criticality='high' - dmz-tier roles (web_server,
    # mail_server) default to 'high' criticality in corpus.py, so using the
    # loose HIGH_VALUE_CRITICALITY set here made most dmz hosts count as
    # both the internet-facing entry point AND the target, making a
    # "non-trivial path" trivially true within the dmz segment itself. Only
    # fall back to the looser set if nothing outside dmz qualifies, so this
    # never goes needlessly untrainable.
    non_dmz_high_value = [
        h.id for h in scenario.hosts
        if h.segment != "dmz" and (h.criticality == "critical" or h.role in HIGH_VALUE_ROLES)
    ]
    high_value = non_dmz_high_value or [
        h.id for h in scenario.hosts
        if h.criticality in HIGH_VALUE_CRITICALITY or h.role in HIGH_VALUE_ROLES
    ]

    if not internet_facing or not high_value:
        return RuleResult(
            "non_trivial_path_to_high_value_asset",
            passed=False,
            repairs=["no internet-facing host or no high-value asset present"],
            fatal=True,
        )

    best_len = None
    best_pair = None
    for src in internet_facing:
        for dst in high_value:
            if src == dst or not nx.has_path(graph, src, dst):
                continue
            length = nx.shortest_path_length(graph, src, dst)
            if best_len is None or length < best_len:
                best_len = length
                best_pair = (src, dst)

    if best_len is None:
        return RuleResult(
            "non_trivial_path_to_high_value_asset",
            passed=False,
            repairs=["no path exists from any internet-facing host to any high-value asset"],
            fatal=True,
        )

    if best_len >= 2:
        return RuleResult("non_trivial_path_to_high_value_asset", passed=True)

    # Shortest path is a direct 1-hop edge. Route it through an internal
    # host instead so the attack chain has room for a real pivot.
    hosts = _host_index(scenario)
    internal_hosts = [h.id for h in scenario.hosts if h.segment == "internal"]
    src, dst = best_pair
    if not internal_hosts:
        return RuleResult(
            "non_trivial_path_to_high_value_asset",
            passed=False,
            repairs=[f"only a direct {src}->{dst} edge exists and no internal host to pivot through"],
            fatal=True,
        )

    pivot = internal_hosts[0]
    scenario.edges = [e for e in scenario.edges if set(e) != {src, dst}]
    scenario.edges.append((src, pivot))
    scenario.edges.append((pivot, dst))
    return RuleResult(
        "non_trivial_path_to_high_value_asset",
        passed=False,
        repairs=[f"rerouted direct {src}->{dst} edge through pivot host {pivot}"],
    )


RULES = [
    rule_unique_host_ids,
    rule_known_segments,
    rule_patch_age_bounds,
    rule_edges_reference_existing_hosts,
    rule_graph_connected,
    rule_dmz_not_direct_to_data,
    rule_management_isolated_from_dmz,
    rule_domain_joined_reach_dc,
    rule_service_os_coherence,
    rule_criticality_matches_role,
    rule_cve_matches_host_version,
    rule_non_trivial_path_to_high_value_asset,
]


def validate_and_repair(scenario: Scenario, cve_catalog: dict[str, dict] | None = None) -> ValidationReport:
    results = []
    for rule_fn in RULES:
        if rule_fn is rule_cve_matches_host_version:
            result = rule_fn(scenario, cve_catalog)
        else:
            result = rule_fn(scenario)
        results.append(result)

    # Repairs can introduce redundant or reversed-duplicate edges (e.g. a
    # pivot reroute plus an orphan-reconnect touching the same pair).
    # Undirected, so (a, b) and (b, a) collapse to one.
    seen_pairs: set[frozenset] = set()
    deduped = []
    for a, b in scenario.edges:
        pair = frozenset({a, b})
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        deduped.append((a, b))
    scenario.edges = deduped

    total_repairs = sum(len(r.repairs) for r in results)
    report = ValidationReport(
        rule_results=results,
        needed_no_repair=(total_repairs == 0),
        total_repairs=total_repairs,
        untrainable=any(r.fatal for r in results),
    )
    scenario.validation_report = report.to_dict()
    return report


def repair_rate(scenarios: list[Scenario], cve_catalog: dict[str, dict] | None = None) -> float:
    """Share of scenarios that needed zero repairs. Tracked by evaluate.py."""
    if not scenarios:
        return 0.0
    catalog = cve_catalog if cve_catalog is not None else load_cve_catalog()
    clean = sum(1 for s in scenarios if validate_and_repair(s, catalog).needed_no_repair)
    return clean / len(scenarios)
