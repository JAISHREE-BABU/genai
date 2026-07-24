from schema import Weakness
from tests.fixtures import make_baseline_scenario, clone
from validator import (
    RULES,
    build_graph,
    repair_rate,
    rule_criticality_matches_role,
    rule_cve_matches_host_version,
    rule_dmz_not_direct_to_data,
    rule_domain_joined_reach_dc,
    rule_edges_reference_existing_hosts,
    rule_graph_connected,
    rule_known_segments,
    rule_management_isolated_from_dmz,
    rule_non_trivial_path_to_high_value_asset,
    rule_patch_age_bounds,
    rule_service_os_coherence,
    rule_unique_host_ids,
    validate_and_repair,
)

CVE_MATCH = {
    "CVE-TEST-0001": {
        "affected_service": "http",
        "affected_os_family": "linux",
        "affected_os_versions": {"Ubuntu 22.04"},
        "min_patch_age_days": 5,
    }
}


def test_baseline_scenario_needs_zero_repairs():
    scenario = make_baseline_scenario()
    report = validate_and_repair(scenario, cve_catalog=CVE_MATCH)
    assert report.needed_no_repair is True
    assert report.total_repairs == 0
    assert report.untrainable is False
    assert len(report.rule_results) == len(RULES)


def test_rule_unique_host_ids_renames_duplicate():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[1].id = scenario.hosts[0].id  # h-ws now collides with h-web
    result = rule_unique_host_ids(scenario)
    assert result.passed is False
    assert len(scenario.hosts) == len({h.id for h in scenario.hosts})


def test_rule_known_segments_defaults_to_internal():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[4].segment = "extranet"
    result = rule_known_segments(scenario)
    assert result.passed is False
    assert scenario.hosts[4].segment == "internal"


def test_rule_patch_age_bounds_clamps_both_directions():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[0].patch_age_days = -50
    scenario.hosts[1].patch_age_days = 999_999
    result = rule_patch_age_bounds(scenario)
    assert result.passed is False
    assert scenario.hosts[0].patch_age_days == 0
    assert scenario.hosts[1].patch_age_days == 1825


def test_rule_edges_reference_existing_hosts_drops_dangling_edge():
    scenario = clone(make_baseline_scenario())
    scenario.edges.append(("h-ws", "ghost-host-999"))
    result = rule_edges_reference_existing_hosts(scenario)
    assert result.passed is False
    assert ("h-ws", "ghost-host-999") not in scenario.edges


def test_rule_graph_connected_links_orphan_host():
    scenario = clone(make_baseline_scenario())
    orphan = clone(scenario.hosts[1])
    orphan.id = "h-orphan"
    scenario.hosts.append(orphan)  # no edge added -> isolated node

    result = rule_graph_connected(scenario)
    assert result.passed is False

    graph = build_graph(scenario)
    assert len(list(graph.neighbors("h-orphan"))) >= 1


def test_rule_dmz_not_direct_to_data_removes_edge_but_keeps_graph_connected():
    scenario = clone(make_baseline_scenario())
    scenario.edges.append(("h-web", "h-db"))  # dmz -> data direct, forbidden
    result = rule_dmz_not_direct_to_data(scenario)
    assert result.passed is False
    assert ("h-web", "h-db") not in scenario.edges
    graph = build_graph(scenario)
    assert graph.has_edge("h-ws", "h-db")  # the legitimate indirect route survives


def test_rule_management_isolated_from_dmz_removes_direct_edge():
    scenario = clone(make_baseline_scenario())
    scenario.edges.append(("h-web", "h-mgmt"))
    result = rule_management_isolated_from_dmz(scenario)
    assert result.passed is False
    assert ("h-web", "h-mgmt") not in scenario.edges


def test_rule_domain_joined_reach_dc_flips_flag_when_no_dc_exists():
    scenario = clone(make_baseline_scenario())
    scenario.hosts = [h for h in scenario.hosts if h.role != "domain_controller"]
    result = rule_domain_joined_reach_dc(scenario)
    assert result.passed is False
    assert all(not h.is_domain_joined for h in scenario.hosts)


def test_rule_domain_joined_reach_dc_flips_flag_when_disconnected_from_dc():
    # Exercise the rule directly (bypassing rule_graph_connected, which would
    # otherwise repair connectivity first and coincidentally fix reachability
    # too) so this isolates the DC-reachability logic itself.
    scenario = clone(make_baseline_scenario())
    scenario.edges = [e for e in scenario.edges if "h-dc" not in e]  # strand the DC
    result = rule_domain_joined_reach_dc(scenario)
    assert result.passed is False
    ws = next(h for h in scenario.hosts if h.id == "h-ws")
    assert ws.is_domain_joined is False


def test_rule_service_os_coherence_strips_rdp_from_linux_host():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[0].services.append("svc_rdp")  # h-web is linux
    result = rule_service_os_coherence(scenario)
    assert result.passed is False
    assert "svc_rdp" not in scenario.hosts[0].services
    assert scenario.hosts[0].services  # didn't strip it down to nothing


def test_rule_service_os_coherence_fixes_cross_family_os_version():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[0].os_version = "Windows Server 2019"  # h-web is os_family='linux'
    scenario.hosts[1].os_family = "windows"
    scenario.hosts[1].role = "workstation"
    scenario.hosts[1].os_version = "Windows Server 2022"  # server build on a client role
    result = rule_service_os_coherence(scenario)
    assert result.passed is False
    assert scenario.hosts[0].os_version == "Ubuntu 22.04"
    assert scenario.hosts[1].os_version in {"Windows 10", "Windows 11"}


def test_rule_criticality_matches_role_bumps_low_criticality_dc():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[2].criticality = "low"  # h-dc, a domain_controller
    result = rule_criticality_matches_role(scenario)
    assert result.passed is False
    assert scenario.hosts[2].criticality == "high"


def test_rule_cve_matches_host_version_drops_mismatched_weakness():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[0].weaknesses = [
        Weakness(cve_id="CVE-TEST-0001", cwe_id="CWE-1", description="x", severity="high", affected_service="http"),
        Weakness(cve_id="CVE-NOT-IN-CATALOG", cwe_id="CWE-2", description="y", severity="high", affected_service="ssh"),
    ]
    result = rule_cve_matches_host_version(scenario, CVE_MATCH)
    assert result.passed is False
    remaining_ids = {w.cve_id for w in scenario.hosts[0].weaknesses}
    assert remaining_ids == {"CVE-TEST-0001"}


def test_rule_non_trivial_path_reroutes_direct_edge_through_pivot():
    scenario = clone(make_baseline_scenario())
    scenario.edges = [("h-web", "h-db")]  # only a direct 1-hop dmz->high-value edge
    result = rule_non_trivial_path_to_high_value_asset(scenario)
    assert result.passed is False
    assert result.fatal is False
    graph = build_graph(scenario)
    assert not graph.has_edge("h-web", "h-db")
    import networkx as nx
    assert nx.shortest_path_length(graph, "h-web", "h-db") >= 2


def test_rule_non_trivial_path_ignores_a_high_criticality_dmz_host_as_the_target():
    # h-web is dmz/criticality='high'. Adding a second dmz host that's also
    # 'high' criticality must not count as a valid target 1 hop away inside
    # the dmz segment - the target should still resolve to a real backend
    # asset (h-dc/h-db), which are already >=2 hops out in the baseline.
    scenario = clone(make_baseline_scenario())
    other_dmz = clone(scenario.hosts[0])
    other_dmz.id = "h-web-2"
    other_dmz.criticality = "high"
    scenario.hosts.append(other_dmz)
    scenario.edges.append(("h-web", "h-web-2"))

    result = rule_non_trivial_path_to_high_value_asset(scenario)
    assert result.passed is True  # h-dc/h-db are still the target, already >=2 hops away


def test_rule_non_trivial_path_is_fatal_with_no_internet_facing_host():
    scenario = clone(make_baseline_scenario())
    for host in scenario.hosts:
        if host.segment == "dmz":
            host.segment = "internal"
    result = rule_non_trivial_path_to_high_value_asset(scenario)
    assert result.passed is False
    assert result.fatal is True


def test_validate_and_repair_fixes_multiple_simultaneous_violations():
    scenario = clone(make_baseline_scenario())
    scenario.hosts[4].segment = "extranet"          # unknown segment
    scenario.hosts[0].patch_age_days = -10           # bad patch age
    scenario.edges.append(("h-web", "h-db"))         # dmz -> data direct
    scenario.edges.append(("h-ws", "ghost"))         # dangling edge

    report = validate_and_repair(scenario, cve_catalog=CVE_MATCH)
    assert report.needed_no_repair is False
    assert report.total_repairs >= 4
    assert report.untrainable is False

    # Re-running validation on the now-repaired scenario should be clean.
    second_report = validate_and_repair(scenario, cve_catalog=CVE_MATCH)
    assert second_report.needed_no_repair is True


def test_repair_rate_across_a_batch():
    clean_scenarios = [make_baseline_scenario() for _ in range(3)]
    broken = clone(make_baseline_scenario())
    broken.hosts[0].patch_age_days = -1
    rate = repair_rate(clean_scenarios + [broken], cve_catalog=CVE_MATCH)
    assert rate == 3 / 4
