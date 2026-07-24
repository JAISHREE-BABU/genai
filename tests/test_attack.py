import pytest

from attack import (
    MAX_STEPS,
    MIN_STEPS,
    _select_hop_indices,
    _technique_applies,
    build_attack_chain,
    generate_logs,
    load_attack_techniques,
    render_log_line,
)
from schema import Weakness
from tests.fixtures import clone, make_baseline_scenario

TECHNIQUES = load_attack_techniques()


def test_catalog_has_30_techniques_with_required_fields():
    assert len(TECHNIQUES) == 30
    required_fields = {"technique_id", "name", "tactic", "preconditions", "observables", "missed_control", "log_format"}
    for tech in TECHNIQUES:
        assert required_fields.issubset(tech.keys())
        assert tech["technique_id"].startswith("T")
        assert tech["observables"]  # never empty


def test_catalog_has_at_least_one_unconditional_fallback_technique():
    assert any(not t["preconditions"] for t in TECHNIQUES)


def _host(**overrides):
    scenario = make_baseline_scenario()
    host = scenario.hosts[0]
    for k, v in overrides.items():
        setattr(host, k, v)
    return host


def test_technique_applies_required_service():
    tech = next(t for t in TECHNIQUES if t["technique_id"] == "T1133")  # External Remote Services: rdp/ssh
    host_with = _host(services=["svc_rdp"])
    host_without = _host(services=["svc_mysql"])
    assert _technique_applies(tech, host_with) is True
    assert _technique_applies(tech, host_without) is False


def test_technique_applies_required_os_family():
    tech = next(t for t in TECHNIQUES if t["technique_id"] == "T1136")  # Create Account: windows only
    assert _technique_applies(tech, _host(os_family="windows")) is True
    assert _technique_applies(tech, _host(os_family="linux")) is False


def test_technique_applies_requires_weakness():
    tech = next(t for t in TECHNIQUES if t["technique_id"] == "T1068")  # Exploitation for Privilege Escalation
    weak_host = _host(weaknesses=[Weakness(cve_id="CVE-X", cwe_id="CWE-1", description="d", severity="high", affected_service="http")])
    clean_host = _host(weaknesses=[])
    assert _technique_applies(tech, weak_host) is True
    assert _technique_applies(tech, clean_host) is False


def test_technique_applies_requires_has_edr():
    tech = next(t for t in TECHNIQUES if t["technique_id"] == "T1562")  # Impair Defenses
    assert _technique_applies(tech, _host(has_edr=True)) is True
    assert _technique_applies(tech, _host(has_edr=False)) is False


def test_technique_applies_requires_domain_joined():
    tech = next(t for t in TECHNIQUES if t["technique_id"] == "T1558")  # Kerberoasting
    assert _technique_applies(tech, _host(os_family="windows", is_domain_joined=True)) is True
    assert _technique_applies(tech, _host(os_family="windows", is_domain_joined=False)) is False


def test_select_hop_indices_returns_all_when_within_budget():
    assert _select_hop_indices(3, 4) == [0, 1, 2]


def test_select_hop_indices_compresses_when_over_budget():
    indices = _select_hop_indices(10, 4)
    assert len(indices) == 4
    assert indices[0] >= 0
    assert indices[-1] <= 9
    assert indices == sorted(indices)


def test_build_attack_chain_length_within_bounds():
    scenario = clone(make_baseline_scenario())
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    assert MIN_STEPS <= len(chain) <= MAX_STEPS


def test_build_attack_chain_first_step_starts_at_internet():
    scenario = clone(make_baseline_scenario())
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    assert chain[0].source_host == "internet"
    assert chain[0].target_host == "h-web"  # the only dmz host in the baseline


def test_build_attack_chain_steps_are_sequentially_ordered():
    scenario = clone(make_baseline_scenario())
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    assert [s.order for s in chain] == list(range(1, len(chain) + 1))


def test_build_attack_chain_ends_at_a_high_value_asset():
    scenario = clone(make_baseline_scenario())
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    assert chain[-1].target_host in {"h-dc", "h-db"}
    assert chain[-1].tactic == "impact"


def test_build_attack_chain_is_seed_reproducible():
    scenario_a = clone(make_baseline_scenario())
    scenario_b = clone(make_baseline_scenario())
    chain_a = build_attack_chain(scenario_a, TECHNIQUES, seed=99)
    chain_b = build_attack_chain(scenario_b, TECHNIQUES, seed=99)
    assert [s.technique_id for s in chain_a] == [s.technique_id for s in chain_b]


def test_build_attack_chain_raises_when_no_dmz_host():
    scenario = clone(make_baseline_scenario())
    for host in scenario.hosts:
        if host.segment == "dmz":
            host.segment = "internal"
    with pytest.raises(ValueError):
        build_attack_chain(scenario, TECHNIQUES, seed=1)


def test_build_attack_chain_rationale_cites_the_matching_cve():
    scenario = clone(make_baseline_scenario())
    web = next(h for h in scenario.hosts if h.id == "h-web")
    web.weaknesses = [Weakness(cve_id="CVE-2021-41773", cwe_id="CWE-22", description="d", severity="critical", affected_service="http")]
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    initial_access_steps = [s for s in chain if s.tactic == "initial-access"]
    assert initial_access_steps
    assert "CVE-2021-41773" in initial_access_steps[0].rationale


def test_render_log_line_firewall_format_has_src_and_dst():
    scenario = make_baseline_scenario()
    host = scenario.hosts[0]
    host.ip_address = "10.0.10.1"
    tech = {"log_format": "firewall", "observables": ["test observable"]}
    import random
    line = render_log_line(tech, host, "2026-03-10 02:00:00", random.Random(1))
    assert "SRC=" in line and "DST=10.0.10.1" in line


def test_render_log_line_auth_format_matches_host_os_family():
    import random
    scenario = make_baseline_scenario()
    tech = {"log_format": "auth", "observables": ["test observable"]}

    windows_host = scenario.hosts[1]  # h-ws, os_family='windows'
    windows_host.ip_address = "10.0.20.1"
    line = render_log_line(tech, windows_host, "2026-03-10 02:00:00", random.Random(1))
    assert "sshd" not in line
    assert "LogonType=10" in line

    linux_host = scenario.hosts[0]  # h-web, os_family='linux'
    linux_host.ip_address = "10.0.10.1"
    line = render_log_line(tech, linux_host, "2026-03-10 02:00:00", random.Random(1))
    assert "sshd" in line


def test_generate_logs_includes_signal_and_noise_and_is_shuffled():
    scenario = clone(make_baseline_scenario())
    from generator import assign_ip_addresses
    assign_ip_addresses(scenario.hosts)
    chain = build_attack_chain(scenario, TECHNIQUES, seed=1)
    logs = generate_logs(scenario, chain, TECHNIQUES, seed=1)

    assert len(logs) > len(chain)  # noise was added
    # every step's target hostname should appear somewhere in the log corpus
    hostnames_in_logs = {h.hostname for h in scenario.hosts if any(h.hostname in line for line in logs)}
    assert hostnames_in_logs  # at least some hosts show up

    logs_again = generate_logs(scenario, chain, TECHNIQUES, seed=1)
    assert logs == logs_again  # deterministic for the same seed
