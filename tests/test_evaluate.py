import csv
import json

import numpy as np
import pytest

import evaluate
from schema import Host, Organisation, Scenario
from tests.fixtures import clone, make_baseline_scenario


def _scenario_with_hosts(hosts, edges, scenario_id="s"):
    org = Organisation(name="org-x", sector="technology", size_profile="small", security_maturity="medium")
    return Scenario(
        id=scenario_id, seed=1, created_at="2026-01-01T00:00:00", difficulty="medium",
        organisation=org, hosts=hosts, edges=edges,
    )


# ---------------------------------------------------------------------------
# Realism
# ---------------------------------------------------------------------------

def test_graph_metrics_on_baseline_star_topology():
    scenario = make_baseline_scenario()
    m = evaluate.graph_metrics(scenario)

    assert len(m["degrees"]) == 5
    assert m["clustering"] == 0.0  # a tree has no triangles
    # star of 5 nodes centred on h-ws: 4 hub-leaf pairs at distance 1,
    # 6 leaf-leaf pairs at distance 2 -> (4*1 + 6*2) / 10 = 1.6
    assert m["avg_path_length"] == pytest.approx(1.6)
    assert m["segment_ratios"]["internal"] == pytest.approx(0.4)  # h-ws + h-dc
    assert m["segment_ratios"]["dmz"] == pytest.approx(0.2)


def test_aggregate_metrics_pools_across_scenarios():
    scenarios = [clone(make_baseline_scenario()), clone(make_baseline_scenario())]
    agg = evaluate.aggregate_metrics(scenarios)

    assert len(agg["degrees"]) == 10
    assert agg["clusterings"] == [0.0, 0.0]
    assert set(agg["segment_ratios"].keys()) == set(evaluate.SEGMENTS)
    assert len(agg["segment_ratios"]["dmz"]) == 2


def test_plot_functions_write_files(tmp_path):
    evaluate.plot_degree_distribution([1, 2, 2, 3], [1, 1, 2, 3], tmp_path / "degree.png")
    evaluate.plot_distribution_comparison([0.1, 0.2], [0.15, 0.25], "t", "y", tmp_path / "dist.png")
    evaluate.plot_segment_ratios(
        {"dmz": [0.2], "internal": [0.5], "data": [0.2], "management": [0.1], "guest": [0.0]},
        {"dmz": [0.1], "internal": [0.6], "data": [0.2], "management": [0.1], "guest": [0.0]},
        tmp_path / "segments.png",
    )
    for name in ("degree.png", "dist.png", "segments.png"):
        path = tmp_path / name
        assert path.exists()
        assert path.stat().st_size > 0


# ---------------------------------------------------------------------------
# Diversity
# ---------------------------------------------------------------------------

def test_scenario_profile_vector_length_and_known_value():
    scenario = make_baseline_scenario()
    vec = evaluate.scenario_profile_vector(scenario)
    assert len(vec) == len(evaluate.FEATURE_KEYS)
    dc_index = evaluate.FEATURE_KEYS.index("role:domain_controller")
    assert vec[dc_index] == pytest.approx(0.2)  # 1 of 5 hosts


def test_cosine_similarity_matrix_diagonal_is_one_and_symmetric():
    vectors = np.array([[1.0, 0.0, 2.0], [0.0, 1.0, 0.0], [1.0, 0.0, 2.0]])
    sim = evaluate.cosine_similarity_matrix(vectors)
    assert np.allclose(np.diag(sim), 1.0)
    assert np.allclose(sim, sim.T)
    assert sim[0, 2] == pytest.approx(1.0)  # identical vectors


def test_diversity_report_flags_mode_collapse_when_scenarios_are_identical():
    scenarios = [clone(make_baseline_scenario()) for _ in range(6)]
    report = evaluate.diversity_report(scenarios)
    assert report["mean_similarity"] == pytest.approx(1.0)
    assert report["near_identical_fraction"] == pytest.approx(1.0)
    assert report["mode_collapse_suspected"] is True


def _hosts_of(role, segment, os_family, os_version, service, criticality, n=5, prefix="h"):
    return [
        Host(id=f"{prefix}{i}", hostname=f"{prefix}{i}", role=role, segment=segment,
             os_family=os_family, os_version=os_version, services=[service],
             criticality=criticality, patch_age_days=10)
        for i in range(n)
    ]


def test_diversity_report_no_collapse_with_distinct_profiles():
    # Four scenarios, each with a different role/segment/os/criticality mix
    # and no two identical - a realistic "healthy diversity" sample.
    profiles = [
        ("workstation", "internal", "windows", "Windows 10", "svc_rdp", "low", "a"),
        ("db_server", "data", "linux", "Ubuntu 22.04", "svc_mysql", "critical", "b"),
        ("web_server", "dmz", "linux", "Ubuntu 20.04", "svc_http", "high", "c"),
        ("domain_controller", "internal", "windows", "Windows Server 2019", "svc_ldap", "critical", "d"),
    ]
    scenarios = []
    for role, segment, os_family, os_version, service, criticality, prefix in profiles:
        hosts = _hosts_of(role, segment, os_family, os_version, service, criticality, prefix=prefix)
        edges = [(hosts[0].id, h.id) for h in hosts[1:]]
        scenarios.append(_scenario_with_hosts(hosts, edges, f"scn-{prefix}"))

    report = evaluate.diversity_report(scenarios)
    assert report["near_identical_fraction"] == pytest.approx(0.0)
    assert report["mode_collapse_suspected"] is False


# ---------------------------------------------------------------------------
# Validity
# ---------------------------------------------------------------------------

def _with_validation_report(scenario, *, needed_no_repair, total_repairs, untrainable, rule_results):
    scenario.validation_report = {
        "rule_results": rule_results,
        "needed_no_repair": needed_no_repair,
        "total_repairs": total_repairs,
        "untrainable": untrainable,
    }
    return scenario


def test_validity_report_counts_rules_and_rates():
    clean = _with_validation_report(
        clone(make_baseline_scenario()),
        needed_no_repair=True, total_repairs=0, untrainable=False, rule_results=[],
    )
    repaired = _with_validation_report(
        clone(make_baseline_scenario()),
        needed_no_repair=False, total_repairs=3, untrainable=False,
        rule_results=[
            {"rule": "service_os_coherence", "repairs": ["a", "b"]},
            {"rule": "criticality_matches_role", "repairs": ["c"]},
        ],
    )
    untrainable_one = _with_validation_report(
        clone(make_baseline_scenario()),
        needed_no_repair=False, total_repairs=1, untrainable=True,
        rule_results=[{"rule": "non_trivial_path_to_high_value_asset", "repairs": ["d"]}],
    )

    report = evaluate.validity_report([clean, repaired, untrainable_one])
    assert report["n"] == 3
    assert report["clean_rate"] == pytest.approx(1 / 3)
    assert report["untrainable_rate"] == pytest.approx(1 / 3)
    assert report["avg_repairs_per_scenario"] == pytest.approx(4 / 3)
    assert report["rule_counts"]["service_os_coherence"] == 2
    assert report["rule_counts"]["criticality_matches_role"] == 1


def test_plot_repair_rate_by_rule_writes_file(tmp_path):
    from collections import Counter
    counts = Counter({"service_os_coherence": 5, "criticality_matches_role": 2})
    out_path = tmp_path / "repairs.png"
    evaluate.plot_repair_rate_by_rule(counts, out_path)
    assert out_path.exists()
    assert out_path.stat().st_size > 0


def test_plot_similarity_heatmap_writes_file(tmp_path):
    sim = np.array([[1.0, 0.8, 0.6], [0.8, 1.0, 0.7], [0.6, 0.7, 1.0]])
    out_path = tmp_path / "heatmap.png"
    evaluate.plot_similarity_heatmap(sim, out_path)
    assert out_path.exists()
    assert out_path.stat().st_size > 0


# ---------------------------------------------------------------------------
# Human rating CLI
# ---------------------------------------------------------------------------

def test_rate_scenario_cli_appends_a_row(tmp_path, monkeypatch):
    scenarios_dir = tmp_path / "scenarios"
    scenarios_dir.mkdir()
    scenario_data = {
        "organisation": {"name": "org-1", "sector": "finance"},
        "difficulty": "medium",
        "hosts": [{"id": "h1"}],
        "attack_chain": [{"order": 1, "tactic": "impact", "technique_name": "X", "target_host": "h1"}],
        "narrative": "Something happened.",
    }
    (scenarios_dir / "scn-org-1.json").write_text(json.dumps(scenario_data), encoding="utf-8")

    monkeypatch.setattr(evaluate, "SCENARIOS_DIR", scenarios_dir)
    monkeypatch.setattr(evaluate, "RATINGS_CSV", tmp_path / "ratings.csv")
    monkeypatch.setattr(evaluate, "EVAL_DIR", tmp_path)

    answers = iter(["4", "5", "3", "4", "looks good"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))

    evaluate.rate_scenario_cli("scn-org-1")

    with (tmp_path / "ratings.csv").open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["scenario_id"] == "scn-org-1"
    assert rows[0]["network_plausibility"] == "4"
    assert rows[0]["comment"] == "looks good"


def test_rate_scenario_cli_handles_missing_scenario(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(evaluate, "SCENARIOS_DIR", tmp_path)
    evaluate.rate_scenario_cli("does-not-exist")
    assert "No scenario found" in capsys.readouterr().out


def test_summarize_ratings_computes_means(tmp_path, monkeypatch, capsys):
    ratings_csv = tmp_path / "ratings.csv"
    with ratings_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["scenario_id", *[k for k, _ in evaluate.RUBRIC], "comment"])
        writer.writerow(["s1", "4", "5", "3", "4", ""])
        writer.writerow(["s2", "2", "3", "3", "2", ""])
    monkeypatch.setattr(evaluate, "RATINGS_CSV", ratings_csv)

    evaluate.summarize_ratings()
    out = capsys.readouterr().out
    assert "network_plausibility: mean 3.00" in out
