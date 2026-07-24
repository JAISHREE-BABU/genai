import pandas as pd
import pytest

from generator import (
    TRAINING_COLUMNS,
    assemble_topology,
    assign_ip_addresses,
    attach_weaknesses,
    rows_to_hosts,
    sample_org_hosts,
    generate_scenario,
    train,
)
from schema import Host

ROW_TEMPLATE = {
    "security_maturity": "medium", "role": "workstation", "segment": "internal",
    "os_combo": "windows|Windows 10", "patch_age_days": 50,
    "criticality": "low", "is_domain_joined": 1, "has_edr": 1,
    "svc_smb": 0, "svc_rdp": 1, "svc_http": 0, "svc_ssh": 0, "svc_mysql": 0, "svc_ldap": 0,
}
DMZ_ROW = {
    **ROW_TEMPLATE, "role": "web_server", "segment": "dmz",
    "os_combo": "linux|Ubuntu 22.04", "criticality": "high", "is_domain_joined": 0,
    "svc_rdp": 0, "svc_http": 1, "svc_ssh": 1,
}
DC_ROW = {
    **ROW_TEMPLATE, "role": "domain_controller", "segment": "internal",
    "os_combo": "windows|Windows Server 2019", "criticality": "critical", "is_domain_joined": 0,
    "svc_rdp": 0, "svc_ldap": 1, "svc_smb": 1,
}
HIGH_ROW = {**ROW_TEMPLATE, "security_maturity": "high"}


class FakeCTGAN:
    """Stand-in for a trained CTGAN model: deterministic, no torch cost.

    Ignores condition_column/condition_value the way generator.py's own
    calls now do - measuring the real model showed CTGAN's conditioning
    barely shifts output here, so sample_org_hosts no longer relies on it
    and always samples this stub unconditioned, cycling through base_rows.
    """

    def __init__(self, base_rows):
        self.base_rows = base_rows
        self.last_seed = None

    def set_random_state(self, seed):
        self.last_seed = seed

    def sample(self, n):
        pool = self.base_rows
        return pd.DataFrame([pool[i % len(pool)] for i in range(n)])


def test_rows_to_hosts_converts_flags_and_bools():
    df = pd.DataFrame([ROW_TEMPLATE, DMZ_ROW])
    hosts = rows_to_hosts(df, org_name="org-test-gen")

    assert hosts[0].id == "org-test-gen-h000"
    assert hosts[0].os_family == "windows"
    assert hosts[0].os_version == "Windows 10"
    assert hosts[0].services == ["svc_rdp"]
    assert hosts[0].is_domain_joined is True
    assert isinstance(hosts[0].is_domain_joined, bool)
    assert hosts[0].patch_age_days == 50

    assert hosts[1].os_family == "linux"
    assert hosts[1].os_version == "Ubuntu 22.04"
    assert hosts[1].services == ["svc_http", "svc_ssh"]
    assert hosts[1].is_domain_joined is False


def test_rows_to_hosts_falls_back_when_no_service_flags_set():
    row = {**ROW_TEMPLATE, "svc_smb": 0, "svc_rdp": 0, "svc_http": 0, "svc_ssh": 0, "svc_mysql": 0, "svc_ldap": 0}
    windows_host = rows_to_hosts(pd.DataFrame([row]), "org-x")[0]
    assert windows_host.services == ["svc_rdp"]

    linux_row = {**row, "os_combo": "linux|Ubuntu 22.04"}
    linux_host = rows_to_hosts(pd.DataFrame([linux_row]), "org-x")[0]
    assert linux_host.services == ["svc_ssh"]


def test_attach_weaknesses_matches_applicable_cve_only():
    catalog = {
        "CVE-TEST-0001": {
            "affected_service": "http", "affected_os_family": "linux",
            "affected_os_versions": {"Ubuntu 22.04"}, "min_patch_age_days": 5,
            "cwe_id": "CWE-1", "description": "d", "severity": "high",
        }
    }
    exposed = Host(id="h1", hostname="h1", role="web_server", segment="dmz",
                    os_family="linux", os_version="Ubuntu 22.04", services=["svc_http"], patch_age_days=10)
    fresh = Host(id="h2", hostname="h2", role="web_server", segment="dmz",
                 os_family="linux", os_version="Ubuntu 22.04", services=["svc_http"], patch_age_days=1)

    attach_weaknesses([exposed, fresh], catalog)

    assert len(exposed.weaknesses) == 1
    assert exposed.weaknesses[0].cve_id == "CVE-TEST-0001"
    assert fresh.weaknesses == []  # patch_age_days below min_patch_age_days threshold


def test_sample_org_hosts_guarantees_dmz_and_dc_coverage_even_when_rare():
    # dmz/dc rows are rare (1-in-18) and 'medium' maturity, alongside plenty
    # of ordinary workstation rows and a chunk of 'high' maturity rows that
    # a maturity='medium' request should mostly filter out.
    pool = [ROW_TEMPLATE] * 8 + [HIGH_ROW] * 8 + [DMZ_ROW, DC_ROW]
    model = FakeCTGAN(base_rows=pool)
    df = sample_org_hosts(model, host_count=5, security_maturity="medium", seed=1)
    assert (df["segment"] == "dmz").any()
    assert (df["role"] == "domain_controller").any()
    assert len(df) == 5


def test_sample_org_hosts_pads_when_maturity_absent_after_oversampling():
    pool = [ROW_TEMPLATE] * 10  # 'high' maturity never appears in this pool
    model = FakeCTGAN(base_rows=pool)
    df = sample_org_hosts(model, host_count=5, security_maturity="high", seed=2)
    assert len(df) == 5
    assert (df["security_maturity"] == "medium").all()  # padded with whatever was available


def test_sample_org_hosts_degrades_gracefully_when_category_absent_everywhere():
    pool = [ROW_TEMPLATE] * 10  # no dmz or domain_controller row anywhere
    model = FakeCTGAN(base_rows=pool)
    df = sample_org_hosts(model, host_count=5, security_maturity="medium", seed=3)
    assert len(df) == 5
    assert not (df["segment"] == "dmz").any()


def test_assemble_topology_is_connected_with_no_direct_dmz_data_edge():
    hosts = [
        Host(id="dmz-1", hostname="d1", role="web_server", segment="dmz", os_family="linux",
             os_version="Ubuntu 22.04", services=["svc_http"], criticality="high"),
        Host(id="ws-1", hostname="w1", role="workstation", segment="internal", os_family="windows",
             os_version="Windows 10", services=["svc_rdp"], criticality="low"),
        Host(id="dc-1", hostname="dc1", role="domain_controller", segment="internal", os_family="windows",
             os_version="Windows Server 2019", services=["svc_ldap"], criticality="critical"),
        Host(id="db-1", hostname="db1", role="db_server", segment="data", os_family="linux",
             os_version="Ubuntu 20.04", services=["svc_mysql"], criticality="critical"),
        Host(id="jump-1", hostname="j1", role="jump_host", segment="management", os_family="windows",
             os_version="Windows Server 2022", services=["svc_rdp"], criticality="high"),
    ]
    edges = assemble_topology(hosts)

    import networkx as nx
    graph = nx.Graph()
    graph.add_nodes_from(h.id for h in hosts)
    graph.add_edges_from(edges)

    assert nx.is_connected(graph)
    assert not graph.has_edge("dmz-1", "db-1")
    # internal is present, so it must be the backbone: the critical DC is
    # the internal segment's hub, and every other segment's hub attaches to
    # it directly - except dmz, which must pivot through ws-1 (the other
    # internal host) rather than reach the DC in a single trivial hop.
    assert graph.has_edge("db-1", "dc-1")
    assert graph.has_edge("jump-1", "dc-1")
    assert not graph.has_edge("dmz-1", "dc-1")
    assert graph.has_edge("dmz-1", "ws-1")
    assert graph.has_edge("ws-1", "dc-1")
    assert nx.shortest_path_length(graph, "dmz-1", "dc-1") >= 2


def test_assign_ip_addresses_groups_by_segment_octet_and_is_unique():
    hosts = [
        Host(id="d1", hostname="d1", role="web_server", segment="dmz", os_family="linux",
             os_version="Ubuntu 22.04", services=["svc_http"]),
        Host(id="d2", hostname="d2", role="web_server", segment="dmz", os_family="linux",
             os_version="Ubuntu 22.04", services=["svc_http"]),
        Host(id="i1", hostname="i1", role="workstation", segment="internal", os_family="windows",
             os_version="Windows 10", services=["svc_rdp"]),
    ]
    assign_ip_addresses(hosts)
    assert hosts[0].ip_address == "10.0.10.1"
    assert hosts[1].ip_address == "10.0.10.2"
    assert hosts[2].ip_address == "10.0.20.1"
    assert len({h.ip_address for h in hosts}) == len(hosts)


def test_generate_scenario_end_to_end_with_stub_model():
    model = FakeCTGAN(base_rows=[ROW_TEMPLATE, DMZ_ROW, DC_ROW])
    catalog = {
        "CVE-TEST-0001": {
            "affected_service": "http", "affected_os_family": "linux",
            "affected_os_versions": {"Ubuntu 22.04"}, "min_patch_age_days": 0,
            "cwe_id": "CWE-1", "description": "d", "severity": "high",
        }
    }
    scenario = generate_scenario(model, catalog, seed=42, org_index=0)

    assert scenario.hosts
    assert scenario.edges
    assert scenario.difficulty in {"easy", "medium", "hard"}
    assert scenario.validation_report is not None
    assert scenario.validation_report["untrainable"] is False
    assert all(h.ip_address for h in scenario.hosts)


@pytest.mark.slow
def test_real_ctgan_train_and_sample_is_seed_reproducible(tmp_path):
    from corpus import generate_corpus, write_hosts_csv

    corpus = generate_corpus(n_orgs=15, seed=3)
    csv_path = tmp_path / "hosts.csv"
    write_hosts_csv(corpus, csv_path)

    model = train(csv_path=csv_path, epochs=1, seed=7)

    df_a = sample_org_hosts(model, host_count=10, security_maturity="medium", seed=99)
    df_b = sample_org_hosts(model, host_count=10, security_maturity="medium", seed=99)
    df_c = sample_org_hosts(model, host_count=10, security_maturity="medium", seed=100)

    assert set(df_a.columns) == set(TRAINING_COLUMNS)
    assert df_a.equals(df_b)
    assert not df_a.equals(df_c)
