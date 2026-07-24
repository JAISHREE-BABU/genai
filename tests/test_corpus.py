import csv
import statistics

import pytest

from corpus import (
    HOSTS_CSV_FIELDS,
    SERVICE_FLAGS,
    WINDOWS_VERSIONS,
    WINDOWS_CLIENT_VERSIONS,
    WINDOWS_SERVER_VERSIONS,
    LINUX_VERSIONS,
    generate_corpus,
    write_hosts_csv,
)


def test_generate_corpus_is_deterministic():
    corpus_a = generate_corpus(n_orgs=20, seed=7)
    corpus_b = generate_corpus(n_orgs=20, seed=7)

    hostnames_a = [h.hostname for _, hosts in corpus_a for h in hosts]
    hostnames_b = [h.hostname for _, hosts in corpus_b for h in hosts]
    assert hostnames_a == hostnames_b


def test_different_seeds_diverge():
    corpus_a = generate_corpus(n_orgs=20, seed=1)
    corpus_b = generate_corpus(n_orgs=20, seed=2)
    hostnames_a = [h.hostname for _, hosts in corpus_a for h in hosts]
    hostnames_b = [h.hostname for _, hosts in corpus_b for h in hosts]
    assert hostnames_a != hostnames_b


def test_host_count_within_size_profile_range():
    corpus = generate_corpus(n_orgs=50, seed=3)
    ranges = {"small": (8, 16), "mid": (20, 35), "enterprise": (40, 60)}
    for org, hosts in corpus:
        lo, hi = ranges[org.size_profile]
        assert lo <= len(hosts) <= hi


def test_os_version_matches_os_family():
    corpus = generate_corpus(n_orgs=30, seed=4)
    for _, hosts in corpus:
        for host in hosts:
            if host.os_family == "windows":
                assert host.os_version in WINDOWS_VERSIONS
            else:
                assert host.os_version in LINUX_VERSIONS


def test_workstations_never_run_server_os():
    corpus = generate_corpus(n_orgs=50, seed=6)
    for _, hosts in corpus:
        for host in hosts:
            if host.role == "workstation" and host.os_family == "windows":
                assert host.os_version in WINDOWS_CLIENT_VERSIONS
                assert host.os_version not in WINDOWS_SERVER_VERSIONS


def test_servers_never_run_client_os():
    corpus = generate_corpus(n_orgs=50, seed=6)
    server_roles = {"web_server", "db_server", "file_server", "domain_controller",
                     "mail_server", "backup_server", "print_server", "firewall_gateway"}
    for _, hosts in corpus:
        for host in hosts:
            if host.role in server_roles and host.os_family == "windows":
                assert host.os_version in WINDOWS_SERVER_VERSIONS


def test_security_maturity_correlates_with_patch_age():
    corpus = generate_corpus(n_orgs=200, seed=5)
    low_ages = [h.patch_age_days for org, hosts in corpus if org.security_maturity == "low" for h in hosts]
    high_ages = [h.patch_age_days for org, hosts in corpus if org.security_maturity == "high" for h in hosts]
    assert low_ages and high_ages
    assert statistics.mean(low_ages) > statistics.mean(high_ages)


def test_os_combo_column_matches_os_family_and_os_version(tmp_path):
    corpus = generate_corpus(n_orgs=10, seed=12)
    out_path = tmp_path / "hosts.csv"
    write_hosts_csv(corpus, out_path)
    with out_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for row in rows:
        assert row["os_combo"] == f"{row['os_family']}|{row['os_version']}"


def test_no_host_ever_pairs_svc_rdp_with_linux():
    # Regression: _pick_os can land a role on its non-dominant os_family
    # (e.g. a workstation drawing linux); default_services must be filtered
    # for whatever os_family was actually realized, not the role's typical one.
    corpus = generate_corpus(n_orgs=200, seed=11)
    for _, hosts in corpus:
        for host in hosts:
            if host.os_family == "linux":
                assert "svc_rdp" not in host.services


def test_write_hosts_csv_row_count_and_fields(tmp_path):
    corpus = generate_corpus(n_orgs=10, seed=9)
    total_hosts = sum(len(hosts) for _, hosts in corpus)
    out_path = tmp_path / "hosts.csv"

    written = write_hosts_csv(corpus, out_path)
    assert written == total_hosts

    with out_path.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == total_hosts
    assert set(rows[0].keys()) == set(HOSTS_CSV_FIELDS)
    for row in rows:
        for flag in SERVICE_FLAGS:
            assert row[flag] in ("0", "1")
        assert row["is_domain_joined"] in ("0", "1")
        assert row["has_edr"] in ("0", "1")
