"""Hand-built scenario fixtures shared across test modules.

`make_baseline_scenario()` is a small, deliberately clean 5-host network
(internet-facing web server -> workstation -> domain controller / db server
/ jump host) that passes every validator rule with zero repairs. Tests that
want to check one rule in isolation take this, mutate exactly the one thing
they're testing, and leave everything else intact.
"""

from __future__ import annotations

import copy

from schema import Host, Organisation, Scenario


def make_baseline_scenario() -> Scenario:
    org = Organisation(name="org-test", sector="technology", size_profile="small", security_maturity="medium")

    hosts = [
        Host(
            id="h-web", hostname="org-test-web-000", role="web_server", segment="dmz",
            os_family="linux", os_version="Ubuntu 22.04", services=["svc_http", "svc_ssh"],
            patch_age_days=10, criticality="high", is_domain_joined=False, has_edr=True,
        ),
        Host(
            id="h-ws", hostname="org-test-workstation-001", role="workstation", segment="internal",
            os_family="windows", os_version="Windows 10", services=["svc_rdp"],
            patch_age_days=20, criticality="low", is_domain_joined=True, has_edr=True,
        ),
        Host(
            id="h-dc", hostname="org-test-domain-controller-002", role="domain_controller", segment="internal",
            os_family="windows", os_version="Windows Server 2019", services=["svc_ldap", "svc_smb"],
            patch_age_days=15, criticality="critical", is_domain_joined=False, has_edr=True,
        ),
        Host(
            id="h-db", hostname="org-test-db-003", role="db_server", segment="data",
            os_family="linux", os_version="Ubuntu 20.04", services=["svc_mysql", "svc_ssh"],
            patch_age_days=5, criticality="critical", is_domain_joined=False, has_edr=True,
        ),
        Host(
            id="h-mgmt", hostname="org-test-jump-004", role="jump_host", segment="management",
            os_family="windows", os_version="Windows Server 2022", services=["svc_rdp", "svc_ssh"],
            patch_age_days=8, criticality="high", is_domain_joined=True, has_edr=True,
        ),
    ]

    edges = [
        ("h-web", "h-ws"),
        ("h-ws", "h-dc"),
        ("h-ws", "h-db"),
        ("h-ws", "h-mgmt"),
    ]

    return Scenario(
        id="scn-test", seed=1, created_at="2026-07-23T00:00:00", difficulty="medium",
        organisation=org, hosts=hosts, edges=edges,
    )


def clone(scenario: Scenario) -> Scenario:
    return copy.deepcopy(scenario)
