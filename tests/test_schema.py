import json

from schema import AttackStep, Host, Organisation, Scenario, Weakness


def test_host_defaults():
    host = Host(
        id="h1", hostname="org-web-000", role="web_server", segment="dmz",
        os_family="linux", os_version="Ubuntu 22.04",
    )
    assert host.services == []
    assert host.weaknesses == []
    assert host.criticality == "low"
    assert host.is_domain_joined is False


def test_scenario_round_trips_to_json():
    org = Organisation(name="org-0001", sector="finance", size_profile="mid", security_maturity="medium")
    weakness = Weakness(
        cve_id="CVE-2017-0144", cwe_id="CWE-119",
        description="SMBv1 RCE", severity="critical", affected_service="smb",
    )
    host = Host(
        id="h1", hostname="org-0001-dc-000", role="domain_controller", segment="internal",
        os_family="windows", os_version="Windows Server 2019",
        services=["svc_smb", "svc_ldap"], patch_age_days=400, criticality="critical",
        is_domain_joined=True, has_edr=False, weaknesses=[weakness],
    )
    step = AttackStep(
        order=1, tactic="initial-access", technique_id="T1190", technique_name="Exploit Public-Facing Application",
        source_host="internet", target_host="h1", rationale="DMZ host runs vulnerable SMB",
        observables=["4624 logon event"], missed_control="no EDR",
    )
    scenario = Scenario(
        id="scn-001", seed=42, created_at="2026-07-23T00:00:00", difficulty="medium",
        organisation=org, hosts=[host], edges=[("h1", "h2")], attack_chain=[step],
    )

    parsed = json.loads(scenario.to_json())
    assert parsed["id"] == "scn-001"
    assert parsed["hosts"][0]["weaknesses"][0]["cve_id"] == "CVE-2017-0144"
    assert parsed["attack_chain"][0]["technique_id"] == "T1190"
    assert parsed["narrative"] is None
    assert parsed["edges"] == [["h1", "h2"]]
