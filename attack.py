"""Kill-chain synthesis and synthetic log generation for CyberForge.

Given an already-validated Scenario (hosts + topology from generator.py),
this module picks a real internet-facing entry point and the network's
highest-value non-dmz asset, walks the shortest path between them
(networkx.shortest_path), and at each hop selects a MITRE ATT&CK technique
from data/attack_techniques.json whose preconditions - a required exposed
service, an assigned CVE weakness, EDR presence, domain membership - the
actual host satisfies. This is the one part of the pipeline that is
entirely rule-based rather than learned: there is no model here, just
constrained selection over real technique metadata, because the point is
a defensible, explainable narrative a trainee can be quizzed on, not a
plausible-looking one a model invented.

Synthetic log lines are generated per technique/host to seed the "logs to
analyze" tab: fabricated timestamps, IPs (from generator.assign_ip_addresses,
attacker IPs drawn from RFC 5737 documentation ranges so nothing looks like
a real routable address) and usernames rendered into a handful of
realistic-format templates (Windows Event Log, Sysmon, firewall, web
access, auth). Benign noise lines in the same formats are mixed in and the
combined list is shuffled, so a trainee has to distinguish signal from
normal traffic rather than read the log top-to-bottom.

Scope boundary: this produces descriptive text only - technique names,
IDs, and fabricated log lines - never runnable exploit code or working
attack tooling.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import networkx as nx

from schema import AttackStep, Host, Scenario
from validator import HIGH_VALUE_ROLES, build_graph

DEFAULT_TECHNIQUES_PATH = "data/attack_techniques.json"

MIN_STEPS = 4
MAX_STEPS = 7
_HEAD_AND_TAIL = 3  # reconnaissance + initial-access, and impact
MAX_MIDDLE_STEPS = MAX_STEPS - _HEAD_AND_TAIL

MIDDLE_TACTIC_PRIORITY = [
    "credential-access", "discovery", "lateral-movement",
    "privilege-escalation", "defense-evasion", "collection",
    "persistence", "command-and-control", "execution",
]

INCIDENT_START = datetime(2026, 3, 10, 2, 0, 0)  # fixed fictional timestamp, not wall-clock


def load_attack_techniques(path: str | Path = DEFAULT_TECHNIQUES_PATH) -> list[dict]:
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def _host_services_plain(host: Host) -> set[str]:
    return {s.removeprefix("svc_") for s in host.services}


def _technique_applies(tech: dict, host: Host) -> bool:
    pre = tech["preconditions"]
    required_service = pre.get("required_service")
    if required_service and not (_host_services_plain(host) & set(required_service)):
        return False
    required_os = pre.get("required_os_family")
    if required_os and host.os_family != required_os:
        return False
    if pre.get("requires_weakness") and not host.weaknesses:
        return False
    if pre.get("requires_has_edr") and not host.has_edr:
        return False
    if pre.get("requires_domain_joined") and not host.is_domain_joined:
        return False
    return True


def _pick_technique(techniques: list[dict], tactic: str, host: Host, rng: random.Random, used_ids: set[str]) -> dict | None:
    fresh = [t for t in techniques if t["tactic"] == tactic and t["technique_id"] not in used_ids and _technique_applies(t, host)]
    if fresh:
        return fresh[rng.randrange(len(fresh))]
    any_match = [t for t in techniques if t["tactic"] == tactic and _technique_applies(t, host)]
    if any_match:
        return any_match[rng.randrange(len(any_match))]
    return None


def _fallback_technique(techniques: list[dict], rng: random.Random, used_ids: set[str]) -> dict:
    # Techniques with no preconditions (e.g. T1059) always apply, guaranteeing
    # every slot in the chain gets *something* even if no host-specific
    # technique fits.
    unconditional = [t for t in techniques if not t["preconditions"]]
    fresh = [t for t in unconditional if t["technique_id"] not in used_ids]
    pool = fresh or unconditional
    return pool[rng.randrange(len(pool))]


def _build_rationale(tech: dict, host: Host) -> str:
    pre = tech["preconditions"]
    clauses = []
    if pre.get("requires_weakness") and host.weaknesses:
        w = host.weaknesses[0]
        clauses.append(f"{host.hostname} runs an unpatched {w.affected_service} service vulnerable to {w.cve_id} ({w.severity})")
    if pre.get("required_service"):
        matched = _host_services_plain(host) & set(pre["required_service"])
        if matched:
            clauses.append(f"{host.hostname} exposes {'/'.join(sorted(matched))}")
    if pre.get("required_os_family"):
        clauses.append(f"{host.hostname} runs {host.os_family} ({host.os_version})")
    if pre.get("requires_has_edr") and host.has_edr:
        clauses.append(f"{host.hostname} has an EDR agent present to target")
    if pre.get("requires_domain_joined") and host.is_domain_joined:
        clauses.append(f"{host.hostname} is domain-joined")
    if not clauses:
        clauses.append(f"{host.hostname} ({host.ip_address}) was reachable from the previous step's foothold")
    return "; ".join(clauses)


def _make_step(order: int, tech: dict, source_host_id: str, target_host: Host) -> AttackStep:
    return AttackStep(
        order=order,
        tactic=tech["tactic"],
        technique_id=tech["technique_id"],
        technique_name=tech["name"],
        source_host=source_host_id,
        target_host=target_host.id,
        rationale=_build_rationale(tech, target_host),
        observables=list(tech["observables"]),
        missed_control=tech["missed_control"],
    )


def _pick_entry_and_target(scenario: Scenario) -> tuple[Host, Host]:
    dmz_hosts = [h for h in scenario.hosts if h.segment == "dmz"]
    non_dmz_high_value = [
        h for h in scenario.hosts
        if h.segment != "dmz" and (h.criticality == "critical" or h.role in HIGH_VALUE_ROLES)
    ]
    high_value = non_dmz_high_value or [
        h for h in scenario.hosts if h.criticality in {"high", "critical"} or h.role in HIGH_VALUE_ROLES
    ]
    if not dmz_hosts or not high_value:
        raise ValueError(
            "scenario has no internet-facing host or high-value asset - "
            "check scenario.validation_report['untrainable'] before calling build_attack_chain"
        )

    entry = next((h for h in dmz_hosts if h.weaknesses), dmz_hosts[0])
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    target = max(high_value, key=lambda h: order.get(h.criticality, 0))
    return entry, target


def _select_hop_indices(n_hops: int, budget: int) -> list[int]:
    """Evenly spaced 0-based hop indices to materialize as steps, when the
    path is longer than the step budget allows.
    """
    if n_hops <= budget:
        return list(range(n_hops))
    if budget <= 1:
        return [n_hops - 1]
    return sorted({round(i * (n_hops - 1) / (budget - 1)) for i in range(budget)})


def build_attack_chain(scenario: Scenario, techniques: list[dict], seed: int) -> list[AttackStep]:
    rng = random.Random(seed)
    graph = build_graph(scenario)
    entry, target = _pick_entry_and_target(scenario)
    hosts_by_id = {h.id: h for h in scenario.hosts}

    if entry.id != target.id and nx.has_path(graph, entry.id, target.id):
        path = nx.shortest_path(graph, entry.id, target.id)
    else:
        path = [entry.id]

    n_hops = len(path) - 1
    steps: list[AttackStep] = []
    used_ids: set[str] = set()
    order = 1

    for tactic in ("reconnaissance", "initial-access"):
        tech = _pick_technique(techniques, tactic, entry, rng, used_ids) or _fallback_technique(techniques, rng, used_ids)
        used_ids.add(tech["technique_id"])
        steps.append(_make_step(order, tech, "internet", entry))
        order += 1

    prev_host_id = entry.id
    if n_hops > 0:
        hop_indices = _select_hop_indices(n_hops, MAX_MIDDLE_STEPS)
        for hop_idx in hop_indices:
            dest_host = hosts_by_id[path[hop_idx + 1]]
            tech = None
            for tactic in MIDDLE_TACTIC_PRIORITY:
                tech = _pick_technique(techniques, tactic, dest_host, rng, used_ids)
                if tech:
                    break
            tech = tech or _fallback_technique(techniques, rng, used_ids)
            used_ids.add(tech["technique_id"])
            steps.append(_make_step(order, tech, prev_host_id, dest_host))
            order += 1
            prev_host_id = dest_host.id
    else:
        # entry is already the target; still need >=1 middle step before impact.
        tech = _pick_technique(techniques, "discovery", entry, rng, used_ids) or _fallback_technique(techniques, rng, used_ids)
        used_ids.add(tech["technique_id"])
        steps.append(_make_step(order, tech, prev_host_id, entry))
        order += 1

    final_host = hosts_by_id[prev_host_id]
    tech = _pick_technique(techniques, "impact", final_host, rng, used_ids) or _fallback_technique(techniques, rng, used_ids)
    steps.append(_make_step(order, tech, prev_host_id, final_host))

    assert MIN_STEPS <= len(steps) <= MAX_STEPS
    return steps


# ---------------------------------------------------------------------------
# Synthetic logs
# ---------------------------------------------------------------------------

BENIGN_LINE_TEMPLATES = [
    # (os_family or None for OS-agnostic, template)
    ("windows", "{ts} {host} Security-Auditing EventID=4624 - Successful logon (interactive) for {user}"),
    (None, '{ts} {ip} - - "GET /favicon.ico HTTP/1.1" 200 -'),
    (None, '{ts} firewall ACTION=ALLOW SRC={ip} DST={ip2} DPT=443 PROTO=TCP MSG="routine outbound HTTPS"'),
    ("windows", "{ts} {host} Sysmon EventID=1 Image=explorer.exe - routine process start"),
    ("linux", "{ts} {host} sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} - scheduled backup job"),
    ("windows", "{ts} {host} Print Spooler - job completed successfully"),
    ("windows", "{ts} {host} Windows Update - scan completed, no updates available"),
    ("linux", "{ts} {host} systemd[1]: Started Daily apt download activities."),
    (None, '{ts} {ip} - - "GET /api/v1/health HTTP/1.1" 200 -'),
]


def _fake_ts(minute_offset: int) -> str:
    return (INCIDENT_START + timedelta(minutes=minute_offset)).strftime("%Y-%m-%d %H:%M:%S")


def _external_ip(rng: random.Random) -> str:
    return f"203.0.113.{rng.randint(2, 254)}"  # RFC 5737 TEST-NET-3: never a real routable address


def _internal_noise_ip(rng: random.Random) -> str:
    return f"198.51.100.{rng.randint(2, 254)}"  # RFC 5737 TEST-NET-2


def render_log_line(tech: dict, host: Host, ts: str, rng: random.Random) -> str:
    fmt = tech["log_format"]
    desc = tech["observables"][0]
    ext_ip = _external_ip(rng)
    if fmt == "firewall":
        port = rng.choice([22, 80, 443, 3389, 445])
        return f'{ts} firewall ACTION=ALLOW SRC={ext_ip} DST={host.ip_address} DPT={port} PROTO=TCP MSG="{desc}"'
    if fmt == "web_access":
        path = rng.choice(["/", "/login", "/api/v1/status", "/upload", "/admin"])
        status = rng.choice([200, 302, 500])
        return f'{ts} {ext_ip} - - "GET {path} HTTP/1.1" {status} - "{desc}"'
    if fmt == "auth":
        user = rng.choice(["admin", "svc_backup", "j.doe", "administrator"])
        if host.os_family == "windows":
            # RemoteInteractive (RDP) logon: success=4624, failure=4625
            success = rng.random() < 0.5
            event_id = 4624 if success else 4625
            return f"{ts} {host.hostname} Security-Auditing EventID={event_id} LogonType=10 Account={user} SourceIP={ext_ip} - {desc}"
        result = rng.choice(["Accepted password", "Failed password"])
        port = rng.randint(1024, 65535)
        return f"{ts} {host.hostname} sshd[{rng.randint(1000, 9999)}]: {result} for {user} from {ext_ip} port {port} - {desc}"
    if fmt == "sysmon":
        proc = rng.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "svchost.exe", "python.exe"])
        event_id = rng.choice([1, 10, 11, 13])
        return f"{ts} {host.hostname} Sysmon EventID={event_id} Image={proc} - {desc}"
    if fmt == "windows_event":
        event_id = rng.choice([4624, 4625, 4720, 4769, 7036, 1102])
        return f"{ts} {host.hostname} Security-Auditing EventID={event_id} - {desc}"
    return f"{ts} {host.hostname} {desc}"


def generate_noise_lines(hosts: list[Host], count: int, rng: random.Random) -> list[str]:
    lines = []
    for _ in range(count):
        host = rng.choice(hosts)
        matching = [tpl for os_family, tpl in BENIGN_LINE_TEMPLATES if os_family in (None, host.os_family)]
        template = rng.choice(matching)
        ts = _fake_ts(rng.randint(0, 180))
        lines.append(template.format(
            ts=ts, host=host.hostname, ip=host.ip_address, ip2=_internal_noise_ip(rng),
            user=rng.choice(["j.doe", "a.smith", "svc_backup", "m.jones"]),
            pid=rng.randint(1000, 9999), port=rng.randint(1024, 65535),
        ))
    return lines


def generate_logs(scenario: Scenario, attack_chain: list[AttackStep], techniques: list[dict], seed: int) -> list[str]:
    rng = random.Random(seed)
    techniques_by_id = {t["technique_id"]: t for t in techniques}
    hosts_by_id = {h.id: h for h in scenario.hosts}

    signal_lines = []
    for i, step in enumerate(attack_chain):
        tech = techniques_by_id[step.technique_id]
        host = hosts_by_id[step.target_host]
        ts = _fake_ts(i * 7 + rng.randint(0, 3))
        signal_lines.append(render_log_line(tech, host, ts, rng))

    noise_count = max(15, len(signal_lines) * 4)
    noise_lines = generate_noise_lines(scenario.hosts, noise_count, rng)

    all_lines = signal_lines + noise_lines
    rng.shuffle(all_lines)  # a trainee has to hunt, not just read top-to-bottom
    return all_lines
