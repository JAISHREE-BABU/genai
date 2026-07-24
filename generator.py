"""CTGAN-based network generator - the novelty engine behind CyberForge.

hosts.csv (corpus.py) is a two-level dataset: many hosts belong to one org,
and org-level columns (sector, size_profile) are constant within an org.
CTGAN samples rows independently, so it cannot reconstruct "this row belongs
to the same fictional company as that row" on its own.

The split this module makes: org identity (name, sector, host count) is
chosen procedurally, the same way corpus.py chose it for the seed data.
`security_maturity` is kept as a genuine per-host training column, because
it is what drives the interesting correlations (patch discipline, EDR
coverage) that make one generated network look coherently "well-run" or
"neglected" - not just a bag of independently unlikely hosts.

Getting a coherent org means pinning security_maturity to one value across
all of an org's sampled hosts. CTGAN's own `condition_column`/
`condition_value` sampling API is built for exactly this, but measuring it
against the trained model here showed it doesn't reliably work: conditioning
on security_maturity='low' vs 'high' barely moved mean patch_age_days, and
conditioning on segment='dmz' returned *fewer* dmz rows than sampling with
no condition at all. CTGAN's own docs describe conditioning as a soft bias
("increase the probability"), not a hard filter, and apparently it hasn't
converged well enough here to trust for anything load-bearing.

So sampling is done by rejection instead: draw a large *unconditioned* pool
from the model, then filter/select in plain pandas for the maturity we want
and for the two categories the topology and validator hard-depend on (at
least one dmz-segment host, at least one domain_controller). This is slower
per call than a single conditioned sample would be if conditioning worked,
but it is simple to reason about and its correctness doesn't depend on how
well the GAN's internal conditioning mechanism has converged. Role, segment,
OS, services, patch age, criticality, domain-joined, and EDR are still
genuinely GAN output, discovered jointly per row - only the *selection* of
which sampled rows go into a given org is handled outside the model.

Network topology is not sampled - CTGAN has no notion of edges. Given the
selected hosts, `assemble_topology()` wires them deterministically following
the standard enterprise pattern (internet-facing DMZ -> internal -> data
tier, plus an isolated management tier), the same wiring corpus.py's seed
orgs get for evaluate.py's realism comparison. CVEs are attached
afterwards by checking each host's service/OS/version/patch-age against
data/cve_catalog.csv - the GAN never sees CVE data directly.
"""

from __future__ import annotations

import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import networkx as nx
import pandas as pd
from ctgan import CTGAN

from corpus import MATURITY_LEVELS, SECTORS, SERVICE_FLAGS, SIZE_PROFILES
from schema import Host, Organisation, Scenario, Weakness
from validator import load_cve_catalog, validate_and_repair

DEFAULT_HOSTS_CSV = "data/hosts.csv"
DEFAULT_MODEL_PATH = "models/ctgan_model.pkl"

# security_maturity is the one org-level column kept in training data: it is
# the row-level driver of the patch/EDR correlations corpus.py built in.
#
# os_family and os_version are trained as one atomic "os_combo" column
# (corpus.os_combo(), e.g. "windows|Windows 10") rather than two separate
# columns. CTGAN samples columns semi-independently, and training them
# separately let it recombine e.g. os_family='linux' with
# os_version='Windows Server 2019' - measured as the single largest source
# of validator repairs before this change.
TRAINING_COLUMNS = [
    "security_maturity", "role", "segment", "os_combo",
    "patch_age_days", "criticality", "is_domain_joined", "has_edr",
    *SERVICE_FLAGS,
]
DISCRETE_COLUMNS = [c for c in TRAINING_COLUMNS if c != "patch_age_days"]

DIFFICULTY_BY_MATURITY = {"low": "easy", "medium": "medium", "high": "hard"}


def load_training_frame(csv_path: str | Path = DEFAULT_HOSTS_CSV) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    return df[TRAINING_COLUMNS]


def train(csv_path: str | Path = DEFAULT_HOSTS_CSV, epochs: int = 300, seed: int = 42) -> CTGAN:
    df = load_training_frame(csv_path)
    model = CTGAN(epochs=epochs)
    model.set_random_state(seed)
    model.fit(df, discrete_columns=DISCRETE_COLUMNS)
    return model


def save_model(model: CTGAN, path: str | Path = DEFAULT_MODEL_PATH) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    model.save(str(path))


def load_model(path: str | Path = DEFAULT_MODEL_PATH) -> CTGAN:
    return CTGAN.load(str(path))


MAX_POOL_DOUBLINGS = 5


def _sample_pool(model: CTGAN, n: int, seed: int) -> pd.DataFrame:
    model.set_random_state(seed)
    return model.sample(n)


def _ensure_category_present(
    selected: pd.DataFrame, pool: pd.DataFrame, column: str, value: str, rng: random.Random
) -> pd.DataFrame:
    """If `selected` has no row with column==value, pull one in from the
    wider pool (which may include other security_maturity values - a rare,
    accepted tradeoff, documented above). Swaps out a row that isn't itself
    a dmz host or a domain_controller, so a second call for the other
    category can't undo the first call's fix.
    """
    if (selected[column] == value).any():
        return selected

    candidates = pool[pool[column] == value]
    if candidates.empty:
        return selected  # not present anywhere sampled either; validator will flag as untrainable

    replacement = candidates.iloc[[rng.randrange(len(candidates))]]
    removable = selected[(selected["segment"] != "dmz") & (selected["role"] != "domain_controller")]
    if removable.empty:
        return pd.concat([selected, replacement], ignore_index=True)

    drop_label = removable.index[rng.randrange(len(removable))]
    selected = selected.drop(index=drop_label)
    return pd.concat([selected, replacement], ignore_index=True).reset_index(drop=True)


def sample_org_hosts(model: CTGAN, host_count: int, security_maturity: str, seed: int) -> pd.DataFrame:
    """Rejection-sample host_count rows with the requested security_maturity
    from an unconditioned pool, then guarantee coverage of the two
    categories the topology and validator hard-depend on: at least one
    internet-facing (dmz) host, and at least one domain_controller. Without
    that guarantee, a network with zero dmz hosts is unconditionally
    'untrainable' (validator.rule_non_trivial_path_to_high_value_asset)
    purely by the chance a rare category didn't appear in one random batch -
    a real but avoidable failure mode distinct from the GAN producing an
    incoherent *combination* of columns, which the validator is what should
    be measuring.
    """
    rng = random.Random(seed)
    pool_size = max(500, host_count * 20)
    pool = _sample_pool(model, pool_size, seed)
    matching = pool[pool["security_maturity"] == security_maturity]

    doublings = 0
    while len(matching) < host_count and doublings < MAX_POOL_DOUBLINGS:
        doublings += 1
        pool_size *= 2
        pool = _sample_pool(model, pool_size, seed + doublings)
        matching = pool[pool["security_maturity"] == security_maturity]

    if len(matching) >= host_count:
        indices = rng.sample(range(len(matching)), host_count)
        selected = matching.iloc[indices].reset_index(drop=True)
    else:
        # This security_maturity value is simply underrepresented even after
        # oversampling. Take everything that matched and pad with rows that
        # don't, rather than fail generation outright.
        remainder = pool.drop(matching.index)
        pad_n = min(host_count - len(matching), len(remainder))
        pad_indices = rng.sample(range(len(remainder)), pad_n)
        selected = pd.concat([matching, remainder.iloc[pad_indices]], ignore_index=True)

    selected = _ensure_category_present(selected, pool, "segment", "dmz", rng)
    selected = _ensure_category_present(selected, pool, "role", "domain_controller", rng)

    return selected.reset_index(drop=True)


def rows_to_hosts(df: pd.DataFrame, org_name: str) -> list[Host]:
    hosts = []
    for i, row in df.iterrows():
        os_family, os_version = row["os_combo"].split("|", 1)
        services = [flag for flag in SERVICE_FLAGS if int(row[flag]) == 1]
        if not services:
            services = ["svc_ssh"] if os_family == "linux" else ["svc_rdp"]
        hosts.append(Host(
            id=f"{org_name}-h{i:03d}",
            hostname=f"{org_name}-{row['role']}-{i:03d}".replace("_", "-"),
            role=row["role"],
            segment=row["segment"],
            os_family=os_family,
            os_version=os_version,
            services=services,
            patch_age_days=max(0, int(round(row["patch_age_days"]))),
            criticality=row["criticality"],
            is_domain_joined=bool(int(row["is_domain_joined"])),
            has_edr=bool(int(row["has_edr"])),
        ))
    return hosts


def attach_weaknesses(hosts: list[Host], cve_catalog: dict[str, dict]) -> None:
    """Mutates each host's weaknesses list with every catalog CVE whose
    service/OS-family/OS-version/patch-age preconditions the host satisfies.
    No cap on matches per host: a severely neglected host stacking multiple
    real weaknesses for the same exposed service is realistic, not a bug.
    """
    for host in hosts:
        plain_services = {s.removeprefix("svc_") for s in host.services}
        matches = []
        for cve_id, entry in cve_catalog.items():
            if (
                entry["affected_service"] in plain_services
                and entry["affected_os_family"] == host.os_family
                and host.os_version in entry["affected_os_versions"]
                and host.patch_age_days >= entry["min_patch_age_days"]
            ):
                matches.append(Weakness(
                    cve_id=cve_id,
                    cwe_id=entry["cwe_id"],
                    description=entry["description"],
                    severity=entry["severity"],
                    affected_service=entry["affected_service"],
                ))
        host.weaknesses = matches


SEGMENT_CHAIN = ["dmz", "internal", "data", "management", "guest"]

# Third octet per segment, so a glance at an IP places it on the tier chain -
# useful in the host inventory and essential for firewall/web-access log
# lines to read as a coherent single network rather than random addresses.
SEGMENT_SUBNET_OCTET = {"dmz": 10, "internal": 20, "data": 30, "management": 40, "guest": 50}


def assign_ip_addresses(hosts: list[Host]) -> None:
    per_segment_counter: dict[str, int] = {}
    for host in hosts:
        octet = SEGMENT_SUBNET_OCTET.get(host.segment, 20)
        n = per_segment_counter.get(host.segment, 0) + 1
        per_segment_counter[host.segment] = n
        host.ip_address = f"10.0.{octet}.{n}"


def _segment_hub(hosts: list[Host]) -> Host:
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    return max(hosts, key=lambda h: order.get(h.criticality, 0))


def assemble_topology(hosts: list[Host]) -> list[tuple[str, str]]:
    """Hub-and-spoke-of-hubs: each segment is a star around its
    highest-criticality host, and every segment's hub connects to the
    backbone segment's hub (internal, if present). This is deterministic
    from the host attributes alone, guarantees a single connected
    component by construction, and is applied identically to seed corpus
    orgs and GAN-sampled orgs so evaluate.py compares like with like.

    The backbone hub is typically also the network's highest-criticality
    asset (a domain controller), which is exactly what an attacker is
    trying to reach - so connecting dmz's hub straight to it would make
    every generated scenario a trivial 1-hop path, which is precisely what
    validator.rule_non_trivial_path_to_high_value_asset exists to reroute.
    Rather than build a trivial topology and rely on the validator to fix
    it on every single scenario, dmz is routed through a second backbone
    host first (when the backbone segment has one to offer), so the
    dmz -> high-value-asset path already requires a pivot by construction.
    """
    by_segment: dict[str, list[Host]] = {}
    for host in hosts:
        by_segment.setdefault(host.segment, []).append(host)

    edges: list[tuple[str, str]] = []
    hubs: dict[str, Host] = {}
    for segment, segment_hosts in by_segment.items():
        hub = _segment_hub(segment_hosts)
        hubs[segment] = hub
        for host in segment_hosts:
            if host.id != hub.id:
                edges.append((hub.id, host.id))

    if "internal" in hubs:
        backbone = "internal"
    else:
        non_dmz = {s: hs for s, hs in by_segment.items() if s != "dmz"}
        backbone = max(non_dmz, key=lambda s: len(non_dmz[s])) if non_dmz else next(iter(by_segment))

    backbone_hub = hubs[backbone]
    backbone_others = [h for h in by_segment[backbone] if h.id != backbone_hub.id]
    for segment, hub in hubs.items():
        if segment == backbone:
            continue
        if segment == "dmz" and backbone_others:
            pivot = backbone_others[0]
            edges.append((hub.id, pivot.id))
            edges.append((pivot.id, backbone_hub.id))
        else:
            edges.append((backbone_hub.id, hub.id))

    return edges


def generate_scenario(
    model: CTGAN,
    cve_catalog: dict[str, dict],
    seed: int,
    org_index: int = 0,
    on_phase: Callable[[str], None] | None = None,
) -> Scenario:
    """on_phase, if given, is called with a short human-readable phase name
    before each stage - app.py's background job hooks this to drive the
    "Sampling hosts" / "Validating topology" progress messages a trainee
    sees while a scenario is generating.
    """
    def phase(message: str) -> None:
        if on_phase:
            on_phase(message)

    rng = random.Random(seed)
    sector = rng.choice(SECTORS)
    security_maturity = rng.choices(MATURITY_LEVELS, weights=[0.4, 0.4, 0.2], k=1)[0]
    size_profile = rng.choices(list(SIZE_PROFILES), weights=[w for w, _ in SIZE_PROFILES.values()], k=1)[0]
    lo, hi = SIZE_PROFILES[size_profile][1]
    host_count = rng.randint(lo, hi)

    org_name = f"gen-{seed:06d}-{org_index:03d}"
    org = Organisation(name=org_name, sector=sector, size_profile=size_profile, security_maturity=security_maturity)

    phase("Sampling hosts")
    df = sample_org_hosts(model, host_count, security_maturity, seed)
    hosts = rows_to_hosts(df, org_name)
    attach_weaknesses(hosts, cve_catalog)

    phase("Assembling network topology")
    edges = assemble_topology(hosts)

    scenario = Scenario(
        id=f"scn-{org_name}",
        seed=seed,
        created_at=datetime.now(timezone.utc).isoformat(),
        difficulty=DIFFICULTY_BY_MATURITY[security_maturity],
        organisation=org,
        hosts=hosts,
        edges=edges,
    )

    phase("Validating topology")
    validate_and_repair(scenario, cve_catalog)
    assign_ip_addresses(scenario.hosts)  # after repair, so segment reassignments are reflected
    return scenario


def main() -> None:
    model_path = Path(DEFAULT_MODEL_PATH)
    if model_path.exists():
        print(f"Loading cached model from {model_path}")
        model = load_model(model_path)
    else:
        print("Training CTGAN (this takes a few minutes)...")
        model = train()
        save_model(model, model_path)
        print(f"Saved trained model to {model_path}")

    cve_catalog = load_cve_catalog()
    scenarios = [generate_scenario(model, cve_catalog, seed=1000 + i) for i in range(20)]

    clean = sum(1 for s in scenarios if s.validation_report["needed_no_repair"])
    untrainable = sum(1 for s in scenarios if s.validation_report["untrainable"])
    total_repairs = sum(s.validation_report["total_repairs"] for s in scenarios)
    print(f"Generated {len(scenarios)} scenarios")
    print(f"Repair rate (needed zero repairs): {clean}/{len(scenarios)} = {clean / len(scenarios):.0%}")
    print(f"Untrainable (no viable attack path): {untrainable}/{len(scenarios)}")
    print(f"Average repairs per scenario: {total_repairs / len(scenarios):.1f}")


if __name__ == "__main__":
    main()
