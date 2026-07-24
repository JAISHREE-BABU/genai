"""Evaluation harness for CyberForge - the marks-earning module.

Answers four questions about the generator, each backed by a chart in
evaluation/:

  - Realism: do generated networks look statistically like the seed
    reference networks corpus.py built (degree distribution, clustering
    coefficient, segment size ratios, path length)?
  - Diversity: across a batch of generated scenarios, are they actually
    different from each other, or is the GAN mode-collapsing onto a
    handful of org profiles?
  - Validity: what fraction of generated scenarios need zero validator
    repairs, and which rules fire most often?
  - Human rating: a CLI to collect an expert's 1-5 scores against a fixed
    rubric for a specific generated scenario, appended to a CSV.

Charts follow the app's own instrumentation-panel palette (achromatic
slate, colour reserved for meaning) rather than default matplotlib
styling: two-series comparisons (generated vs seed) are encoded by
lightness (bright vs dim), never by an unrelated hue, and the one place
colour would normally go - a sequential heatmap - uses a slate ramp
instead of introducing a hue that doesn't already mean something
elsewhere in the app.

Run as a script:
    python evaluate.py run [--n 100] [--seed 42]
    python evaluate.py rate <scenario_id>
    python evaluate.py rate-summary
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# IBM Plex Sans is loaded via CDN in the web app and isn't installed as a
# local font for matplotlib to find; it falls back to the next family in
# the list below. Quiet the resulting per-figure "findfont" warning.
logging.getLogger("matplotlib.font_manager").setLevel(logging.ERROR)
import networkx as nx
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

from corpus import CRITICALITY_LEVELS, ROLES, SEGMENTS, SERVICE_FLAGS, generate_corpus
from generator import assemble_topology, generate_scenario, load_model
from schema import Scenario
from validator import build_graph, load_cve_catalog, validate_and_repair

EVAL_DIR = Path("evaluation")
SCENARIOS_DIR = Path("scenarios")

# Instrumentation-panel palette (static/css/app.css) - see module docstring
# for why these charts stay achromatic rather than adopting a generic
# categorical palette.
GROUND = "#161A1D"
PANEL = "#1E2428"
LINE = "#2E363C"
TEXT = "#E4E9EC"
TEXT_DIM = "#8896A0"

matplotlib.rcParams.update({
    "font.family": ["IBM Plex Sans", "DejaVu Sans", "sans-serif"],
    "text.color": TEXT,
    "axes.edgecolor": LINE,
    "axes.labelcolor": TEXT_DIM,
    "xtick.color": TEXT_DIM,
    "ytick.color": TEXT_DIM,
    "figure.facecolor": GROUND,
    "axes.facecolor": PANEL,
    "savefig.facecolor": GROUND,
    "axes.grid": True,
    "grid.color": LINE,
    "grid.linewidth": 0.6,
    "grid.alpha": 0.6,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

SLATE_SEQUENTIAL = LinearSegmentedColormap.from_list("slate_sequential", [PANEL, TEXT_DIM, TEXT])

FEATURE_KEYS = (
    [f"role:{r}" for r in ROLES]
    + [f"segment:{s}" for s in SEGMENTS]
    + [f"os:{f}" for f in ("windows", "linux")]
    + [f"crit:{c}" for c in CRITICALITY_LEVELS]
    + [f"svc:{f}" for f in SERVICE_FLAGS]
)


# ---------------------------------------------------------------------------
# Realism
# ---------------------------------------------------------------------------

def _wrap_seed_scenario(org, hosts, cve_catalog: dict) -> Scenario:
    """Seed orgs go through the same validate_and_repair pass generated
    scenarios do, so the comparison is repaired-topology vs repaired-topology,
    not repaired vs raw.
    """
    scenario = Scenario(
        id=f"seed-{org.name}", seed=0, created_at=datetime.now(timezone.utc).isoformat(),
        difficulty="n/a", organisation=org, hosts=hosts, edges=assemble_topology(hosts),
    )
    validate_and_repair(scenario, cve_catalog)
    return scenario


def graph_metrics(scenario: Scenario) -> dict:
    graph = build_graph(scenario)
    degrees = [d for _, d in graph.degree()]

    if graph.number_of_nodes() > 1 and nx.is_connected(graph):
        avg_path_length = nx.average_shortest_path_length(graph)
    elif graph.number_of_nodes() > 1:
        largest = max(nx.connected_components(graph), key=len)
        subgraph = graph.subgraph(largest)
        avg_path_length = nx.average_shortest_path_length(subgraph) if len(largest) > 1 else 0.0
    else:
        avg_path_length = 0.0

    segment_counts = Counter(h.segment for h in scenario.hosts)
    total = len(scenario.hosts) or 1

    return {
        "degrees": degrees,
        "clustering": nx.average_clustering(graph) if graph.number_of_nodes() > 0 else 0.0,
        "avg_path_length": avg_path_length,
        "segment_ratios": {seg: count / total for seg, count in segment_counts.items()},
    }


def aggregate_metrics(scenarios: list[Scenario]) -> dict:
    all_degrees: list[int] = []
    clusterings: list[float] = []
    path_lengths: list[float] = []
    segment_ratios: dict[str, list[float]] = defaultdict(list)

    for scenario in scenarios:
        m = graph_metrics(scenario)
        all_degrees.extend(m["degrees"])
        clusterings.append(m["clustering"])
        path_lengths.append(m["avg_path_length"])
        for seg in SEGMENTS:
            segment_ratios[seg].append(m["segment_ratios"].get(seg, 0.0))

    return {
        "degrees": all_degrees,
        "clusterings": clusterings,
        "path_lengths": path_lengths,
        "segment_ratios": segment_ratios,
    }


def plot_degree_distribution(generated: list[int], seed: list[int], out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(7, 4.5))
    top = max([*generated, *seed, 1])
    bins = range(0, top + 2)
    ax.hist(seed, bins=bins, density=True, histtype="step", linewidth=2,
            linestyle="--", color=TEXT_DIM, label="Seed reference networks")
    ax.hist(generated, bins=bins, density=True, histtype="step", linewidth=2,
            color=TEXT, label="Generated networks")
    ax.set_xlabel("Node degree")
    ax.set_ylabel("Density")
    ax.set_title("Degree distribution: generated vs seed reference networks", loc="left", fontsize=12, color=TEXT)
    ax.legend(frameon=False, labelcolor=TEXT)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_distribution_comparison(generated: list[float], seed: list[float], title: str, ylabel: str, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5, 4.5))
    bp = ax.boxplot([seed, generated], tick_labels=["Seed", "Generated"], patch_artist=True, widths=0.5)
    for patch, edge in zip(bp["boxes"], [TEXT_DIM, TEXT]):
        patch.set_facecolor(PANEL)
        patch.set_edgecolor(edge)
        patch.set_linewidth(2)
    for element in ("whiskers", "caps", "medians"):
        for line in bp[element]:
            line.set_color(TEXT_DIM)
    ax.set_ylabel(ylabel)
    ax.set_title(title, loc="left", fontsize=12, color=TEXT)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_segment_ratios(generated: dict[str, list[float]], seed: dict[str, list[float]], out_path: Path) -> None:
    segments = SEGMENTS
    gen_means = [float(np.mean(generated.get(s, [0.0]))) for s in segments]
    seed_means = [float(np.mean(seed.get(s, [0.0]))) for s in segments]

    x = np.arange(len(segments))
    width = 0.35
    fig, ax = plt.subplots(figsize=(7, 4.5))
    ax.bar(x - width / 2, seed_means, width, color=TEXT_DIM, label="Seed reference networks")
    ax.bar(x + width / 2, gen_means, width, color=TEXT, label="Generated networks")
    ax.set_xticks(x)
    ax.set_xticklabels(segments)
    ax.set_ylabel("Share of hosts")
    ax.set_title("Segment size ratios: generated vs seed reference networks", loc="left", fontsize=12, color=TEXT)
    ax.legend(frameon=False, labelcolor=TEXT)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Diversity
# ---------------------------------------------------------------------------

def scenario_profile_vector(scenario: Scenario) -> np.ndarray:
    """A host-count-independent fingerprint of an org: the fraction of its
    hosts in each role/segment/os-family/criticality/service category. Two
    scenarios with identical profiles have the same "shape" even if one has
    12 hosts and the other has 40 - which is exactly what a mode-collapsed
    generator would produce.
    """
    hosts = scenario.hosts
    n = len(hosts) or 1
    role_counts = Counter(h.role for h in hosts)
    segment_counts = Counter(h.segment for h in hosts)
    os_counts = Counter(h.os_family for h in hosts)
    crit_counts = Counter(h.criticality for h in hosts)

    profile = {}
    for role in ROLES:
        profile[f"role:{role}"] = role_counts.get(role, 0) / n
    for seg in SEGMENTS:
        profile[f"segment:{seg}"] = segment_counts.get(seg, 0) / n
    for fam in ("windows", "linux"):
        profile[f"os:{fam}"] = os_counts.get(fam, 0) / n
    for crit in CRITICALITY_LEVELS:
        profile[f"crit:{crit}"] = crit_counts.get(crit, 0) / n
    for flag in SERVICE_FLAGS:
        profile[f"svc:{flag}"] = sum(1 for h in hosts if flag in h.services) / n

    return np.array([profile[k] for k in FEATURE_KEYS])


def cosine_similarity_matrix(vectors: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(vectors, axis=1, keepdims=True)
    norms[norms == 0] = 1e-9
    normalized = vectors / norms
    return normalized @ normalized.T


def diversity_report(scenarios: list[Scenario], near_identical_threshold: float = 0.98) -> dict:
    vectors = np.array([scenario_profile_vector(s) for s in scenarios])
    sim = cosine_similarity_matrix(vectors)
    n = sim.shape[0]
    pairwise = sim[np.triu_indices(n, k=1)]

    near_identical_fraction = float(np.mean(pairwise >= near_identical_threshold)) if pairwise.size else 0.0
    return {
        "similarity_matrix": sim,
        "mean_similarity": float(np.mean(pairwise)) if pairwise.size else 0.0,
        "median_similarity": float(np.median(pairwise)) if pairwise.size else 0.0,
        "max_similarity": float(np.max(pairwise)) if pairwise.size else 0.0,
        "near_identical_fraction": near_identical_fraction,
        # >10% of all pairs looking near-identical is well beyond what
        # natural overlap in a ~40-feature categorical profile explains.
        "mode_collapse_suspected": near_identical_fraction > 0.10,
    }


def plot_similarity_heatmap(sim_matrix: np.ndarray, out_path: Path) -> None:
    # Off-diagonal similarity is usually clustered well above 0 (shared
    # categorical features give every pair some baseline cosine similarity),
    # so anchoring the ramp at 0 wastes most of it on a range that never
    # occurs and compresses the variation that actually distinguishes
    # scenarios into a sliver of the colour range. Anchor to the real
    # off-diagonal floor instead so structure - including a mode-collapse
    # cluster - is actually visible.
    n = sim_matrix.shape[0]
    off_diagonal = sim_matrix[~np.eye(n, dtype=bool)] if n > 1 else sim_matrix
    vmin = float(off_diagonal.min()) if off_diagonal.size else 0.0

    fig, ax = plt.subplots(figsize=(6, 5.5))
    im = ax.imshow(sim_matrix, cmap=SLATE_SEQUENTIAL, vmin=vmin, vmax=1)
    ax.set_title("Pairwise scenario similarity (host-attribute profile, cosine)", loc="left", fontsize=11, color=TEXT)
    ax.set_xlabel("Scenario index")
    ax.set_ylabel("Scenario index")
    cbar = fig.colorbar(im, ax=ax)
    cbar.ax.yaxis.set_tick_params(color=TEXT_DIM)
    plt.setp(cbar.ax.get_yticklabels(), color=TEXT_DIM)
    cbar.outline.set_edgecolor(LINE)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Validity
# ---------------------------------------------------------------------------

def validity_report(scenarios: list[Scenario]) -> dict:
    n = len(scenarios) or 1
    clean = sum(1 for s in scenarios if s.validation_report["needed_no_repair"])
    untrainable = sum(1 for s in scenarios if s.validation_report["untrainable"])
    total_repairs = sum(s.validation_report["total_repairs"] for s in scenarios)

    rule_counts: Counter = Counter()
    for scenario in scenarios:
        for rule_result in scenario.validation_report["rule_results"]:
            if rule_result["repairs"]:
                rule_counts[rule_result["rule"]] += len(rule_result["repairs"])

    return {
        "n": len(scenarios),
        "clean_rate": clean / n,
        "untrainable_rate": untrainable / n,
        "avg_repairs_per_scenario": total_repairs / n,
        "rule_counts": rule_counts,
    }


def plot_repair_rate_by_rule(rule_counts: Counter, out_path: Path) -> None:
    items = rule_counts.most_common()
    if not items:
        return
    labels = [name.replace("_", " ") for name, _ in items]
    values = [count for _, count in items]
    colors = [TEXT] + [TEXT_DIM] * (len(items) - 1)  # emphasis: only the top offender stands out

    fig, ax = plt.subplots(figsize=(7, max(3, 0.4 * len(items))))
    y_pos = range(len(items))
    ax.barh(y_pos, values, color=colors, height=0.6)
    ax.set_yticks(list(y_pos))
    ax.set_yticklabels(labels)
    ax.invert_yaxis()
    ax.set_xlabel("Repairs across generated scenarios")
    ax.set_title("Validator repairs by rule", loc="left", fontsize=12, color=TEXT)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Human rating CLI
# ---------------------------------------------------------------------------

RUBRIC = [
    ("network_plausibility", "Does this network look like something a real small/mid organisation would run?"),
    ("attack_chain_coherence", "Does each step follow logically from the previous host's actual configuration?"),
    ("narrative_quality", "Is the incident report clear, accurate, and free of invented facts?"),
    ("training_value", "Would working through this scenario teach a trainee something real?"),
]

RATINGS_CSV = EVAL_DIR / "human_ratings.csv"


def _load_scenario_dict(scenario_id: str) -> dict | None:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def rate_scenario_cli(scenario_id: str) -> None:
    data = _load_scenario_dict(scenario_id)
    if data is None:
        print(f"No scenario found with id {scenario_id!r} in {SCENARIOS_DIR}/")
        return

    org = data["organisation"]
    print(f"\n{org['name']} - {org['sector']}, {data['difficulty']} difficulty, {len(data['hosts'])} hosts")
    chain = data.get("attack_chain") or []
    print(f"Attack chain: {len(chain)} steps")
    for step in chain:
        print(f"  {step['order']}. [{step['tactic']}] {step['technique_name']} -> {step['target_host']}")
    print("\nIncident report excerpt:")
    print((data.get("narrative") or "(none)")[:400])
    print()

    scores = {}
    for key, question in RUBRIC:
        while True:
            raw = input(f"{question} (1-5): ").strip()
            if raw.isdigit() and 1 <= int(raw) <= 5:
                scores[key] = int(raw)
                break
            print("Enter a number from 1 to 5.")
    comment = input("Optional comment: ").strip()

    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    is_new = not RATINGS_CSV.exists()
    with RATINGS_CSV.open("a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if is_new:
            writer.writerow(["scenario_id", *[key for key, _ in RUBRIC], "comment"])
        writer.writerow([scenario_id, *[scores[key] for key, _ in RUBRIC], comment])
    print(f"Saved rating to {RATINGS_CSV}")


def summarize_ratings() -> None:
    if not RATINGS_CSV.exists():
        print("No ratings collected yet.")
        return
    with RATINGS_CSV.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        print("No ratings collected yet.")
        return

    print(f"{len(rows)} rating(s) collected\n")
    for key, _ in RUBRIC:
        values = [int(r[key]) for r in rows]
        print(f"{key}: mean {sum(values) / len(values):.2f} (n={len(values)})")


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def run_full_evaluation(n_orgs: int = 100, seed: int = 42) -> dict:
    print("Loading CTGAN model and CVE catalogue...")
    model = load_model()
    cve_catalog = load_cve_catalog()

    print(f"Building {n_orgs} seed reference topologies...")
    seed_corpus = generate_corpus(n_orgs=n_orgs, seed=seed)
    seed_scenarios = [_wrap_seed_scenario(org, hosts, cve_catalog) for org, hosts in seed_corpus]

    print(f"Generating {n_orgs} scenarios from the trained model...")
    generated_scenarios = [generate_scenario(model, cve_catalog, seed=900_000 + i) for i in range(n_orgs)]
    trainable_generated = [s for s in generated_scenarios if not s.validation_report["untrainable"]]

    EVAL_DIR.mkdir(parents=True, exist_ok=True)

    print("Computing realism metrics...")
    seed_agg = aggregate_metrics(seed_scenarios)
    gen_agg = aggregate_metrics(trainable_generated)
    plot_degree_distribution(gen_agg["degrees"], seed_agg["degrees"], EVAL_DIR / "realism_degree_distribution.png")
    plot_distribution_comparison(
        gen_agg["clusterings"], seed_agg["clusterings"],
        "Clustering coefficient: generated vs seed", "Average clustering coefficient",
        EVAL_DIR / "realism_clustering_coefficient.png",
    )
    plot_distribution_comparison(
        gen_agg["path_lengths"], seed_agg["path_lengths"],
        "Average shortest path length: generated vs seed", "Hops",
        EVAL_DIR / "realism_path_length.png",
    )
    plot_segment_ratios(gen_agg["segment_ratios"], seed_agg["segment_ratios"], EVAL_DIR / "realism_segment_ratios.png")

    print("Computing diversity metrics...")
    diversity = diversity_report(generated_scenarios)
    plot_similarity_heatmap(diversity["similarity_matrix"], EVAL_DIR / "diversity_similarity_heatmap.png")

    print("Computing validity metrics...")
    validity = validity_report(generated_scenarios)
    plot_repair_rate_by_rule(validity["rule_counts"], EVAL_DIR / "validity_repair_rate_by_rule.png")

    print("\n=== Summary ===")
    print(f"Generated scenarios: {validity['n']} (untrainable: {validity['untrainable_rate']:.0%})")
    print(f"Repair rate (needed zero repairs): {validity['clean_rate']:.0%}")
    print(f"Average repairs per scenario: {validity['avg_repairs_per_scenario']:.1f}")
    print(
        f"Diversity - mean pairwise similarity: {diversity['mean_similarity']:.3f} "
        f"(near-identical pairs: {diversity['near_identical_fraction']:.1%})"
    )
    print(f"Mode collapse suspected: {'YES' if diversity['mode_collapse_suspected'] else 'no'}")
    print(f"\nCharts written to {EVAL_DIR}/")

    summary = {
        "n_orgs": n_orgs,
        "clean_rate": validity["clean_rate"],
        "untrainable_rate": validity["untrainable_rate"],
        "avg_repairs_per_scenario": validity["avg_repairs_per_scenario"],
        "mean_similarity": diversity["mean_similarity"],
        "near_identical_fraction": diversity["near_identical_fraction"],
        "mode_collapse_suspected": diversity["mode_collapse_suspected"],
    }
    (EVAL_DIR / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberForge evaluation harness")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run the full realism/diversity/validity evaluation")
    run_parser.add_argument("--n", type=int, default=100, help="Number of orgs to sample/generate")
    run_parser.add_argument("--seed", type=int, default=42)

    rate_parser = subparsers.add_parser("rate", help="Collect a human rating for one scenario")
    rate_parser.add_argument("scenario_id")

    subparsers.add_parser("rate-summary", help="Summarize collected human ratings")

    args = parser.parse_args()
    if args.command == "run":
        run_full_evaluation(n_orgs=args.n, seed=args.seed)
    elif args.command == "rate":
        rate_scenario_cli(args.scenario_id)
    elif args.command == "rate-summary":
        summarize_ratings()


if __name__ == "__main__":
    main()
