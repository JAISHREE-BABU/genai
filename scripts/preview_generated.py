"""End-to-end inspection tool: generate one scenario, synthesize its attack
chain and logs, and dump the whole thing as JSON (including
validation_report). Run:

    PYTHONPATH=. python scripts/preview_generated.py [seed]
"""

import sys
from dataclasses import asdict

from attack import build_attack_chain, generate_logs, load_attack_techniques
from generator import load_model, generate_scenario
from narrative import generate_narrative
from validator import load_cve_catalog


def main() -> None:
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 42
    model = load_model()
    catalog = load_cve_catalog()
    techniques = load_attack_techniques()

    scenario = generate_scenario(model, catalog, seed=seed)
    if not scenario.validation_report["untrainable"]:
        scenario.attack_chain = build_attack_chain(scenario, techniques, seed=seed)
        scenario.logs = generate_logs(scenario, scenario.attack_chain, techniques, seed=seed)
        scenario.narrative, scenario.remediation = generate_narrative(asdict(scenario))

    print(scenario.to_json())


if __name__ == "__main__":
    main()
