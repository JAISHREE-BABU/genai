"""Checkpoint-3 inspection tool: generate one scenario end to end and dump
it as JSON, including its validation_report. Run:

    PYTHONPATH=. python scripts/preview_generated.py [seed]
"""

import sys

from generator import load_model, generate_scenario
from validator import load_cve_catalog


def main() -> None:
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 42
    model = load_model()
    catalog = load_cve_catalog()
    scenario = generate_scenario(model, catalog, seed=seed)
    print(scenario.to_json())


if __name__ == "__main__":
    main()
