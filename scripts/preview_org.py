"""Checkpoint-1 inspection tool: dump one seed organisation as Scenario JSON.

Attack chain, logs, narrative, and remediation don't exist yet (those are
later checkpoints), so this only exercises schema.py + corpus.py end to end
and leaves the rest of the Scenario at its defaults. Run:

    python scripts/preview_org.py [org_index]
"""

import sys
from datetime import datetime, timezone

from corpus import generate_corpus
from schema import Scenario


def main() -> None:
    org_index = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    corpus = generate_corpus(n_orgs=max(org_index + 1, 200), seed=42)
    org, hosts = corpus[org_index]

    scenario = Scenario(
        id=f"preview-{org.name}",
        seed=42,
        created_at=datetime.now(timezone.utc).isoformat(),
        difficulty="unassigned",
        organisation=org,
        hosts=hosts,
    )
    print(scenario.to_json())


if __name__ == "__main__":
    main()
