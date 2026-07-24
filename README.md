# CyberForge

CyberForge generates novel, realistic cyber range training scenarios so a
trainee never practises on the same static environment twice. Each generated
scenario is a self-contained package: a fake-but-plausible company network, a
host inventory with planted security weaknesses, a step-by-step attack
narrative synthesised against that specific network, a plain-English incident
report, and a prioritised remediation plan.

**Scope boundary.** CyberForge produces descriptive training artefacts only —
network graphs, host inventories, CVE/CWE references, MITRE ATT&CK technique
IDs, narrative timelines, fabricated log lines, and remediation guidance. It
never generates functional exploit code, working malware, or operational
attack tooling. The training value is in the trainee reasoning about the
environment, not in running anything against it.

![Scenario overview: topology graph and attack timeline as one synchronised instrument](docs/screenshots/02_scenario_overview.png)

## How it works

A fictional company's network is a two-level dataset: many hosts belong to
one organisation, and the organisation's posture (patch discipline, EDR
coverage, segmentation quality) should be consistent across its own hosts,
while varying realistically between different organisations. CyberForge
builds that structure procedurally for training data, learns it with a GAN,
repairs whatever the GAN gets wrong, then walks a real attack path through
the result:

1. **`corpus.py`** procedurally generates ~200 reference companies (~4.8k
   hosts) with security posture that varies *between* organisations, not per
   host — the correlation structure a GAN needs to learn.
2. **`generator.py`** trains [CTGAN](https://github.com/sdv-dev/CTGAN) on that
   corpus, samples new host configurations for a fictional org, wires them
   into a network topology, and attaches CVEs that genuinely match each
   host's service and version.
3. **`validator.py`** runs 12 realism rules against the result (segmentation
   correctness, OS/service coherence, CVE applicability, reachability) and
   repairs what it finds — while tracking the repair rate, since a GAN will
   emit statistically plausible but individually broken configurations.
4. **`attack.py`** finds the shortest path from a real internet-facing host
   to the network's highest-value asset and walks it, selecting only MITRE
   ATT&CK techniques whose preconditions the actual host state satisfies,
   then renders the chain into synthetic Windows Event Log / Sysmon /
   firewall / web-access lines with benign noise mixed in.
5. **`narrative.py`** turns the structured scenario into an incident report
   and remediation plan — via Claude Haiku 4.5 if an API key is configured,
   or a fully offline template if not, so the app always runs without
   network access.
6. **`app.py`** serves it all through a Flask + HTMX interface built as an
   instrumentation panel, not a data-science demo: achromatic slate
   throughout, colour reserved strictly for severity and status, and the
   topology graph and attack timeline synchronised as one instrument.
7. **`evaluate.py`** is the marks-earning harness: realism (does a generated
   network look statistically like the seed reference networks?),
   diversity (is the GAN mode-collapsing?), validity (the repair rate), and
   a CLI for collecting human expert ratings.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full pipeline,
the data model, and the design decisions (and dead ends) behind each stage.

## Screenshots

| | |
|---|---|
| ![Scenario library](docs/screenshots/01_library.png) | ![Graph/timeline sync](docs/screenshots/03_timeline_sync.png) |
| Scenario library | Clicking a timeline step highlights the path and dims the rest |
| ![Host inventory](docs/screenshots/04_host_inventory.png) | ![Instructor key](docs/screenshots/05_instructor_key.png) |
| Dense, sortable host inventory | Instructor key, revealed on demand |

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate            # .venv/bin/activate on macOS/Linux
pip install -r requirements.txt

python corpus.py                  # build data/hosts.csv from the seed corpus
python generator.py               # train CTGAN (a few minutes) and cache the model

PYTHONPATH=. python app.py        # http://127.0.0.1:5000
```

No `ANTHROPIC_API_KEY`? The app still runs end to end — incident reports and
remediation plans fall back to an offline template. Full setup, environment
variables, and troubleshooting: [`docs/SETUP.md`](docs/SETUP.md).

## Evaluation

Headline numbers from the last full run (`python evaluate.py run --n 100`),
committed in [`evaluation/`](evaluation/) since generation is deterministic
given a fixed seed:

| Metric | Result |
|---|---|
| Untrainable scenarios (no viable attack path) | 0% |
| Clean rate (zero validator repairs needed) | 8% |
| Average repairs per scenario | 4.3 |
| Mean pairwise scenario similarity | 0.930 |
| Near-identical scenario pairs | 6.4% (below the 10% mode-collapse threshold) |

Every remaining repair traces to a genuine CTGAN column-independence
artefact (e.g. a sampled OS version not matching the sampled OS family), not
a construction bug — see `docs/ARCHITECTURE.md` for how that was verified.

## Tests

```bash
pytest                    # fast suite (~100 tests)
pytest -m slow            # + a smoke test that trains a real CTGAN model
```

## Project layout

```
cyberforge/
├── app.py                  # Flask routes - the only entry point
├── schema.py                # dataclasses for Scenario, Host, AttackStep, Weakness
├── corpus.py                # procedural seed data -> data/hosts.csv
├── generator.py             # CTGAN train + sample + assemble topology
├── validator.py              # realism rules + repair
├── attack.py                 # kill-chain synthesis + synthetic logs
├── narrative.py               # LLM explanation/remediation + offline fallback
├── evaluate.py                # realism, diversity, validity metrics + charts
├── templates/, static/         # Jinja2 views, the CSS design system, graph.js
├── data/                        # CVE catalogue, ATT&CK technique catalogue
├── prompts/                      # LLM system prompts (not inline strings)
├── scenarios/                     # generated scenario JSON (gitignored)
├── models/                         # cached trained CTGAN model (gitignored)
├── evaluation/                      # evaluation charts + summary.json
├── docs/                             # setup guide, architecture doc, screenshots
└── tests/
```
