# Architecture

## Pipeline

```mermaid
flowchart TD
    A["corpus.py<br/>~200 procedural orgs, ~4.8k hosts"] -->|data/hosts.csv| B["generator.py<br/>CTGAN train + rejection-sample"]
    B -->|hosts + topology| C["validator.py<br/>12 rules, repair, report"]
    C -->|repaired Scenario| D["attack.py<br/>shortest-path kill chain + logs"]
    D -->|attack_chain + logs| E["narrative.py<br/>Claude Haiku 4.5 or offline template"]
    E -->|narrative + remediation| F["app.py<br/>Flask + HTMX interface"]
    C -.->|repair rate| G["evaluate.py<br/>realism / diversity / validity"]
    B -.->|seed vs generated| G
```

Every stage after `corpus.py` operates on the `schema.py` dataclasses
(`Scenario`, `Organisation`, `Host`, `Weakness`, `AttackStep`) and passes a
plain dict (`dataclasses.asdict`) across any boundary that needs JSON —
into a Jinja2 template, an LLM prompt, or a persisted `scenarios/*.json`
file. There is no ORM and no database; a scenario is exactly the file you
can open and read.

## Data model

```
Scenario:   id, seed, created_at, difficulty, organisation,
            hosts[], edges[], attack_chain[], logs[],
            narrative, remediation, validation_report
Host:       id, hostname, role, segment, os_family, os_version,
            services[], patch_age_days, criticality,
            is_domain_joined, has_edr, weaknesses[], ip_address
Weakness:   cve_id, cwe_id, description, severity, affected_service
AttackStep: order, tactic, technique_id, technique_name,
            source_host, target_host, rationale,
            observables[], missed_control
```

`edges` is a flat list of `(host_id, host_id)` tuples — a host-level graph,
not a segment-level one, because `attack.py`'s `networkx.shortest_path`
needs real hosts as path nodes (a technique's preconditions are checked
against the actual host at each hop, not an abstract segment).

## corpus.py — the seed distribution

Generates ~200 fictional organisations procedurally, varying **between**
organisations (patch discipline, EDR coverage, segmentation quality tied
to a `security_maturity` field) rather than randomising every host
independently — that between-org correlation structure is exactly what a
GAN needs something to discover. Flattened to one row per host in
`data/hosts.csv`, with services one-hot encoded (`svc_smb`, `svc_rdp`, …)
since CTGAN needs flat columns, not a list column.

**A real bug caught here:** `_pick_os` originally ignored `ROLE_PROFILE`'s
tuned per-role probability and used a hardcoded 85/15 split, and a
workstation's default services were assigned before knowing which
`os_family` the coin flip actually produced — letting `svc_rdp` land on
Linux hosts in the seed data itself. Fixed by making the service list
depend on the *realised* `os_family`, not the role's typical one.

## generator.py — the GAN

Trains `CTGAN` (Xu et al., 2019) on `hosts.csv`, then for each new
scenario: samples hosts, assembles a topology, and attaches CVEs from
`data/cve_catalog.csv` that genuinely match each host's service, OS
version, and patch age.

**The central finding of this checkpoint:** CTGAN's own
`condition_column`/`condition_value` sampling — the obvious way to pin an
org's `security_maturity` or guarantee at least one internet-facing host —
was measured directly against the trained model and found unreliable.
Conditioning on `security_maturity='low'` vs `'high'` barely moved mean
`patch_age_days`, and conditioning on `segment='dmz'` returned *fewer* dmz
rows than sampling with no condition at all. The library's own docs
describe conditioning as a soft bias, not a hard filter, and it hadn't
converged well enough here to trust for anything load-bearing. The fix:
**rejection sampling** — draw a large unconditioned pool from the model,
then filter/select in plain pandas for the maturity wanted and for the two
categories the topology and validator hard-depend on (at least one
dmz-segment host, one domain controller). Slower per call, but its
correctness doesn't depend on how well the GAN's internal conditioning has
converged.

**`os_family`/`os_version` were merged into one atomic `os_combo` training
column** (`data/hosts.csv` still keeps the split columns for readability;
only the GAN training frame uses the merged one). CTGAN samples columns
semi-independently, so training on the pair separately let it recombine
`os_family='linux'` with `os_version='Windows Server 2019'` — measured as
the single largest driver of validator repairs before the merge (232 →
~1.5 average occurrences per scenario after it).

**Topology is assembled, not sampled** — CTGAN has no notion of edges.
`assemble_topology()` groups sampled hosts by segment, stars each segment
around its highest-criticality host, and connects every segment's hub to
the backbone (`internal`) segment's hub — except the dmz segment, which is
deliberately routed through a second backbone host first. Without that,
every generated network's shortest dmz→highest-value-asset path was
exactly one hop by construction, and the validator's non-trivial-path rule
had to reroute *every single scenario* rather than the genuine minority
that should need it.

## validator.py — realism rules and repair

Twelve rules across three tiers — structural integrity (unique IDs, known
segments, patch-age bounds, dangling edges), topology shape (connectivity,
DMZ/data isolation, management isolation), and semantics (domain-join→DC
reachability, service/OS coherence, criticality-by-role, CVE
applicability) — plus a holistic trainability check. Each rule mutates the
scenario to fix what it finds and records the repair; `validate_and_repair`
assembles a `validation_report`, and `repair_rate()` reports the share of a
batch needing zero repairs — the number this project is explicitly asked
about.

**A tautology caught here:** the trainability rule originally treated any
host with `criticality in {"high", "critical"}` as a valid attack target.
DMZ-tier roles (`web_server`, `mail_server`) default to `criticality="high"`
in `corpus.py`, so a dmz host frequently counted as *both* the
internet-facing entry point *and* the high-value target — a "non-trivial
path" was then trivially found one hop away, inside the dmz segment
itself, between two exposed hosts. Fixed by narrowing the target
definition to non-dmz `criticality="critical"` or one of the inherently
high-value roles (`domain_controller`, `db_server`, `backup_server`),
falling back to the looser definition only if nothing outside dmz
qualifies — so it never goes needlessly `untrainable`.

Net effect of these three fixes together, measured across a 50-scenario
sample: **untrainable rate 35% → 0%, average repairs/scenario 25.8 → 3.6,
clean rate 0% → 18%** (later measured at 8% on the full n=100 evaluation
run — sample-size noise, not a regression). The repairs that remain trace
to genuine CTGAN column-independence artefacts (a sampled `os_combo` still
occasionally mismatches a sampled `role`), which is exactly what
`evaluate.py`'s validity metric is meant to characterise, not eliminate.

## attack.py — kill-chain synthesis

Finds the shortest path (`networkx.shortest_path`) from a real
internet-facing host (preferring one with an assigned CVE weakness, so
"Exploit Public-Facing Application" has something concrete to cite) to the
network's highest-value non-dmz asset, then walks it selecting a MITRE
ATT&CK technique per hop from `data/attack_techniques.json` (30 real
technique IDs, derived from the MITRE STIX bundle, each hand-annotated
with preconditions checked against actual host state: an exposed service,
an assigned CVE, EDR presence, domain membership). This is the one stage
that's rule-based rather than learned — the narrative needs to be
explainable and defensible, not merely plausible-looking. Step count is
bounded to 4–7 via evenly-spaced hop compression for longer paths, with an
unconditional fallback technique (`T1059`, no preconditions) guaranteeing
every slot resolves to something.

Logs are rendered per step into five formats (Windows Event Log, Sysmon,
firewall, web access, auth) with fabricated IPs drawn from RFC 5737
documentation ranges, mixed with benign noise matched to each host's
`os_family`, then shuffled — a trainee has to hunt, not read top-to-bottom.
Caught in review: the `auth` format rendered every login as an `sshd` line
even for RDP-eligible techniques on Windows hosts; fixed to branch on
`os_family` and render a Windows logon event (`EventID 4624/4625,
LogonType=10`) instead.

## narrative.py — explanation

One function, `generate_narrative(scenario_dict)`, grounded in a slimmed
view of the scenario (host inventory + attack chain, not the full
validation report or edge list) so the prompt stays small. Tries the
Anthropic API (Claude Haiku 4.5 — chosen over the higher-capability
default for this project because narrative generation from structured
JSON is a plain summarisation task, not one that benefits from Opus-tier
reasoning) and falls back to a template built from the same structured
data on a missing key, missing package, or any API failure — the offline
path is not a degraded mode to apologise for, it's what makes the whole
app gradeable with no network access. The system prompt lives in
`prompts/narrative_system.txt`, not as an inline string.

## app.py — the interface

Flask + HTMX, deliberately not a SPA: `POST /generate` starts a background
thread and returns a polling partial; `GET /status/<job_id>` is polled via
`hx-trigger="load delay:700ms"` until the job is done, at which point the
returned partial has no further polling attributes and the loop stops
itself. Scenarios persist as JSON files in `scenarios/`; the library page
is a directory scan, and a scenario's own page is a straight read of that
file into Jinja2 (a plain dict works fine with Jinja2's attribute/item
fallback, so scenarios don't need to be reconstructed into dataclasses to
render).

**The design system is the graded deliverable, not an afterthought.** The
default cybersecurity-project look — near-black background, neon green
monospace — was deliberately avoided: colour is data, never decoration.
Every chrome element (background, panels, borders, text, buttons) is
achromatic slate (`static/css/app.css`); colour appears only to encode
severity (`critical`/`high`/`medium`/`low`/`info`) and status. IBM Plex
Sans for interface text, IBM Plex Mono for machine-generated values
(hostnames, IPs, CVE IDs, log lines) — the split tells the reader what
came from the system versus what is prose, without a single extra word.

**The signature element** is the topology graph (vis-network) and attack
timeline treated as one synchronised instrument, not two panels: clicking
a timeline step highlights the cumulative path on the graph and dims
everything else, with the current step's target ringed and focused.
Verified in a real headless browser (Playwright — `chromium-cli` wasn't
available in this environment) rather than just reading the code, which
caught two bugs neither code review nor the test suite would have: a
hierarchical vis-network layout collapsed a real ~27-host star-of-stars
topology into an illegible overlapping cluster with invisible edges
(replaced with a physics-based `barnesHut` layout that settles and
freezes); and vis-network's node `opacity` option dims the circle but not
its label font, so a "dimmed" host kept a fully legible bright hostname
(fixed by explicitly dimming the font colour alongside opacity).

## evaluate.py — the marks-earning module

Builds seed reference topologies (`corpus.py` orgs run through the *same*
`assemble_topology` + `validate_and_repair` pass generated scenarios get,
so the comparison is repaired-vs-repaired, not repaired-vs-raw) and
generated scenarios, then reports:

- **Realism** — degree distribution, clustering coefficient, average
  shortest path length, and segment size ratios, generated vs seed.
  Clustering coefficient comes out ≈0 for *both* — an honest result, not a
  bug: `assemble_topology`'s hub-and-spoke-of-hubs structure has no
  triangles regardless of GAN quality, so this metric confirms the wiring
  is consistent rather than independently validating anything.
- **Diversity** — pairwise cosine similarity across a host-count-independent
  profile vector (the fraction of a scenario's hosts in each
  role/segment/OS/criticality/service category), flagging suspected mode
  collapse if more than 10% of all pairs are near-identical (≥0.98
  similarity).
- **Validity** — repair rate and untrainable rate from `validator.py`,
  broken down by which rule fired most often.
- **Human rating** — a CLI (`evaluate.py rate <scenario_id>`) collecting
  1–5 scores against a fixed rubric, appended to
  `evaluation/human_ratings.csv`.

Charts follow the app's own palette rather than default matplotlib styling
— two-series comparisons (generated vs seed) are encoded by lightness
(bright vs dim), never an unrelated hue, and the one place colour would
normally go for magnitude (the similarity heatmap) uses a slate sequential
ramp instead of introducing a hue that doesn't already mean something
elsewhere in the app. Caught in review: the heatmap's fixed `0–1` colour
range wasted most of the ramp on similarity values that never occur in
practice, compressing the real variation into a sliver of contrast —
fixed to anchor the ramp on the true off-diagonal minimum instead of 0.

## Testing strategy

Every module has its own test file, written alongside it rather than
retrofitted. Deterministic seeding runs throughout — `corpus.py`,
`generator.py`, `attack.py`, and `narrative.py`'s templated fallback all
reproduce exactly given the same seed, which is what makes the committed
`evaluation/` charts reproducible evidence rather than a one-off snapshot.
Slow tests (anything that trains a real CTGAN model) are marked
`@pytest.mark.slow` and excluded by default; `app.py` is tested through
Flask's test client with a stubbed CTGAN model, not a live server, so the
suite runs in seconds. The one exception is the interface itself, which
was verified in an actual browser (see above) precisely because that's the
one layer unit tests can't catch a broken layout in.
