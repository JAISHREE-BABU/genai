"""Flask routes for CyberForge - the only entry point into the app.

Scenario generation runs on a background thread (CTGAN sampling, topology
assembly, validation/repair, attack-chain synthesis, and log generation all
happen off the request thread) because once narrative.py's LLM call is
wired in, a full generation will take real time. The browser polls
/status/<job_id> via HTMX until it's done, then is swapped to a link to the
finished scenario. Scenarios are persisted as JSON files in scenarios/ -
inspectable, no migrations, and the library page is just a directory scan.
"""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import asdict
from pathlib import Path

from flask import Flask, Response, abort, render_template, request

from attack import build_attack_chain, generate_logs, load_attack_techniques
from generator import DEFAULT_MODEL_PATH, generate_scenario, load_model
from narrative import generate_narrative
from validator import load_cve_catalog

SCENARIOS_DIR = Path("scenarios")
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

app = Flask(__name__)

# Loaded once at process start, not per-request: the CTGAN model in
# particular is expensive to unpickle.
_MODEL = None
_CVE_CATALOG = None
_TECHNIQUES = None

JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()


def get_model():
    global _MODEL
    if _MODEL is None:
        if not Path(DEFAULT_MODEL_PATH).exists():
            raise RuntimeError(
                f"No trained model at {DEFAULT_MODEL_PATH}. Run `python generator.py` first to train and cache one."
            )
        _MODEL = load_model()
    return _MODEL


def get_cve_catalog():
    global _CVE_CATALOG
    if _CVE_CATALOG is None:
        _CVE_CATALOG = load_cve_catalog()
    return _CVE_CATALOG


def get_techniques():
    global _TECHNIQUES
    if _TECHNIQUES is None:
        _TECHNIQUES = load_attack_techniques()
    return _TECHNIQUES


# ---------------------------------------------------------------------------
# Scenario persistence
# ---------------------------------------------------------------------------

def save_scenario(scenario) -> None:
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
    path = SCENARIOS_DIR / f"{scenario.id}.json"
    path.write_text(scenario.to_json(), encoding="utf-8")


def load_scenario_dict(scenario_id: str) -> dict | None:
    path = SCENARIOS_DIR / f"{scenario_id}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def list_scenario_summaries() -> list[dict]:
    if not SCENARIOS_DIR.exists():
        return []
    summaries = []
    for path in SCENARIOS_DIR.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        summaries.append(scenario_summary(data))
    summaries.sort(key=lambda s: s["created_at"], reverse=True)
    return summaries


def severity_tally(data: dict) -> dict[str, int]:
    tally = {sev: 0 for sev in SEVERITY_ORDER}
    for host in data["hosts"]:
        for weakness in host["weaknesses"]:
            sev = weakness["severity"]
            if sev in tally:
                tally[sev] += 1
    return tally


def scenario_summary(data: dict) -> dict:
    return {
        "id": data["id"],
        "org_name": data["organisation"]["name"],
        "sector": data["organisation"]["sector"],
        "difficulty": data["difficulty"],
        "host_count": len(data["hosts"]),
        "created_at": data["created_at"],
        "severity_tally": severity_tally(data),
        "untrainable": bool(data.get("validation_report") and data["validation_report"]["untrainable"]),
    }


# ---------------------------------------------------------------------------
# Background generation job
# ---------------------------------------------------------------------------

def _update_job(job_id: str, **kwargs) -> None:
    with _JOBS_LOCK:
        JOBS[job_id].update(kwargs)


def _run_generation_job(job_id: str, seed: int) -> None:
    def on_phase(message: str) -> None:
        _update_job(job_id, phase=message)

    try:
        model = get_model()
        catalog = get_cve_catalog()
        techniques = get_techniques()

        scenario = generate_scenario(model, catalog, seed=seed, on_phase=on_phase)

        if not scenario.validation_report["untrainable"]:
            on_phase("Building attack chain")
            scenario.attack_chain = build_attack_chain(scenario, techniques, seed=seed)
            on_phase("Generating logs")
            scenario.logs = generate_logs(scenario, scenario.attack_chain, techniques, seed=seed)
            on_phase("Writing incident report")
            scenario.narrative, scenario.remediation = generate_narrative(asdict(scenario))

        on_phase("Saving scenario")
        save_scenario(scenario)
        _update_job(job_id, status="done", scenario_id=scenario.id)
    except Exception as exc:  # noqa: BLE001 - surfaced to the UI, not swallowed
        _update_job(job_id, status="error", error=str(exc))


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", scenarios=list_scenario_summaries())


@app.route("/generate", methods=["POST"])
def generate():
    seed_raw = request.form.get("seed", "").strip()
    seed = int(seed_raw) if seed_raw.isdigit() else uuid.uuid4().int % 1_000_000

    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        JOBS[job_id] = {"status": "running", "phase": "Starting", "scenario_id": None, "error": None}

    thread = threading.Thread(target=_run_generation_job, args=(job_id, seed), daemon=True)
    thread.start()

    return render_template("partials/job_status.html", job_id=job_id, job=JOBS[job_id])


@app.route("/status/<job_id>")
def status(job_id: str):
    with _JOBS_LOCK:
        job = JOBS.get(job_id)
    if job is None:
        abort(404)

    if job["status"] == "done":
        summary = scenario_summary(load_scenario_dict(job["scenario_id"]))
        return render_template("partials/scenario_ready.html", scenario=summary)

    return render_template("partials/job_status.html", job_id=job_id, job=job)


@app.route("/scenario/<scenario_id>")
def scenario_view(scenario_id: str):
    data = load_scenario_dict(scenario_id)
    if data is None:
        abort(404)
    return render_template(
        "scenario.html",
        scenario=data,
        summary=scenario_summary(data),
        scenario_json=json.dumps(data),
    )


@app.route("/scenario/<scenario_id>/tab/<tab_name>")
def scenario_tab(scenario_id: str, tab_name: str):
    data = load_scenario_dict(scenario_id)
    if data is None:
        abort(404)
    valid_tabs = {"hosts", "incident", "logs", "remediation", "instructor"}
    if tab_name not in valid_tabs:
        abort(404)
    return render_template(f"partials/tab_{tab_name}.html", scenario=data)


@app.route("/scenario/<scenario_id>/export")
def scenario_export(scenario_id: str):
    data = load_scenario_dict(scenario_id)
    if data is None:
        abort(404)

    fmt = request.args.get("format", "json")
    if fmt == "markdown":
        body = render_template("export_briefing.md.j2", scenario=data, summary=scenario_summary(data))
        return Response(
            body, mimetype="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{scenario_id}.md"'},
        )

    body = json.dumps(data, indent=2)
    return Response(
        body, mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="{scenario_id}.json"'},
    )


if __name__ == "__main__":
    app.run(debug=True)
