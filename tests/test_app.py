import json
import time

import pytest

import app as app_module
from tests.test_generator import ROW_TEMPLATE, DMZ_ROW, DC_ROW, FakeCTGAN


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "SCENARIOS_DIR", tmp_path)
    monkeypatch.setattr(app_module, "JOBS", {})
    monkeypatch.setattr(app_module, "_MODEL", FakeCTGAN(base_rows=[ROW_TEMPLATE, DMZ_ROW, DC_ROW]))
    monkeypatch.setattr(app_module, "_CVE_CATALOG", {
        "CVE-TEST-0001": {
            "affected_service": "http", "affected_os_family": "linux",
            "affected_os_versions": {"Ubuntu 22.04"}, "min_patch_age_days": 0,
            "cwe_id": "CWE-1", "description": "d", "severity": "high",
        }
    })
    monkeypatch.setattr(app_module, "_TECHNIQUES", app_module.load_attack_techniques())
    app_module.app.config.update(TESTING=True)
    return app_module.app.test_client()


def _run_job_synchronously(client, seed=1):
    """Call the same job body /generate would hand to a thread, but inline
    and synchronously, so tests don't need to poll a real background thread.
    """
    job_id = "test-job"
    app_module.JOBS[job_id] = {"status": "running", "phase": "Starting", "scenario_id": None, "error": None}
    app_module._run_generation_job(job_id, seed)
    return job_id


def test_index_shows_empty_state_with_no_scenarios(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"No scenarios yet" in resp.data


def test_index_lists_existing_scenario(client):
    job_id = _run_job_synchronously(client, seed=1)
    assert app_module.JOBS[job_id]["status"] == "done"

    resp = client.get("/")
    assert resp.status_code == 200
    assert b"gen-000001-000" in resp.data


def test_scenario_view_returns_404_for_missing_id(client):
    resp = client.get("/scenario/does-not-exist")
    assert resp.status_code == 404


def test_scenario_view_renders_generated_scenario(client):
    job_id = _run_job_synchronously(client, seed=2)
    scenario_id = app_module.JOBS[job_id]["scenario_id"]

    resp = client.get(f"/scenario/{scenario_id}")
    assert resp.status_code == 200
    assert b"topology-network" in resp.data
    assert b"timeline-list" in resp.data


def test_scenario_tab_rejects_unknown_tab_name(client):
    job_id = _run_job_synchronously(client, seed=3)
    scenario_id = app_module.JOBS[job_id]["scenario_id"]
    resp = client.get(f"/scenario/{scenario_id}/tab/not-a-real-tab")
    assert resp.status_code == 404


@pytest.mark.parametrize("tab", ["hosts", "incident", "logs", "remediation", "instructor"])
def test_scenario_tab_valid_names_return_200(client, tab):
    job_id = _run_job_synchronously(client, seed=4)
    scenario_id = app_module.JOBS[job_id]["scenario_id"]
    resp = client.get(f"/scenario/{scenario_id}/tab/{tab}")
    assert resp.status_code == 200


def test_export_json_round_trips_full_scenario(client):
    job_id = _run_job_synchronously(client, seed=5)
    scenario_id = app_module.JOBS[job_id]["scenario_id"]

    resp = client.get(f"/scenario/{scenario_id}/export?format=json")
    assert resp.status_code == 200
    assert resp.mimetype == "application/json"
    data = json.loads(resp.data)
    assert data["id"] == scenario_id


def test_export_markdown_contains_briefing_sections(client):
    job_id = _run_job_synchronously(client, seed=6)
    scenario_id = app_module.JOBS[job_id]["scenario_id"]

    resp = client.get(f"/scenario/{scenario_id}/export?format=markdown")
    assert resp.status_code == 200
    assert resp.mimetype == "text/markdown"
    body = resp.data.decode("utf-8")
    assert "## Host inventory" in body
    assert "## Attack chain (instructor key)" in body


def test_generate_endpoint_returns_pending_partial_and_job_completes(client):
    resp = client.post("/generate", data={"seed": "777"})
    assert resp.status_code == 200

    job_ids = list(app_module.JOBS.keys())
    assert len(job_ids) == 1
    job_id = job_ids[0]

    deadline = time.time() + 10
    while time.time() < deadline and app_module.JOBS[job_id]["status"] == "running":
        time.sleep(0.05)

    assert app_module.JOBS[job_id]["status"] == "done"
    assert app_module.JOBS[job_id]["scenario_id"] is not None


def test_status_endpoint_returns_ready_partial_when_done(client):
    job_id = _run_job_synchronously(client, seed=8)
    resp = client.get(f"/status/{job_id}")
    assert resp.status_code == 200
    assert b"Scenario ready" in resp.data


def test_status_endpoint_404s_for_unknown_job(client):
    resp = client.get("/status/does-not-exist")
    assert resp.status_code == 404


def test_severity_tally_counts_by_severity():
    data = {
        "hosts": [
            {"weaknesses": [{"severity": "critical"}, {"severity": "high"}]},
            {"weaknesses": [{"severity": "critical"}]},
        ]
    }
    tally = app_module.severity_tally(data)
    assert tally["critical"] == 2
    assert tally["high"] == 1
    assert tally["medium"] == 0
