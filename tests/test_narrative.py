from dataclasses import asdict
from types import SimpleNamespace

import pytest

import narrative
from schema import AttackStep
from tests.fixtures import clone, make_baseline_scenario


def _scenario_dict_with_chain():
    scenario = clone(make_baseline_scenario())
    scenario.attack_chain = [
        AttackStep(
            order=1, tactic="reconnaissance", technique_id="T1595", technique_name="Active Scanning",
            source_host="internet", target_host="h-web", rationale="h-web is internet-facing",
            observables=["port scan"], missed_control="No perimeter IDS",
        ),
        AttackStep(
            order=2, tactic="initial-access", technique_id="T1190", technique_name="Exploit Public-Facing Application",
            source_host="internet", target_host="h-web", rationale="h-web runs an unpatched http service",
            observables=["exploit payload"], missed_control="Vulnerable service not patched",
        ),
        AttackStep(
            order=3, tactic="impact", technique_id="T1486", technique_name="Data Encrypted for Impact",
            source_host="h-web", target_host="h-dc", rationale="h-dc reachable from foothold",
            observables=["mass file writes"], missed_control="No ransomware-behaviour detection",
        ),
    ]
    return asdict(scenario)


def test_call_claude_returns_none_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    result = narrative.call_claude(_scenario_dict_with_chain())
    assert result is None


def test_call_claude_returns_none_on_api_exception(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    class RaisingClient:
        def __init__(self, *a, **kw):
            raise RuntimeError("connection failed")

    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", RaisingClient)

    result = narrative.call_claude(_scenario_dict_with_chain())
    assert result is None


def test_call_claude_splits_narrative_and_remediation(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    fake_response = SimpleNamespace(content=[
        SimpleNamespace(type="text", text="Incident narrative here.\n===REMEDIATION===\n1. Patch it."),
    ])

    class FakeMessages:
        def create(self, **kwargs):
            return fake_response

    class FakeClient:
        def __init__(self, *a, **kw):
            self.messages = FakeMessages()

    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeClient)

    result = narrative.call_claude(_scenario_dict_with_chain())
    assert result == ("Incident narrative here.", "1. Patch it.")


def test_call_claude_returns_none_on_empty_response(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    fake_response = SimpleNamespace(content=[SimpleNamespace(type="text", text="   ")])

    class FakeMessages:
        def create(self, **kwargs):
            return fake_response

    class FakeClient:
        def __init__(self, *a, **kw):
            self.messages = FakeMessages()

    import anthropic
    monkeypatch.setattr(anthropic, "Anthropic", FakeClient)

    assert narrative.call_claude(_scenario_dict_with_chain()) is None


def test_template_narrative_covers_every_step_and_reflection_questions():
    scenario = _scenario_dict_with_chain()
    text, remediation = narrative.template_narrative(scenario)

    assert "org-test" in text
    assert "T1595" in text and "T1190" in text and "T1486" in text
    assert "REFLECTION QUESTIONS" in text
    assert "No perimeter IDS" in remediation
    assert "Vulnerable service not patched" in remediation
    assert "No ransomware-behaviour detection" in remediation


def test_template_narrative_dedupes_repeated_missed_control():
    scenario = _scenario_dict_with_chain()
    scenario["attack_chain"][2]["missed_control"] = scenario["attack_chain"][0]["missed_control"]
    _, remediation = narrative.template_narrative(scenario)
    assert remediation.count("No perimeter IDS") == 1


def test_generate_narrative_falls_back_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    scenario = _scenario_dict_with_chain()
    text, remediation = narrative.generate_narrative(scenario)
    assert "WHAT HAPPENED" in text  # a template-only marker
    assert remediation


def test_generate_narrative_prefers_claude_when_available(monkeypatch):
    monkeypatch.setattr(narrative, "call_claude", lambda scenario: ("llm narrative", "llm remediation"))
    text, remediation = narrative.generate_narrative(_scenario_dict_with_chain())
    assert (text, remediation) == ("llm narrative", "llm remediation")
