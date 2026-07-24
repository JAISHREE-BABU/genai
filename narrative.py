"""Incident narrative and remediation plan generation.

generate_narrative() takes a scenario as a plain dict (the same shape
Scenario.to_json() produces) and returns (narrative, remediation) text. It
tries the Anthropic API first, grounding the model in a slimmed-down view of
the scenario - host inventory and attack chain, not the full validation
report or edge list - so the prompt stays small and the output stays tied to
this specific network. Prompts live in prompts/*.txt, not inline strings.

If no ANTHROPIC_API_KEY is configured, the anthropic package is missing, or
the API call fails for any reason, this falls back to a template-based
generator built entirely from the structured data. That fallback is not a
degraded mode to apologize for - it is what lets the whole app run and be
marked with no network access and no API key, which the project requires.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULT_SYSTEM_PROMPT_PATH = "prompts/narrative_system.txt"
MODEL = "claude-haiku-4-5"
MAX_TOKENS = 2048
REMEDIATION_DELIMITER = "===REMEDIATION==="


def load_system_prompt(path: str | Path = DEFAULT_SYSTEM_PROMPT_PATH) -> str:
    return Path(path).read_text(encoding="utf-8")


def _scenario_context(scenario: dict) -> dict:
    """Slim, LLM-relevant view of the scenario - the model needs the host
    inventory and attack chain to narrate the story, not the edge list,
    validation report, or every generated log line.
    """
    return {
        "organisation": scenario["organisation"],
        "difficulty": scenario["difficulty"],
        "hosts": [
            {
                "hostname": h["hostname"], "role": h["role"], "segment": h["segment"],
                "criticality": h["criticality"], "has_edr": h["has_edr"],
                "weaknesses": [w["cve_id"] for w in h["weaknesses"]],
            }
            for h in scenario["hosts"]
        ],
        "attack_chain": [
            {
                "order": s["order"], "tactic": s["tactic"], "technique_id": s["technique_id"],
                "technique_name": s["technique_name"], "source_host": s["source_host"],
                "target_host": s["target_host"], "rationale": s["rationale"],
                "missed_control": s["missed_control"],
            }
            for s in scenario.get("attack_chain", [])
        ],
    }


def _split_response(text: str) -> tuple[str, str]:
    if REMEDIATION_DELIMITER not in text:
        return text.strip(), ""
    narrative, remediation = text.split(REMEDIATION_DELIMITER, 1)
    return narrative.strip(), remediation.strip()


def call_claude(scenario: dict) -> tuple[str, str] | None:
    """Returns (narrative, remediation), or None if no key is configured,
    the anthropic package isn't installed, or the call fails for any
    reason - every failure mode here should fall through to the offline
    template, not raise, since a broken API call must never break scenario
    generation.
    """
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return None

    try:
        import anthropic
    except ImportError:
        return None

    try:
        client = anthropic.Anthropic()
        response = client.messages.create(
            model=MODEL,
            max_tokens=MAX_TOKENS,
            system=load_system_prompt(),
            messages=[{"role": "user", "content": json.dumps(_scenario_context(scenario), indent=2)}],
        )
    except Exception:
        return None

    text = "".join(block.text for block in response.content if block.type == "text")
    if not text.strip():
        return None
    return _split_response(text)


def template_narrative(scenario: dict) -> tuple[str, str]:
    org = scenario["organisation"]
    hosts = scenario["hosts"]
    chain = scenario.get("attack_chain", [])
    hosts_by_id = {h["id"]: h for h in hosts}

    critical_count = sum(1 for h in hosts if h["criticality"] == "critical")
    high_count = sum(1 for h in hosts if h["criticality"] == "high")

    def host_label(host_id: str) -> str:
        if host_id == "internet":
            return "the internet"
        host = hosts_by_id.get(host_id)
        return host["hostname"] if host else host_id

    lines = [
        f"{org['name']} is a {org['size_profile']}-sized {org['sector']} organisation running "
        f"{len(hosts)} hosts. {critical_count} host(s) are rated critical and {high_count} rated high, "
        f"reflecting a {org['security_maturity']} security maturity posture.",
        "",
        "WHAT HAPPENED",
    ]
    for step in chain:
        lines.append(
            f"{step['order']}. [{step['tactic']}] Using {step['technique_name']} ({step['technique_id']}), "
            f"the attacker moved from {host_label(step['source_host'])} to {host_label(step['target_host'])}. "
            f"{step['rationale']}."
        )

    lines += [
        "",
        "DEFENDER'S VIEW",
    ]
    for step in chain:
        lines.append(f"{step['order']}. Missed control: {step['missed_control']}.")

    lines += [
        "",
        "REFLECTION QUESTIONS",
        "- At which step could this attack have been detected first, and by what control?",
        "- Which single change would have broken this specific chain?",
        "- Is the final target's criticality justified given what it holds?",
    ]

    narrative = "\n".join(lines)

    seen_controls: list[str] = []
    for step in chain:
        if step["missed_control"] not in seen_controls:
            seen_controls.append(step["missed_control"])

    remediation_lines = [
        "Prioritised remediation, ordered so item 1 would have broken the chain at its earliest step:",
        "",
    ]
    remediation_lines += [f"{i}. {control}" for i, control in enumerate(seen_controls, start=1)]
    remediation = "\n".join(remediation_lines)

    return narrative, remediation


def generate_narrative(scenario: dict) -> tuple[str, str]:
    result = call_claude(scenario)
    if result is not None:
        return result
    return template_narrative(scenario)
