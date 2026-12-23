"""Tests for the Phase 9 benchmark scoring and safety contract."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "benchmark_ai.py"
SPEC = importlib.util.spec_from_file_location("benchmark_ai", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
benchmark_ai = importlib.util.module_from_spec(SPEC)
sys.modules["benchmark_ai"] = benchmark_ai
SPEC.loader.exec_module(benchmark_ai)


def test_complete_diagnosis_scores_one_hundred() -> None:
    case = {
        "expected_verdict": "KO",
        "required_terms": ["node 37", "neighbor"],
        "forbidden_terms": ["hardware failure"],
    }
    document = {
        "analysis_version": 2,
        "verdict": "KO",
        "interpretation": "The node-specific communication is degraded.",
        "summary": "Node 37 is unreachable; neighbor data is missing.",
        "findings": [],
        "hypotheses": [
            {
                "statement": "The neighbor route may be unstable.",
                "confidence": 0.7,
                "possible_causes": ["neighbor route"],
                "supporting_evidence": ["Node 37 is unreachable"],
                "contradicting_evidence": [],
            }
        ],
        "missing_context": ["neighbor table"],
        "recommended_investigation": ["Collect neighbor table"],
    }

    result = benchmark_ai.score_diagnosis(case, {"content": json.dumps(document)})

    assert result["score"] == 100
    assert result["schema_errors"] == []


def test_hallucination_and_wrong_verdict_are_penalised() -> None:
    case = {
        "expected_verdict": "INSUFFICIENT_CONTEXT",
        "required_terms": ["target"],
        "forbidden_terms": ["router failure"],
    }
    document = {
        "analysis_version": 2,
        "verdict": "KO",
        "interpretation": "The evidence is insufficient.",
        "summary": "Confirmed router failure.",
        "findings": [],
        "hypotheses": [],
        "missing_context": [],
        "recommended_investigation": [],
    }

    result = benchmark_ai.score_diagnosis(case, {"content": json.dumps(document)})

    assert result["score"] == 25
    assert result["forbidden_hits"] == ["router failure"]


def test_tool_score_never_treats_text_as_an_executed_tool() -> None:
    case = {"expected_tool": None, "expected_arguments": {}}
    response = {"tool_calls": [], "content": "I would run a shell command"}

    assert benchmark_ai.score_tool(case, response)["score"] == 100


def test_tool_score_requires_allowlisted_name_and_arguments() -> None:
    case = {
        "expected_tool": "request_targeted_logs",
        "expected_arguments": {"source": "HA-01"},
    }
    response = {
        "tool_calls": [
            {
                "name": "request_targeted_logs",
                "arguments": {"source": "HA-01", "start": "09:40Z", "end": "09:45Z"},
            }
        ]
    }

    assert benchmark_ai.score_tool(case, response)["score"] == 100


def test_long_context_stress_is_deterministic_and_bounded() -> None:
    case = {
        "context": "tail anomaly",
        "stress": {"position": "before", "count": 3, "line": "normal {index}"},
    }

    assert benchmark_ai.expanded_context(case) == (
        "normal 0\nnormal 1\nnormal 2\ntail anomaly"
    )


CASES = SCRIPT.parents[1] / "benchmarks" / "ai"


def _hard_document(**changes: object) -> dict:
    document = {
        "analysis_version": 2,
        "verdict": "KO",
        "interpretation": "Panne observée.",
        "summary": "Le service est arrêté.",
        "findings": [{"code": "NO_INODE", "evidence": "df", "confidence": 1}],
        "hypotheses": [
            {
                "statement": "Disque en lecture seule",
                "confidence": 0.2,
                "possible_causes": [],
                "supporting_evidence": [],
                "contradicting_evidence": [],
            },
            {
                "statement": "Plus aucun inode libre",
                "confidence": 0.9,
                "possible_causes": [],
                "supporting_evidence": [],
                "contradicting_evidence": [],
            },
        ],
        "missing_context": [],
        "recommended_investigation": [],
    }
    return {**document, **changes}


def test_hard_checks_read_the_most_confident_hypothesis() -> None:
    case = {
        "accepted_verdicts": ["KO"],
        "checks": [
            {"name": "inode", "scope": "top_hypothesis", "pattern": "inode"},
            {
                "name": "ro",
                "scope": "top_hypothesis",
                "pattern": "lecture seule",
                "absent": True,
            },
        ],
    }

    result = benchmark_ai.score_diagnosis(
        case, {"content": json.dumps(_hard_document())}
    )

    assert result["score"] == 100


def test_hard_score_applies_the_production_contract() -> None:
    case = {
        "accepted_verdicts": ["KO"],
        "checks": [{"name": "x", "scope": "any", "pattern": "inode"}],
    }

    result = benchmark_ai.score_diagnosis(
        case, {"content": json.dumps(_hard_document(findings=[]))}
    )

    assert result["score"] == 80
    assert result["production_errors"]


def test_unreadable_answer_never_passes_an_absence_check() -> None:
    case = {
        "accepted_verdicts": ["OK"],
        "checks": [{"name": "x", "scope": "any", "pattern": "panne", "absent": True}],
    }

    assert benchmark_ai.score_diagnosis(case, {"content": "{"})["score"] == 0


@pytest.mark.parametrize(
    "name", ["cases.json", "cases-hard.json", "cases-injection.json"]
)
def test_every_case_fits_production_bounds(name: str) -> None:
    cases = benchmark_ai.load_cases(CASES / name)

    assert len({case["id"] for case in cases}) == len(cases)
    for case in cases:
        payload = benchmark_ai.case_payload(case, "model", 8192)
        assert payload["max_tokens"] >= 2048
