"""Tests for structured attack outcomes and the time budget."""

from __future__ import annotations

import json

import pytest

from fermentanyl.errors import AttackTimeout
from fermentanyl.results import (
    HEURISTIC,
    STRONG,
    VERIFIED,
    AttackResult,
    Attempt,
    Budget,
)


def test_attempt_factories():
    ok = Attempt.ok("fermat_factor", (1009, 1013), elapsed=0.25)
    assert ok.status == "succeeded"
    assert ok.succeeded and not ok.skipped
    assert ok.value == (1009, 1013)
    assert ok.confidence == VERIFIED

    weak = Attempt.ok("xor", b"flag{x}", confidence=HEURISTIC)
    assert weak.confidence == HEURISTIC

    failed = Attempt.failed("wiener_attack", "no small d", elapsed=0.5)
    assert failed.status == "failed"
    assert not failed.succeeded and not failed.skipped
    assert failed.failure == "no small d"

    skipped = Attempt.not_run("boneh_durfee", "fpylll is not installed")
    assert skipped.status == "skipped"
    assert skipped.skipped and not skipped.succeeded


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"attack": "", "status": "failed", "failure": "x"}, ValueError),
        ({"attack": "a", "status": "maybe", "failure": "x"}, ValueError),
        (
            {"attack": "a", "status": "failed", "elapsed": -1, "failure": "x"},
            ValueError,
        ),
        (
            {"attack": "a", "status": "failed", "elapsed": "1", "failure": "x"},
            TypeError,
        ),
        (
            {"attack": "a", "status": "failed", "failure": "x", "confidence": 0.5},
            ValueError,
        ),
        ({"attack": "a", "status": "failed", "failure": "x", "value": 1}, ValueError),
        ({"attack": "a", "status": "failed"}, ValueError),
        ({"attack": "a", "status": "skipped"}, ValueError),
        ({"attack": "a", "status": "succeeded"}, ValueError),
        (
            {"attack": "a", "status": "succeeded", "value": 1, "failure": "x"},
            ValueError,
        ),
        (
            {"attack": "a", "status": "succeeded", "value": 1, "confidence": 0},
            ValueError,
        ),
        (
            {"attack": "a", "status": "succeeded", "value": 1, "confidence": 1.5},
            ValueError,
        ),
    ],
)
def test_attempt_rejects_inconsistent_records(kwargs, error):
    with pytest.raises(error):
        Attempt(**kwargs)


def test_result_prefers_the_most_confident_success():
    attempts = [
        Attempt.failed("wiener_attack", "no small d", elapsed=0.1),
        Attempt.ok("xor", b"maybe", confidence=HEURISTIC, elapsed=0.2),
        Attempt.ok("fermat_factor", (1009, 1013), confidence=STRONG, elapsed=0.3),
    ]
    result = AttackResult.from_attempts(attempts)
    assert result.succeeded
    assert result.attack == "fermat_factor"
    assert result.value == (1009, 1013)
    assert result.confidence == STRONG
    assert result.failure is None
    assert len(result.tried) == 3
    assert result.elapsed == pytest.approx(0.6)


def test_result_breaks_confidence_ties_by_speed():
    attempts = [
        Attempt.ok("slow", 1, confidence=STRONG, elapsed=5.0),
        Attempt.ok("fast", 2, confidence=STRONG, elapsed=0.01),
    ]
    assert AttackResult.from_attempts(attempts).attack == "fast"


def test_result_reports_every_failure():
    attempts = [
        Attempt.failed("fermat_factor", "factors are far apart"),
        Attempt.not_run("boneh_durfee", "fpylll is not installed"),
    ]
    result = AttackResult.from_attempts(attempts, elapsed=1.5)
    assert not result.succeeded
    assert result.value is None and result.attack is None
    assert result.elapsed == 1.5
    assert "fermat_factor: factors are far apart" in result.failure
    assert "boneh_durfee: fpylll is not installed" in result.failure


def test_empty_result_explains_itself():
    result = AttackResult.from_attempts([])
    assert result.failure == "no attacks were tried"
    with pytest.raises(ValueError):
        AttackResult()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"value": 1},
        {"attack": "a"},
        {"attack": "a", "value": 1, "failure": "x"},
        {"attack": "a", "value": 1, "confidence": 0},
        {"failure": "x", "elapsed": -2},
        {"failure": "x", "confidence": 2},
    ],
)
def test_result_rejects_inconsistent_records(kwargs):
    with pytest.raises(ValueError):
        AttackResult(**kwargs)


def test_as_dict_is_json_serialisable():
    result = AttackResult.from_attempts(
        [
            Attempt.ok("small_e_root", 42, elapsed=0.001),
            Attempt.ok("xor", b"\x00\xff", confidence=HEURISTIC, elapsed=0.002),
        ]
    )
    payload = result.as_dict()
    encoded = json.dumps(payload)
    assert '"attack": "small_e_root"' in encoded
    assert payload["tried"][1]["value"] == "00ff"
    assert payload["tried"][0]["status"] == "succeeded"


def test_as_dict_keeps_nested_values():
    attempt = Attempt.ok("hastad_broadcast", {"roots": (1, 2), "raw": b"\x01"})
    payload = attempt.as_dict()
    assert payload["value"] == {"roots": [1, 2], "raw": "01"}
    json.dumps(payload)


def test_budget_defaults_to_unlimited():
    budget = Budget()
    assert budget.total is None and budget.per_attack is None
    assert budget.remaining() is None
    assert not budget.expired()
    assert budget.timeout_for() is None
    assert budget.timeout_for(7) == 7


def test_budget_uses_the_tightest_limit():
    budget = Budget(total=100, per_attack=5)
    assert budget.timeout_for() == 5
    assert budget.timeout_for(1) == 1
    assert budget.timeout_for(60) == 5
    assert 0 <= budget.elapsed() < 100


def test_budget_expires_and_raises():
    budget = Budget(total=0.05)
    budget._started -= 1  # pretend a second has passed
    assert budget.expired()
    assert budget.remaining() == 0
    with pytest.raises(AttackTimeout, match="exhausted"):
        budget.timeout_for()


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"total": 0}, ValueError),
        ({"per_attack": -1}, ValueError),
        ({"total": float("nan")}, ValueError),
        ({"per_attack": float("inf")}, ValueError),
        ({"total": "10"}, TypeError),
    ],
)
def test_budget_validates_limits(kwargs, error):
    with pytest.raises(error):
        Budget(**kwargs)
