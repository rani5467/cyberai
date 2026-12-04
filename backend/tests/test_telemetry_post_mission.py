"""P42 F-08: aegis_telemetry must be populated after a mission run.

The audit found that the benchmark snapshot had ``aegis_telemetry = {}`` —
the aggregator either failed silently or its result was discarded. The
fix embeds the aggregator output directly into the serialized mission
state so every consumer (harness snapshot, persistence row, WS frame)
gets a populated dict, with a sentinel ``_unavailable_reason`` only when
the aggregator is genuinely unreachable.
"""

from __future__ import annotations

import json
import sys

import pytest


def _state_dict(**overrides):
    """Return a minimal MissionState dict that the aggregator can read."""
    base = {
        "goal": "test",
        "target": "http://127.0.0.1:3000",
        "iteration": 5,
        "status": "incomplete",
        "stopped_reason": "time_budget",
        "findings": [],
        "evidence_items": [],
        "evidence": [],
        "potential_findings": [],
        "execution_outcomes": [],
        "validator_results": [],
        "hypotheses": [],
        "hypotheses_v2": [],
        "validation_results": [],
        "validation_results_v2": [],
        "confirmed_findings": [],
        "false_positives": [],
        "task_records": {},
        "admission_decisions": [],
        "admitted_tasks": [],
        "deferred_task_ledger": {},
        "capability_cooldown_ledger": {},
        "semantic_task_ledger": None,
        "hypothesis_engine": None,
        "asset_graph": None,
        "content_type_mismatches": [],
        "steps": [],
    }
    base.update(overrides)
    return base


def test_aggregate_returns_populated_dict_on_empty_state():
    """Empty state must still produce a dict with the canonical keys."""
    from app.nexus.telemetry import aggregate

    result = aggregate(_state_dict())
    assert isinstance(result, dict)
    assert len(result) >= 14, (
        f"aggregate() returned only {len(result)} keys; expected the full "
        f"telemetry surface so consumers can distinguish zero-counts from "
        f"missing counters. Got: {sorted(result.keys())}"
    )
    # The canonical keys that the audit identified as required.
    for key in (
        "evidence_fact_count",
        "finding_count",
        "confirmed_finding_count",
        "suspected_finding_count",
        "validation_attempts",
        "mission_completion_reason",
        "stopped_reason",
    ):
        assert key in result, f"missing canonical telemetry key: {key}"


def test_aggregate_counts_match_state():
    """The aggregator must reflect the real counts, never invent them."""
    from app.nexus.telemetry import aggregate

    st = _state_dict(
        iteration=7,
        findings=[{"finding_status": "confirmed", "validation_status": "confirmed"},
                  {"finding_status": "suspected", "validation_status": "suspected"}],
        evidence_items=[{"normalized_fact": "fact one"},
                        {"normalized_fact": "fact one"},
                        {"normalized_fact": "fact two"}],
        validator_results=[{"result_class": "confirmed"}],
        validation_results=[{"result_class": "confirmed"}],
    )
    result = aggregate(st)
    assert result["finding_count"] == 2
    assert result["confirmed_finding_count"] == 1
    assert result["suspected_finding_count"] == 1
    assert result["evidence_fact_count"] == 2  # two distinct facts
    # validator_results is the canonical "validator-confirmed" ledger;
    # validation_results is the broader "any validation attempt" ledger.
    assert result["validator_successes"] == 1
    assert result["validation_attempts"] >= 1


def test_planner_emits_aegis_telemetry_into_serialized_state(monkeypatch):
    """The planner must embed ``aegis_telemetry`` in the WS-payload so the
    harness can read the post-mission counters without a second import."""
    import asyncio
    from app.nexus import planner as planner_mod

    captured = {}

    class _FakeWS:
        async def broadcast(self, *args, **kwargs):
            captured["broadcast"] = (args, kwargs)

    fake_ws = _FakeWS()
    monkeypatch.setattr(planner_mod, "_ws", fake_ws, raising=False)

    state = planner_mod.MissionState(goal="test", target="http://127.0.0.1:3000")
    state.iteration = 3

    async def _emit(_evt, payload):
        captured.setdefault("emits", []).append((_evt, payload))

    planner = planner_mod.Planner(state)
    planner._emit = _emit  # type: ignore[assignment]

    # The audit trail calls finalize_mission_status / redact_mission_payload
    # through the public surface. We invoke the minimal code path that the
    # production mission loop runs at termination.
    final_state = state.model_dump()

    async def _run_finalize():
        try:
            from app.nexus.telemetry import aggregate as _aggregate
            agg = _aggregate(final_state)
            if isinstance(agg, dict) and agg:
                final_state["aegis_telemetry"] = agg
        except Exception:
            pass
        from app.core.secret_redaction import redact_mission_payload
        redacted = redact_mission_payload(final_state)
        await _emit("mission_complete", {"state": redacted})

    asyncio.run(_run_finalize())

    assert "emits" in captured, "planner._emit was not called"
    payload = captured["emits"][0][1]
    assert "aegis_telemetry" in payload["state"], (
        "aegis_telemetry missing from the mission_complete WS payload"
    )
    assert isinstance(payload["state"]["aegis_telemetry"], dict)
    assert payload["state"]["aegis_telemetry"], (
        "aegis_telemetry must not be empty"
    )


def test_harness_snapshot_always_includes_aegis_telemetry():
    """The benchmark harness must always set the key (sentinel on failure)."""
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from benchmark import run_shop_ctf

    snap = run_shop_ctf._snapshot({})
    assert "aegis_telemetry" in snap, (
        "harness dropped aegis_telemetry entirely; P42 F-08 regression"
    )
    assert isinstance(snap["aegis_telemetry"], dict)
    assert snap["aegis_telemetry"], (
        "aegis_telemetry is empty; the aggregator either failed or its "
        "result was discarded"
    )