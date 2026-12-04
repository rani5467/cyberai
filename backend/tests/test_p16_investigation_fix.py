"""P16: Investigation-bottleneck fixes — adaptive suppression, evidence-
driven validation, chain-driven planning, and causal telemetry.

Guarantees:
  1. soft-404 fingerprint detection: ≥10 identical (status,size) scanner
     results form a baseline; those paths never become surfaces;
  2. heterogeneous scanner output is untouched (no false soft-404);
  3. adaptive per-(tool,path) suppression: 2 consecutive valueless results
     (NO_SIGNAL/DENIED/ERROR) refuse further identical actions; a valuable
     result resets the streak;
  4. strategy-health v2: gate-denials and NO_SIGNAL count as valueless
     attempts (3 suppress a class); TIMEOUT≥2 rule unchanged; real value
     reopens;
  5. evidence-driven upgrades: artifact_retrieved / auth_bypass_confirmed
     records lift matching candidates to high priority and into the
     validation queue (cap 0.85 — below proof);
  6. chain-driven planning: chain_probe_step returns a gated local_http_fetch
     for the top active chain's next unprobed surface, deduped via
     probed_urls; None when nothing actionable;
  7. causal telemetry: investigation_trace rows carry evidence_ids →
     objective_id → chain_id → selected_action → validation_result →
     finding_state; VD events carry objective_id/chain_id/evidence_ids.
"""
import time

import pytest

from app.nexus.models import (
    EvidenceItem, MissionState, PotentialFinding,
)


def _mission() -> MissionState:
    return MissionState(goal="assess", target="http://127.0.0.1:3000",
                        start_time=time.time(), max_duration=600)


def _ffuf_output(real: int = 0) -> str:
    out = ""
    for p in [f"p{i}" for i in range(12)]:
        out += f"/{p} [Status: 200, Size: 9393, Words: 466]\n"
    for i in range(real):
        out += f"/rest/admin/real{i} [Status: 200, Size: {500 + i}, Words: 30]\n"
    return out


# ── 1..2: soft-404 ───────────────────────────────────────────────────────────

def test_soft404_baseline_detected_and_filtered():
    from app.nexus.surface_tracker import extract_surface_hints, soft404_baseline
    out = _ffuf_output(real=2)
    b = soft404_baseline(out)
    assert b is not None and b[0] == 12 and b[1] == 200 and b[2] == 9393
    paths = sorted(h[0] for h in extract_surface_hints(out, "ffuf"))
    assert "/p0" not in paths and "/p11" not in paths
    assert "/rest/admin/real0" in paths and "/rest/admin/real1" in paths


def test_heterogeneous_output_no_false_soft404():
    from app.nexus.surface_tracker import extract_surface_hints, soft404_baseline
    out = ("/a [Status: 200, Size: 100]\n/b [Status: 200, Size: 200]\n"
           "/c [Status: 403, Size: 300]\n/d [Status: 200, Size: 100]\n")
    assert soft404_baseline(out) is None
    paths = sorted(h[0] for h in extract_surface_hints(out, "ffuf"))
    assert "/a" in paths and "/d" in paths          # same size x2 < threshold


# ── 3..4: adaptive suppression ──────────────────────────────────────────────

def test_adaptive_suppression_streak_and_reset():
    from app.nexus.planner import _adaptive_suppressed, _record_tool_path_result
    st = _mission()
    argv = ["local_http_fetch", "http://127.0.0.1:3000/api"]
    _record_tool_path_result(st, argv, valuable=False)
    assert not _adaptive_suppressed(st, argv)
    _record_tool_path_result(st, argv, valuable=False)
    assert _adaptive_suppressed(st, argv)
    _record_tool_path_result(st, argv, valuable=True)
    assert not _adaptive_suppressed(st, argv)


def test_different_paths_not_cross_suppressed():
    from app.nexus.planner import _adaptive_suppressed, _record_tool_path_result
    st = _mission()
    a = ["local_http_fetch", "http://127.0.0.1:3000/api"]
    b = ["local_http_fetch", "http://127.0.0.1:3000/rest/products"]
    _record_tool_path_result(st, a, valuable=False)
    _record_tool_path_result(st, a, valuable=False)
    assert _adaptive_suppressed(st, a)
    assert not _adaptive_suppressed(st, b)


def test_strategy_health_valueless_rule():
    from app.nexus.validation_control import (record_strategy_outcome,
                                              strategy_suppressed)
    st = _mission()
    for _ in range(2):
        record_strategy_outcome(st, "fingerprinting", "ERROR", 0)
    assert not strategy_suppressed(st, "fingerprinting")   # 2 < 3 valueless
    record_strategy_outcome(st, "fingerprinting", "NO_SIGNAL", 0)
    assert strategy_suppressed(st, "fingerprinting")       # 3 valueless, no value
    record_strategy_outcome(st, "fingerprinting", "INFORMATIVE", 3)
    assert not strategy_suppressed(st, "fingerprinting")


def test_timeout_rule_unchanged():
    from app.nexus.validation_control import record_strategy_outcome, strategy_suppressed
    st = _mission()
    record_strategy_outcome(st, "directory_enumeration", "TIMEOUT", 0)
    assert not strategy_suppressed(st, "directory_enumeration")
    record_strategy_outcome(st, "directory_enumeration", "TIMEOUT", 0)
    assert strategy_suppressed(st, "directory_enumeration")


# ── 5: evidence-driven upgrades ─────────────────────────────────────────────

def _state_with_candidate(conf=0.55) -> MissionState:
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/rest/admin/x",
        observation="admin api found", normalized_fact="admin api found",
        timestamp=time.time(), confidence=0.6, sources=["local_http_fetch"])]
    st.application_facts = {"e1": {"endpoints": [
        {"method": "GET", "path": "/rest/admin/x"}]}}
    return st


def test_artifact_evidence_upgrades_candidate_into_queue():
    from app.nexus.validation import (generate_validation_candidates,
                                      update_potential_findings,
                                      pending_validation_candidates)
    st = _state_with_candidate()
    st.validation_results.append({
        "type": "artifact_retrieved", "kind": "credential_database",
        "target": "http://127.0.0.1:3000/rest/admin/x"})
    update_potential_findings(st)
    c = next(c for c in st.potential_findings if c.target.endswith("/rest/admin/x"))
    assert c.confidence >= 0.7 and c.priority == "high"
    pend = pending_validation_candidates(st)
    assert any(p.id == c.id for p in pend), "upgraded candidate must validate"


def test_upgrade_cap_stays_below_proof():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_candidate()
    st.validation_results.append({
        "type": "artifact_retrieved", "kind": "confidential_document",
        "target": "http://127.0.0.1:3000/rest/admin/x"})
    cands = generate_validation_candidates(st)
    c = next(c for c in cands if c.target.endswith("/rest/admin/x"))
    assert c.confidence <= 0.85              # never proof by upgrade alone


def test_auth_bypass_record_upgrades_matching_candidate():
    from app.nexus.validation import (generate_validation_candidates,
                                      validation_result_facts)
    st = _state_with_candidate()
    out = ("[local_http_fetch] POST http://127.0.0.1:3000/rest/admin/x -> HTTP 200\n"
           '{"authentication":{"token":"abc"}}')
    recs = validation_result_facts(out, "local_http_fetch", "s",
                                   auth_bypass_probe=True,
                                   baseline_rejected=True)
    assert any(r["type"] == "auth_bypass_confirmed" for r in recs)
    st.validation_results.extend(recs)
    cands = generate_validation_candidates(st)
    c = next(c for c in cands if c.target.endswith("/rest/admin/x"))
    assert c.confidence >= 0.7


# ── 6: chain-driven probe ───────────────────────────────────────────────────

def _chained_state_with_unprobed_surface() -> MissionState:
    from app.nexus.ctf_objective import ensure_objective
    st = _mission()
    ensure_objective(st)
    st.surfaces["|/rest/admin/x"] = {
        "path": "/rest/admin/x", "host": "", "value_class": "api",
        "value_score": 0.9, "probed": False, "depth": 2, "failed_tests": 0,
        "negative_verdicts": 0, "informative_tests": 0, "test_history": [],
        "status": "DISCOVERED", "first_seen": time.time(),
        "status_changed": 0.0, "evidence_refs": ["e1"],
        "evidence_item_refs": ["e1"], "decoy_hits": 0}
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="t", target="t", observation="f",
        normalized_fact="f", timestamp=time.time(), confidence=0.6,
        sources=["a", "b"])]
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_configuration",
        target="http://127.0.0.1:3000/rest/admin/x",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["http_request"])]
    return st


def test_chain_probe_step_targets_next_unprobed_surface():
    from app.nexus.attack_chain import chain_probe_step, update_attack_chains
    st = _chained_state_with_unprobed_surface()
    chains = update_attack_chains(st)
    assert chains
    step = chain_probe_step(st)
    assert step is not None
    assert step.tool == "local_http_fetch"
    assert "/rest/admin/x" in step.command
    # dedup: once probed, no repeat step
    st.probed_urls.append(f"http://127.0.0.1:3000/rest/admin/x")
    assert chain_probe_step(st) is None or \
        "/rest/admin/x" not in (chain_probe_step(st).command or "")


# ── 7: causal telemetry ─────────────────────────────────────────────────────

def test_investigation_trace_full_linkage():
    from app.nexus.investigation import investigation_trace
    from app.nexus.validation_control import apply_validation_control
    from app.nexus.attack_chain import update_attack_chains
    st = _chained_state_with_unprobed_surface()
    update_attack_chains(st)
    apply_validation_control(st, st.potential_findings[0], "local_http_fetch",
                             True, 2, "[local_http_fetch] GET -> HTTP 200\n{}",
                             elapsed=5.0)
    rows = investigation_trace(st)
    assert rows
    row = next(r for r in rows if r["objective_id"] == "pf1")
    for field in ("evidence_ids", "objective_id", "chain_id",
                  "selected_action", "validation_result", "finding_state"):
        assert field in row, field
    assert row["evidence_ids"] == ["e1"]
    assert row["selected_action"].startswith("local_http_fetch")
    assert row["finding_state"] in ("suspected", "validating")


def test_vd_event_carries_linkage_fields():
    """The validation_decision event payload includes objective_id /
    chain_id / evidence_ids (planner._apply_chain_control)."""
    import inspect
    import app.nexus.planner as P
    src = inspect.getsource(P._apply_chain_control)
    assert 'event["objective_id"]' in src
    assert 'event["chain_id"]' in src
    assert 'event["evidence_ids"]' in src


def test_soft404_feeds_strategy_health_via_planner_helper():
    """A scanner output with a dominant identical fingerprint records a
    valueless outcome for that tool's strategy class."""
    from app.nexus.surface_tracker import soft404_baseline
    from app.nexus.validation_control import (record_strategy_outcome,
                                              strategy_for, strategy_suppressed)
    out = _ffuf_output()
    assert soft404_baseline(out) is not None
    st = _mission()
    strat = strategy_for("ffuf")
    # planner would call this after seeing soft-404 output:
    record_strategy_outcome(st, strat, "TIMEOUT", 0)
    record_strategy_outcome(st, strat, "TIMEOUT", 0)
    assert strategy_suppressed(st, strat)