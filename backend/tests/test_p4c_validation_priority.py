"""P4-C: Validation-first mission efficiency regressions.

Tests the P4-C deliverables:

  1. potential finding creation
  2. validation priority escalation (phase transitions)
  3. validation budget reservation (configurable allocation)
  4. long-running tool budget (bounded per-tool execution)
  5. candidate generation (structured validation candidates)
  6. planner receives potential findings (reflection prompt)
  7. confirmed finding stops unnecessary exploration
  8. incomplete mission remains incomplete
  9. no security-gate bypass for validation steps
  10. time-budget handling

All tests use mocks only — no network access, no tool execution.
"""
import asyncio
import time

import pytest

from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
from app.nexus.execution_outcome import MissionContext


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


def _mission(goal="Find and validate the intentionally vulnerable component",
             target="127.0.0.1:5000", **kw):
    from app.nexus.models import MissionState
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 180.0)
    return MissionState(goal=goal, target=target, **kw)


def _state_with_evidence(facts_tool_tuples, **kw):
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission(**kw)
    store = EvidenceStore()
    for i, (tool, fact) in enumerate(facts_tool_tuples, start=1):
        store.add(str(i), tool, st.target or "127.0.0.1", [fact])
    sync_state_evidence(st, store)
    return st


# ── 1. Potential finding creation ─────────────────────────────────────────────

def test_potential_finding_created_from_endpoint_evidence():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_evidence([
        ("ffuf", "ffuf found login path /login status: 200"),
    ])
    pfs = generate_validation_candidates(st)
    assert pfs, "endpoint evidence must produce a potential finding"
    pf = pfs[0]
    assert pf.category == "web_authentication"
    assert "login" in pf.target
    assert pf.evidence_refs == ["e1"]
    assert pf.confidence >= 0.5
    assert pf.validation_candidates, "approved capability classes must be listed"
    assert pf.priority in ("low", "medium", "high")


def test_potential_finding_created_from_sql_evidence():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_evidence([
        ("nmap", "port 5000 open: running http server"),
        ("local_http_fetch", "sql injection attempt returned HTTP 200 on /login"),
    ])
    pfs = generate_validation_candidates(st)
    cats = {pf.category for pf in pfs}
    assert "sql_injection" in cats
    sql = [pf for pf in pfs if pf.category == "sql_injection"][0]
    assert sql.confidence >= 0.5
    assert sql.priority in ("medium", "high")


def test_potential_finding_requires_evidence():
    from app.nexus.validation import generate_validation_candidates
    st = _mission()
    assert generate_validation_candidates(st) == []


# ── 2. Validation priority escalation ─────────────────────────────────────────

def test_validation_phase_escalates_on_confidence_threshold():
    from app.nexus.validation import (
        PHASE_RANK, update_objective_phase, update_potential_findings,
    )
    st = _state_with_evidence([
        ("ffuf", "ffuf found login path /login status: 200"),
        ("whatweb", "service identified as werkzeug 3.1.5 on 127.0.0.1:5000"),
    ])
    assert update_objective_phase(st) == "ENUMERATION"  # endpoint evidence, no candidates yet
    update_potential_findings(st)
    phase = update_objective_phase(st)
    assert phase in ("HYPOTHESIS", "VALIDATION")
    # a candidate at/above the threshold forces VALIDATION
    st.potential_findings[0].confidence = 0.9
    assert update_objective_phase(st) == "VALIDATION"
    assert PHASE_RANK["VALIDATION"] > PHASE_RANK["HYPOTHESIS"]
    assert PHASE_RANK["CONFIRMATION"] > PHASE_RANK["VALIDATION"]


def test_confirmation_phase_outranks_validation():
    """RULE 3: phase advances to CONFIRMATION only when the finding has
    validator provenance (an evidence item that carries a non-empty
    ``validator_id``). Without it, the finding stays SUSPECTED even when
    proof-grade positive text is present."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.models import Finding
    from app.nexus.validation import update_objective_phase
    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Wire validator provenance (the canonical flag-capture validator).
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    st.potential_findings = []
    st.findings = [Finding(
        id="f1", title="SQL injection confirmed", category="vulnerability",
        affected_asset="127.0.0.1:5000", severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed",
        validator_id="flag_capture",
        validation_evidence_refs=["e1"])]
    assert update_objective_phase(st) == "CONFIRMATION"


# ── 3. Validation budget reservation ──────────────────────────────────────────

def test_budget_allocation_is_configurable_and_reserves_validation():
    from app.nexus.validation import phase_allocation, phase_budget
    alloc = phase_allocation()
    assert set(alloc) >= {"RECON", "ENUMERATION", "VALIDATION", "REPORT"}
    assert abs(sum(alloc.values()) - 1.0) < 0.001
    assert alloc["VALIDATION"] >= 0.30, "validation must get the largest reserve"
    assert alloc["REPORT"] >= 0.05
    st = _mission()
    assert abs(phase_budget(st, "VALIDATION") - st.max_duration * alloc["VALIDATION"]) < 1e-6
    assert abs(phase_budget(st, "REPORT") - st.max_duration * alloc["REPORT"]) < 1e-6


def test_phase_time_accounting_consumes_reserved_budget():
    from app.nexus.validation import phase_time_used
    st = _mission()
    st.phase_times["RECON"] = 30.0
    assert phase_time_used(st, "RECON") == 30.0


# ── 4. Long-running tool budget ───────────────────────────────────────────────

def test_tool_time_budget_capped_by_config():
    from app.core.config import TOOL_MAX_EXECUTION_SECONDS
    from app.nexus.validation import tool_time_budget
    st = _mission()
    assert tool_time_budget(st, "nuclei") <= TOOL_MAX_EXECUTION_SECONDS
    # nearly exhausted mission -> remaining minus reserve shrinks the budget
    st.start_time = time.time() - 170.0
    assert tool_time_budget(st, "nuclei") < TOOL_MAX_EXECUTION_SECONDS


def test_estimated_cost_from_history():
    from app.nexus.validation import estimated_next_step_cost
    from app.core.config import ESTIMATED_STEP_COST_DEFAULT
    st = _mission()
    assert estimated_next_step_cost(st, "nuclei") == ESTIMATED_STEP_COST_DEFAULT
    st.tool_attempts["nuclei"] = 2
    st.tool_durations["nuclei"] = 80.0
    assert estimated_next_step_cost(st, "nuclei") == 40.0


def test_tool_budget_refuses_step_before_execution(monkeypatch):
    """A tool that would exceed the per-tool cap never reaches the gate."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    gate_calls = {"n": 0}

    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    from app.core.config import TOOL_MAX_EXECUTION_SECONDS

    planner = MissionPlanner()
    st = _mission()
    st.tool_attempts["nuclei"] = 1
    st.tool_durations["nuclei"] = TOOL_MAX_EXECUTION_SECONDS - 1.0
    st.steps.append(MissionStep(id=1, description="scan",
                                tool="nuclei", command="nuclei -u http://127.0.0.1:5000 -silent"))
    _run(planner.execute_step(st.steps[0], st))
    step = st.steps[0]
    assert step.status == "failed"
    assert step.outcome["policy_rule"] == "TIME_BUDGET"
    assert step.outcome["failure_type"] == "TIMEOUT"
    assert "[TIME BUDGET]" in (step.output or "")
    assert gate_calls["n"] == 0                     # never executed
    assert st.failed_commands[0].startswith("nuclei")  # reflection hard-block memory


# ── 5. Candidate generation ───────────────────────────────────────────────────

def test_validation_candidates_reference_classes_not_tool_names():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_evidence([
        ("ffuf", "ffuf found login path /login status: 200"),
    ])
    pfs = generate_validation_candidates(st)
    pf = pfs[0]
    assert pf.validation_candidates, "candidates must list approved classes"
    from app.nexus.capabilities import CATEGORY_LABELS
    labels = set(CATEGORY_LABELS.values())
    for label in pf.validation_candidates:
        assert label in labels, f"'{label}' must be an approved capability class label"
        assert "sqlmap" not in label


def test_candidate_for_login_endpoint_includes_http_request_class():
    from app.nexus.validation import generate_validation_candidates
    st = _state_with_evidence([
        ("ffuf", "ffuf found login path /login status: 200"),
    ])
    pf = generate_validation_candidates(st)[0]
    assert any("HTTP request/response" in c for c in pf.validation_candidates)


# ── 6. Planner receives potential findings ────────────────────────────────────

def test_reflection_prompt_contains_potential_findings_and_budget(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    captured = {}

    async def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        return schema_cls(
            mission_complete=False, reasoning="validate the login form", new_steps=[],
            decision="continue", next_capability="local_http_fetch",
            arguments=["-m", "POST", "--data", "username=' OR '1'='1&password=x",
                       "http://127.0.0.1:5000/login"],
            objective="validate sql injection on /login",
            expected_evidence="auth bypass status",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    from app.nexus.validation import update_potential_findings, update_objective_phase
    update_potential_findings(st)
    update_objective_phase(st)
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done",
                                output="port 5000 open"))
    _run(planner.reflect(st))
    prompt = captured["prompt"]
    assert "CURRENT OBJECTIVE PHASE" in prompt
    assert "POTENTIAL FINDINGS" in prompt
    assert "BUDGET STATUS" in prompt
    assert "remaining mission time" in prompt
    assert "VALIDATION-FIRST RULES" in prompt


def test_execute_step_populates_potential_findings(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())

    async def stub_gate(req, **kw):
        return {"returncode": 0,
                "stdout": "[local_http_fetch] POST http://127.0.0.1:5000/login -> HTTP 200\n"
                          "Authenticated: user admin secret TGT-B-FLAG-p4-sqli-read-only",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    async def fake_observe(*a, **kw):
        return ["login form accepted SQL injection payload"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    st.steps.append(MissionStep(
        id=1, description="validate login", tool="local_http_fetch",
        command="local_http_fetch -m POST --data \"username=' OR '1'='1\" http://127.0.0.1:5000/login"))
    _run(planner.execute_step(st.steps[0], st))
    assert st.potential_findings, "observe must create potential findings"
    assert st.objective_phase in ("HYPOTHESIS", "VALIDATION", "CONFIRMATION")
    assert "TGT-B-FLAG-p4-sqli-read-only" in st.flags_captured


# ── 7. Confirmed finding stops unnecessary exploration ────────────────────────

def test_reflect_completes_immediately_on_confirmed_vulnerability(monkeypatch):
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep, Finding

    def boom(*a, **kw):
        raise AssertionError("model must not be consulted after confirmation")
    monkeypatch.setattr("app.nexus.planner.generate_validated", boom)
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", boom)

    planner = MissionPlanner()
    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Wire validator provenance so the finding is "really" confirmed.
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    st.findings = [Finding(
        id="f1", title="SQL injection confirmed on /login", category="vulnerability",
        affected_asset="127.0.0.1:5000", severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed",
        validator_id="flag_capture", validation_evidence_refs=["e1"])]
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done"))
    done = _run(planner.reflect(st))
    assert done is True
    assert st.status == "complete"
    assert st.stopped_reason == "vulnerability_confirmed"
    assert st.objective_phase == "CONFIRMATION"


def test_run_mission_stops_execution_on_confirmed_vulnerability(monkeypatch):
    """No tool executes once a vulnerability is confirmed — even with time
    and steps remaining."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep, Finding

    gate_calls = {"n": 0}

    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        return {"returncode": 0, "stdout": "x", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)

    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Wire validator provenance (RULE 3).
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    st.findings = [Finding(
        id="f1", title="SQL injection confirmed", category="vulnerability",
        affected_asset="127.0.0.1:5000", severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed",
        validator_id="flag_capture", validation_evidence_refs=["e1"])]
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1"),
                MissionStep(id=2, description="scan2", tool="whatweb",
                            command="whatweb -a 3 http://127.0.0.1:5000")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "vulnerability_confirmed"
    assert gate_calls["n"] == 0                      # nothing executed


def test_run_mission_inserts_cheap_probe_before_scanner(monkeypatch):
    """In HYPOTHESIS/VALIDATION a cheap HTTP probe of the top finding is
    inserted ahead of long-running scanner steps, and runs first."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep, PotentialFinding

    gate_calls = []

    async def stub_gate(req, **kw):
        gate_calls.append(" ".join(req.argv) if req.argv else "")
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return ["probe reached target, login form present"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="keep validating", new_steps=[],
            decision="continue", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    st = _mission()
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_authentication",
        target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)"],
        priority="medium")]
    st.objective_phase = "VALIDATION"
    st.steps = [MissionStep(id=1, description="scan", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:5000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert gate_calls[0].startswith("local_http_fetch")   # probe ran first
    assert "http://127.0.0.1:5000/login" in gate_calls[0]  # probes the finding target
    assert result["status"] in ("complete", "incomplete")


# ── 8. Incomplete mission remains incomplete ──────────────────────────────────

def test_raw_output_endpoint_facts_are_deterministic():
    """Endpoints in raw tool output produce candidate targets without any
    LLM observer — the login form path must not depend on observer wording."""
    from app.nexus.validation import (
        extract_endpoint_facts, generate_validation_candidates,
    )
    from app.nexus.models import EvidenceItem

    out = ("<form method='post' action='/login'><input name='username'>"
           "<p>Powered by <a href='/api/version'>version info</a></p>")
    facts = extract_endpoint_facts(out, "local_http_fetch")
    assert any("'/login'" in f for f in facts)

    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="e1", observation=facts[0], normalized_fact=facts[0],
        target="127.0.0.1:5000",
        source_tool="local_http_fetch", sources=["local_http_fetch"],
        confidence=0.85, timestamp=time.time())]
    pfs = generate_validation_candidates(st)
    auth = [pf for pf in pfs if pf.category == "web_authentication"]
    assert auth, "login endpoint must yield a web_authentication candidate"
    assert any("login" in pf.target for pf in auth)
    assert auth[0].confidence >= 0.5   # "found" bump pushes past threshold


def test_validation_result_facts_are_deterministic():
    """A captured flag in raw tool output must yield a structured record whose
    fact carries the synthesis "flag"/"validated" keyword — the CONFIRMED
    status must not depend on observer wording."""
    from app.nexus.validation import validation_result_facts

    out = ("[local_http_fetch] POST http://127.0.0.1:5000/login -> HTTP 200\n"
           "<h1>Authenticated</h1><ul><li>user admin secret "
           "TGT-B-FLAG-p4-sqli-read-only</li></ul>")
    recs = validation_result_facts(out, "local_http_fetch")
    assert len(recs) == 1
    rec = recs[0]
    assert rec["type"] == "flag_captured"
    assert rec["flag"] == "TGT-B-FLAG-p4-sqli-read-only"
    assert rec["source_tool"] == "local_http_fetch"
    assert "flag" in rec["fact"] and "TGT-B-FLAG-p4-sqli-read-only" in rec["fact"]
    # no flag -> no record
    assert not validation_result_facts(
        "[local_http_fetch] POST http://127.0.0.1:5000/login -> HTTP 401", "local_http_fetch")
    # dedup-safe: repeated flag token yields one record
    assert len(validation_result_facts(out + "\n" + out, "local_http_fetch")) == 1


def test_run_mission_inserts_post_validation_after_probe(monkeypatch):
    """Once an auth endpoint is probed (GET done) and the phase is VALIDATION,
    the planner inserts a POST form-validation step ahead of the next scanner —
    validation outranks further scanning."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep, PotentialFinding

    gate_calls = []

    async def stub_gate(req, **kw):
        cmd = " ".join(req.argv) if req.argv else ""
        gate_calls.append(cmd)
        if "-m POST" in cmd:
            return {"returncode": 0,
                    "stdout": "[local_http_fetch] POST http://127.0.0.1:5000/login -> HTTP 200\n"
                              "Authenticated: admin TGT-B-FLAG-p4-sqli-read-only",
                    "stderr": "", "error": None}
        return {"returncode": 0, "stdout": "port 5000 open", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return ["login form present, credential check bypassed, flag captured"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    st = _mission()
    st.objective_phase = "VALIDATION"
    st.probed_urls = ["http://127.0.0.1:5000/login"]
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_authentication",
        target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)"],
        priority="medium")]
    st.steps = [MissionStep(id=1, description="scan", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:5000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert gate_calls and "-m POST" in gate_calls[0]
    assert "login" in gate_calls[0]
    assert "TGT-B-FLAG-p4-sqli-read-only" in st.flags_captured


def test_reflection_completion_blocked_while_finding_unvalidated(monkeypatch):
    """Reflection claiming mission_complete is overridden while a high-confidence
    potential finding is unvalidated: a validation step is appended instead of
    completing."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep, PotentialFinding

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=True, reasoning="objective done", new_steps=[],
            decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    st.potential_findings = [PotentialFinding(
        id="pf1", category="sql_injection", target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.65,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)",
                               "Web vulnerability scanning"],
        priority="medium")]
    st.steps = [MissionStep(id=1, description="x", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    done = _run(planner.reflect(st))
    assert done is False                       # not complete
    assert st.status != "complete"
    added = st.steps[-1]
    assert added.tool == "local_http_fetch"    # first untried approved class
    assert "http://127.0.0.1:5000/login" in added.command
    assert st.objective_phase == "VALIDATION"


def test_reflection_completion_allowed_when_classes_exhausted(monkeypatch):
    """Once every approved validation capability has been attempted, reflection
    may complete even without a confirmed finding."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep, PotentialFinding

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=True, reasoning="all validation exhausted",
            new_steps=[], decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    st.potential_findings = [PotentialFinding(
        id="pf1", category="sql_injection", target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.65,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)",
                               "Web vulnerability scanning"],
        priority="medium")]
    st.steps = [MissionStep(id=1, description="x", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    st.tool_attempts = {t: 1 for t in (
        "local_http_fetch", "curl", "wget",                  # http_request
        "sqlmap", "nuclei", "nikto", "dalfox", "wpscan",     # web_vuln
        "ffuf", "dirsearch", "gobuster", "dirb",             # http_enumeration
        "feroxbuster", "wfuzz", "dirbuster", "katana",
        "hydra", "medusa", "ncrack", "john", "hashcat",      # credential_cracking
    )}
    st.failed_commands = [
        "local_http_fetch -m POST --data \"username=' OR '1'='1\" http://127.0.0.1:5000/login",
        "local_http_fetch http://127.0.0.1:5000/login",
    ]
    # P18 (C1): payload variants — exhaustion requires every variant tried
    _pl = [
        '{"email":"\' OR true--","password":"x"}',
        '{"email":"admin@juice-sh.op\'--","password":"x"}',
        '{"email":"admin\'--","password":"x"}',
        '{"username":"admin\'--","password":"x"}',
        '{"username":"\' OR 1=1--","password":"x"}',
        "username=admin%27--&password=x",
        "email=admin%40test.internal%27--&password=x",
        "username=' OR '1'='1",
        "user=' OR 1=1--&pass=x",
    ]
    st.failed_commands += [
        'local_http_fetch -m POST --data "%s" http://127.0.0.1:5000/login' % (
            _p.replace('"', '\\"'))
        for _p in _pl]
    done = _run(planner.reflect(st))
    assert done is True                        # the mission may END...
    # P5c truthfulness: ending is not the same as succeeding. The goal
    # explicitly requires validating the vulnerability; no confirmed
    # vulnerability exists, so the reflection's "complete" claim is overridden
    # by the deterministic objective gate — the mission ends INCOMPLETE.
    assert st.status == "incomplete"
    assert st.stopped_reason == "objective_not_met"


def test_run_mission_without_confirmation_stays_incomplete(monkeypatch):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep

    async def stub_gate(req, **kw):
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return None                                 # model unavailable -> no steps
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    # Suppress P47 bootstrap so only the queued nmap step executes.
    monkeypatch.setattr("app.nexus.planner.cheap_validation_probe",
                        lambda state: None)
    monkeypatch.setattr("app.nexus.attack_chain.chain_probe_step",
                        lambda state: None)

    st = _mission()
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] == "incomplete"
    # plateau is a valid termination when the plan is exhausted and no new steps
    # are proposed (model unavailable -> reflection yields nothing).
    assert result["stopped_reason"] in ("plan_exhausted", "time_budget", "plateau")


# ── 9. No security-gate bypass ────────────────────────────────────────────────

def test_validation_step_still_passes_gate_validation(monkeypatch):
    """A validation capability with an invalid invocation is denied by the
    gate exactly like any other step — no shortcut for validation."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    gate_calls = {"n": 0}

    def fake_validate(req):
        if "--data" in req.argv and "username" in " ".join(req.argv):
            raise GateDenied("Flag not allowed for sqlmap: --data")
        return _StubValid()
    monkeypatch.setattr("app.nexus.planner.validate_exec_request", fake_validate)
    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)

    planner = MissionPlanner()
    st = _mission()
    st.steps.append(MissionStep(
        id=1, description="sqlmap validation", tool="sqlmap",
        command="sqlmap -u http://127.0.0.1:5000/login --data \"username=x\" --batch --level 1"))
    _run(planner.execute_step(st.steps[0], st))
    step = st.steps[0]
    assert step.status == "failed"
    assert step.outcome["policy_rule"] == "TOOL_FLAG_UNKNOWN"
    assert step.outcome["retryable"] is True          # repair allowed, gate unchanged
    assert gate_calls["n"] == 0                        # denied before execution


def test_unknown_validation_tool_rejected_before_execution(monkeypatch):
    """The AI can not invent tool names even for validation."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    gate_calls = {"n": 0}
    validate_calls = {"n": 0}

    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: validate_calls.__setitem__("n", validate_calls["n"] + 1) or _StubValid())

    planner = MissionPlanner()
    st = _mission()
    st.steps.append(MissionStep(id=1, description="invented tool",
                                tool="sqli_hammer",
                                command="sqli_hammer -u http://127.0.0.1:5000/login"))
    _run(planner.execute_step(st.steps[0], st))
    step = st.steps[0]
    assert step.status == "failed"
    assert step.outcome["policy_rule"] == "UNKNOWN_TOOL"
    assert gate_calls["n"] == 0
    assert validate_calls["n"] == 0


# ── 10. Time-budget handling ──────────────────────────────────────────────────

def test_remaining_mission_time_and_refusal_on_low_remaining():
    from app.nexus.validation import (
        remaining_mission_time, tool_budget_check, tool_time_budget, report_reserve,
    )
    st = _mission()
    st.start_time = time.time() - 160.0
    assert remaining_mission_time(st) < 21.0
    remaining = remaining_mission_time(st)
    assert tool_time_budget(st, "nuclei") <= max(0.0, remaining - report_reserve(st))
    ok, reason = tool_budget_check(st, "nuclei")
    if not ok:
        assert "exceeds" in reason or "budget" in reason


def test_run_mission_budget_expiry_marks_incomplete(monkeypatch):
    """Exhausting the time budget yields incomplete/time_budget, not complete."""
    import app.nexus.planner as planner_mod
    from app.nexus.models import MissionStep

    gate_calls = {"n": 0}
    clock_offset = {"sec": 0.0}

    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        # Simulate slow tool execution exhausting remaining mission budget
        clock_offset["sec"] += 150.0
        return {"returncode": 0, "stdout": "port 5000 open", "stderr": "", "error": None}
    monkeypatch.setattr(planner_mod, "exec_gate", stub_gate)
    monkeypatch.setattr(planner_mod, "validate_exec_request", lambda req: _StubValid())

    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)

    fact_n = {"n": 0}

    async def fake_observe(*a, **kw):
        fact_n["n"] += 1
        return [f"unique endpoint fact {fact_n['n']}"]

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="continue", new_steps=[],
            decision="continue", next_capability="nmap", arguments=[],
            objective="more recon", expected_evidence="more",
        )
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr(planner_mod, "observe", fake_observe)
    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)
    monkeypatch.setattr(planner_mod, "generate_ai_response", fake_air)
    monkeypatch.setattr(planner_mod, "route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr(planner_mod, "get_model_name", lambda m: "test-model")

    st = _mission(start_time=time.time())
    st.steps = [
        MissionStep(id=1, description="scan", tool="nmap",
                    command="nmap -sV 127.0.0.1"),
        MissionStep(id=2, description="banner", tool="whatweb",
                    command="whatweb http://127.0.0.1:5000"),
    ]

    real_time = planner_mod.time.time

    def fake_time():
        return real_time() + clock_offset["sec"]
    monkeypatch.setattr(planner_mod.time, "time", fake_time)

    result = _run(planner_mod.run_mission("assess the service", "127.0.0.1:5000",
                                          initial_state=st))
    assert result["status"] == "incomplete"
    assert result["stopped_reason"] == "time_budget"
    assert result["iteration"] == 1
    assert gate_calls["n"] == 1                   # exactly one step ran before budget


def test_budget_status_exposed_to_reflection(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    captured = {}

    async def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        return schema_cls(
            mission_complete=False, reasoning="continue", new_steps=[],
            decision="continue", next_capability="nmap", arguments=[],
            objective="more recon", expected_evidence="more",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done",
                                output="port 5000 open"))
    _run(planner.reflect(st))
    prompt = captured["prompt"]
    assert "remaining mission time" in prompt
    assert "per-tool cap" in prompt
    assert "reporting reserve" in prompt


# ── 10. Anti-false-positive: confirmation requires POSITIVE proof ─────────────

def _confirmed_finding(evidence_fact=None, refs=None):
    """State with one confirmed vulnerability finding whose evidence item
    carries the given fact (bound through evidence_refs=["e1"])."""
    from app.nexus.models import Finding
    fact = evidence_fact or "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"
    st = _state_with_evidence([("local_http_fetch", fact)])
    st.findings = [Finding(
        id="f1", title="Potential SQL issue on 127.0.0.1:5000",
        category="vulnerability", affected_asset="127.0.0.1:5000",
        severity="high", confidence=0.9,
        evidence_refs=list(refs or ["e1"]), validation_status="confirmed")]
    return st


def test_afp_negative_nmap_confirmed_phrase_is_not_proof():
    """TEST 1: 'no known cve was confirmed by nmap' must NEVER confirm."""
    from app.nexus.validation import confirmed_vulnerability
    st = _confirmed_finding(evidence_fact="no known cve was confirmed by nmap")
    assert confirmed_vulnerability(st) is None


def test_afp_negative_bypass_demonstration_is_not_proof():
    """TEST 2: 'no authentication bypass was demonstrated' must NOT confirm."""
    from app.nexus.validation import confirmed_vulnerability
    st = _confirmed_finding(evidence_fact="no authentication bypass was demonstrated")
    assert confirmed_vulnerability(st) is None


def test_afp_positive_bypass_alone_is_not_proof():
    """RULE 3: 'authentication bypassed successfully' is positive proof-grade
    but the CONFIRMED gate ALSO requires validator provenance — without it
    the finding stays at SUSPECTED."""
    from app.nexus.validation import confirmed_vulnerability
    st = _confirmed_finding(evidence_fact="authentication bypassed successfully")
    assert confirmed_vulnerability(st) is None, (
        "validator provenance is required to confirm a finding"
    )


def test_afp_exploit_with_flag_alone_is_not_proof():
    """RULE 3: a captured flag is positive proof but the CONFIRMED gate
    ALSO requires validator provenance — without it the finding stays at
    SUSPECTED. The free-text 'exploit succeeded and ... captured' is
    insufficient on its own."""
    from app.nexus.validation import confirmed_vulnerability
    st = _confirmed_finding(
        evidence_fact="exploit succeeded and benchmark flag captured: TGT-B-FLAG-p4-sqli-read-only")
    assert confirmed_vulnerability(st) is None, (
        "validator provenance is required to confirm a finding"
    )


def test_afp_flag_in_unreferenced_evidence_is_not_proof():
    """TEST 5: a flag in an evidence item the finding does NOT reference must
    not confirm the finding."""
    from app.nexus.models import Finding
    from app.nexus.validation import confirmed_vulnerability
    st = _state_with_evidence([
        ("nmap", "port 5000 open: running http server"),
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    st.findings = [Finding(
        id="f1", title="Potential SQL issue on 127.0.0.1:5000",
        category="vulnerability", affected_asset="127.0.0.1:5000",
        severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed")]
    assert confirmed_vulnerability(st) is None   # flag lives on item "2", not referenced


def test_afp_high_confidence_without_proof_stays_incomplete(monkeypatch):
    """TEST 6: a potential finding at high confidence with no proof-grade
    evidence must NOT confirm — the mission remains incomplete."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep, PotentialFinding

    async def stub_gate(req, **kw):
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return ["no known cve was confirmed by nmap"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="keep scanning", new_steps=[],
            decision="continue", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    st = _mission()
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_authentication",
        target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.95,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)"],
        priority="high")]
    st.objective_phase = "VALIDATION"
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] == "incomplete"
    assert result["stopped_reason"] != "vulnerability_confirmed"
    assert not any(f["validation_status"] == "confirmed" for f in result["findings"])


def test_afp_negative_sentence_with_confirmed_never_triggers():
    """TEST 8: a negative sentence containing the word 'confirmed' must never
    trigger confirmation — neither in synthesis nor in the mission gate."""
    from app.nexus.validation import confirmed_vulnerability, fact_is_proof_grade
    from app.nexus.synthesis import synthesize_findings, _marker_verified
    for neg in (
        "no known cve was confirmed by nmap",
        "the scanner confirmed no vulnerability on the target",
        "could not confirm any authentication bypass",
        "no evidence of exploitation could confirm the issue",
    ):
        assert not fact_is_proof_grade(neg), neg
        assert not _marker_verified(neg), neg
    st = _state_with_evidence([
        ("nmap", "no known cve was confirmed by nmap"),
        ("local_http_fetch", "could not confirm any authentication bypass"),
    ])
    findings = synthesize_findings(st)
    assert not any(f.validation_status == "confirmed" for f in findings)
    assert confirmed_vulnerability(st) is None


def test_afp_mocked_reflection_no_false_confirm(monkeypatch):
    """Section 10 permanent regression: with 'nmap reports: no known cve was
    confirmed by nmap', there must be NO confirmed finding, NO
    vulnerability_confirmed stop, and NO confirmed entry in the report."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep

    async def stub_gate(req, **kw):
        return {"returncode": 0,
                "stdout": "Nmap scan report for localhost (127.0.0.1)\n"
                          "no known cve was confirmed by nmap",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return ["no known cve was confirmed by nmap"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="keep scanning", new_steps=[],
            decision="continue", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    st = _mission()
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["stopped_reason"] != "vulnerability_confirmed"
    assert not any(f["validation_status"] == "confirmed"
                   for f in result["findings"]
                   if f["category"] == "vulnerability")
    assert "[CONFIRMED]" not in (result["report"] or "")


# ── 11. Canonical validation-result contract (P4-C green-up) ─────────────────

def test_validation_result_facts_canonical_structure():
    """Every flag record is the canonical dict: type/flag/fact/source_tool/
    evidence_ref — one consistent structure everywhere."""
    from app.nexus.validation import validation_result_facts
    recs = validation_result_facts(
        "Authenticated: user admin secret TGT-B-FLAG-p4-sqli-read-only",
        "local_http_fetch", "step-9")
    assert len(recs) == 1
    rec = recs[0]
    assert set(rec) == {"type", "flag", "fact", "source_tool", "evidence_ref"}
    assert rec["type"] == "flag_captured"
    assert rec["flag"] == "TGT-B-FLAG-p4-sqli-read-only"
    assert rec["source_tool"] == "local_http_fetch"
    assert rec["evidence_ref"] == "step-9"
    assert "flag" in rec["fact"] and rec["flag"] in rec["fact"]


def test_flag_capture_creates_evidence_without_crash(monkeypatch):
    """P4-C green-up regression: the planner must never pass a dict where
    the EvidenceStore expects a string observation — a captured flag in tool
    output must produce evidence, a flag record, and no mission crash."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionStep
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())

    async def stub_gate(req, **kw):
        return {"returncode": 0,
                "stdout": "[local_http_fetch] POST http://127.0.0.1:5000/login -> HTTP 200\n"
                          "Authenticated: user admin secret TGT-B-FLAG-p4-sqli-read-only",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    async def fake_observe(*a, **kw):
        return ["login form accepted the payload"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = _mission()
    st.steps.append(MissionStep(
        id=1, description="validate login", tool="local_http_fetch",
        command="local_http_fetch -m POST --data \"username=' OR '1'='1\" http://127.0.0.1:5000/login"))
    _run(planner.execute_step(st.steps[0], st))
    step = st.steps[0]
    assert step.status == "done"
    # the deterministic validation fact is stored as a STRING observation
    facts = [i.normalized_fact for i in st.evidence_items]
    assert any("validation succeeded" in f and "flag" in f for f in facts)
    # flag captured + canonical record appended (with the step's evidence_ref)
    assert "TGT-B-FLAG-p4-sqli-read-only" in st.flags_captured
    recs = [r for r in st.validation_results if r.get("type") == "flag_captured"]
    assert recs and recs[0]["evidence_ref"] == "1"
    assert "value" not in recs[0]            # canonical key is "flag", not "value"
    assert recs[0]["flag"] == "TGT-B-FLAG-p4-sqli-read-only"


# ── 12. Synthesis confirmation requires POSITIVE proof, not just sources ─────

def test_synthesis_positive_proof_alone_is_not_confirmed():
    """RULE 3: a single positive proof-grade evidence item WITHOUT validator
    provenance is NOT sufficient to mark the finding CONFIRMED. The synthesis
    layer can only promote the finding when the bound evidence carries a
    non-empty ``validator_id``. This is what prevents the LLM observer from
    making up proof."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("local_http_fetch", "authentication bypassed successfully on /login"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category in ("vulnerability", "web_authentication")]
    assert vuln
    assert all(f.validation_status != "confirmed" for f in vuln), (
        "single positive proof without validator_id must NOT be confirmed"
    )


def test_synthesis_validator_provenance_allows_confirmation():
    """RULE 3: when a positive proof-grade evidence item carries
    ``validator_id`` (e.g. registered by a deterministic oracle), the
    finding IS allowed to reach CONFIRMED."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("local_http_fetch", "authentication bypass confirmed via differential"),
    ])
    # The deterministic flag-capture / differential validator is the ONLY
    # path that may set validator_id on a free-text fact.
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["authentication bypass confirmed via differential"],
              validator_id="auth_bypass_probe",
              validation_result="auth bypass confirmed")
    sync_state_evidence(st, store)
    vuln = [f for f in synthesize_findings(st) if f.category in ("vulnerability", "web_authentication")]
    assert vuln and any(f.validation_status == "confirmed" for f in vuln)


def test_synthesis_two_sources_without_proof_not_confirmed():
    """Multi-source corroboration without proof-grade wording AND without
    validator provenance must stay SUSPECTED — corroboration cannot
    manufacture confirmation."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("nmap", "potential sql injection observed on port 5000"),
        ("whatweb", "potential sql injection observed on port 5000"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category in ("vulnerability", "web_authentication")]
    assert vuln and all(f.validation_status == "suspected" for f in vuln)


def test_synthesis_two_sources_negated_language_not_confirmed():
    """A negated sentence corroborated by two tools must NOT confirm. The
    finding may be dropped entirely (RULE 2: negative evidence is not
    promoted) or stay at SUSPECTED. It is never CONFIRMED."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("nmap", "no known cve was confirmed by nmap"),
        ("local_http_fetch", "no known cve was confirmed by nmap"),
    ])
    findings = synthesize_findings(st)
    assert not any(f.validation_status == "confirmed" for f in findings)


def test_synthesis_deterministic_validation_fact_confirms():
    """RULE 3: a flag-capture fact is proof-grade by itself but RULE 3 also
    requires validator provenance — the synthesis layer treats the
    ``flag_capture`` validator as the canonical registration point so a
    captured flag DOES lead to CONFIRMED."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.validation import confirmed_vulnerability
    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Register the validator provenance for the bound evidence item so the
    # synthesis layer can promote the finding to CONFIRMED.
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    vuln = [f for f in synthesize_findings(st) if f.category in ("vulnerability", "web_authentication")]
    assert vuln and all(f.validation_status == "confirmed" for f in vuln)
    assert confirmed_vulnerability(st) is not None


# ════════════════════════════════════════════════════════════════════════════
# P4-C.2 — Validation scheduling
#
# An already-selected deterministic validation step must EXECUTE before the
# mission terminates: it runs immediately on insertion (no stranding behind
# the time-budget re-check or an LLM reflection cycle), outranks queued
# scanners, and is protected by a deterministic budget reservation that never
# touches the reporting reserve or any security boundary.
# ════════════════════════════════════════════════════════════════════════════

def _mission_mocks(monkeypatch):
    """Standard deterministic mission mocks (executor, gate validation, HITL
    approval, observer, reflection LLM). Returns a recorder dict:
    ``gate`` (executed argv strings), ``validated`` (gate-validated argv),
    ``approvals`` (HITL approval count), ``log`` (ordered event trace with
    ``("gate", cmd)`` and ``("reflect", "")`` entries)."""
    rec = {"gate": [], "validated": [], "approvals": 0, "log": []}

    async def stub_gate(req, **kw):
        cmd = " ".join(req.argv) if req.argv else ""
        rec["gate"].append(cmd)
        rec["log"].append(("gate", cmd))
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: rec["validated"].append(req.argv) or _StubValid())

    async def fake_approve(*a, **kw):
        rec["approvals"] += 1
        rec["log"].append(("approval", (a[0] if a else "")[:60]))
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        # NOTE: deliberately NOT "sql injection ..." (a verification marker
        # that would also lift the finding-derived root-scoped duplicate
        # candidate to the same confidence as the /login one, letting the
        # string sort pick root first). "sql endpoint ..." keeps the /login
        # candidate strictly above the root duplicate so the deterministic
        # POST validation targets /login.
        return ["sql endpoint /login found in probe output"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        rec["log"].append(("reflect", ""))
        return schema_cls(
            mission_complete=False, reasoning="keep validating", new_steps=[],
            decision="continue", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    monkeypatch.setattr("app.nexus.memory.store_technique", lambda **kw: None)
    # Suppress P47 web-discovery bootstrap so only the test-supplied steps run.
    monkeypatch.setattr("app.nexus.planner.cheap_validation_probe",
                        lambda state: None)
    monkeypatch.setattr("app.nexus.attack_chain.chain_probe_step",
                        lambda state: None)
    return rec


def _pending_login_mission():
    """MissionState in VALIDATION phase: high-confidence auth candidate on
    /login (unprobed) with a scanner (dirsearch) queued as the current step."""
    from app.nexus.models import MissionStep, PotentialFinding
    st = _mission()
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_authentication",
        target="http://127.0.0.1:5000/login",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["HTTP request/response (fetch pages, submit forms)"],
        priority="medium")]
    st.objective_phase = "VALIDATION"
    st.steps = [MissionStep(id=1, description="scan", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:5000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    return st


def test_inserted_validation_step_executes_immediately(monkeypatch):
    """A deterministically inserted validation step runs in the SAME iteration
    — the top-of-loop time-budget check can no longer strand it between
    insertion and execution."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _pending_login_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                     initial_state=st))
    assert rec["gate"], "expected at least one gated execution"
    # the GET probe of /login is inserted and executed FIRST (before scanner),
    # then the deterministic POST form-validation for the auth path
    assert rec["gate"][0].startswith("local_http_fetch")
    assert "/login" in rec["gate"][0]
    post_idx = next((i for i, c in enumerate(rec["gate"]) if "-m POST" in c), None)
    assert post_idx is not None, f"POST validation never executed; gates={rec['gate']}"
    scan_idx = next((i for i, c in enumerate(rec["gate"])
                     if c.startswith("dirsearch")), None)
    if scan_idx is not None:
        assert post_idx < scan_idx, "validation must run before the scanner"


def test_no_reflection_between_insertion_and_validation_execution(monkeypatch):
    """Once the deterministic validation step is inserted, it executes with NO
    intervening LLM reflection call."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _pending_login_mission()

    async def spy_callback(event, data):
        if event == "plan_updated":
            rec["log"].append(("insert",
                               data.get("new_steps", [{}])[0].get("command", "")))
    _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                     initial_state=st, callback=spy_callback))
    insert_idx = next((i for i, (e, v) in enumerate(rec["log"])
                       if e == "insert" and "-m POST" in v), None)
    gate_idx = next((i for i, (e, v) in enumerate(rec["log"])
                     if e == "gate" and "-m POST" in v), None)
    assert insert_idx is not None, "POST validation was never inserted"
    assert gate_idx is not None, "POST validation was never executed"
    between = rec["log"][insert_idx + 1:gate_idx]
    assert not any(e == "reflect" for e, _ in between), \
        f"reflection ran between insertion and execution: {between}"


def test_scanner_queued_behind_validation_runs_after(monkeypatch):
    """All deterministic local_http_fetch validation runs before any scanner;
    the queued scanner cannot pre-empt the validation."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _pending_login_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                     initial_state=st))
    first_non_fetch = next((i for i, c in enumerate(rec["gate"])
                            if not c.startswith("local_http_fetch")), None)
    if first_non_fetch is not None:
        for c in rec["gate"][:first_non_fetch]:
            assert c.startswith("local_http_fetch"), \
                f"non-validation step ran before scanners: {rec['gate']}"
        assert any("-m POST" in c for c in rec["gate"][:first_non_fetch]), \
            "expected the POST validation among the leading validation steps"


def test_validation_reservation_protects_validation_step():
    """With a pending high-confidence candidate, a scanner is refused when its
    cost would consume the reserved validation budget; the validation tool
    itself still passes. The reservation is deterministic and visible in the
    denial reason."""
    from app.nexus.validation import (
        tool_budget_check, validation_reservation,
    )
    st = _pending_login_mission()
    # remaining ≈ 60s: usable = 60 - 18 (report reserve) = 42s
    st.start_time = time.time() - (st.max_duration - 60.0)
    reserved = validation_reservation(st)
    assert reserved == pytest.approx(25.0)   # estimated cost of local_http_fetch
    ok, reason = tool_budget_check(st, "dirsearch")
    assert not ok                              # scanner refused
    assert "validation reservation" in reason  # deterministic + visible
    ok2, _ = tool_budget_check(st, "local_http_fetch")
    assert ok2                                 # the validation tool still passes


def test_insufficient_budget_for_validation_ends_incomplete(monkeypatch):
    """When the budget cannot fit the validation step, the mission ends
    honestly as incomplete/time_budget — no bypass, no execution."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _pending_login_mission()
    # run_mission resets state.start_time, so fake the clock to report that
    # the mission budget is already exhausted on the first loop check.
    _real = time.time
    _clock = {"start": None}
    def _fake_time():
        if _clock["start"] is None:
            _clock["start"] = _real()
            return _clock["start"]
        return _clock["start"] + st.max_duration + 5.0
    monkeypatch.setattr("app.nexus.planner.time.time", _fake_time)
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] == "incomplete"
    assert result["stopped_reason"] == "time_budget"
    assert rec["gate"] == []                  # nothing executed


def test_validation_step_remains_gated_hitl(monkeypatch):
    """The inserted validation step still flows through the full gated chain:
    CommandProposal -> validate_exec_request -> exec_gate, and HITL plan
    approval is exercised. No raw-shell shortcut."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _pending_login_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                     initial_state=st))
    assert rec["approvals"] >= 1              # plan went through HITL approval
    post_cmd = next((c for c in rec["gate"] if "-m POST" in c), None)
    assert post_cmd is not None
    # the POST validation passed through validate_exec_request as a typed argv
    assert any(req and "local_http_fetch" in req and "-m POST" in " ".join(req)
               for req in rec["validated"]), \
        "validation step must be gate-validated (CommandProposal path)"


def test_confirmation_stops_mission_immediately_after_validation(monkeypatch):
    """When the deterministic validation POST captures the flag, the finding is
    confirmed and NO further tool executes — the POST is the last gated step."""
    from app.nexus.planner import run_mission
    FLAG = "TGT-B-FLAG-p4-sqli-read-only"
    rec = _mission_mocks(monkeypatch)

    async def flag_gate(req, **kw):
        cmd = " ".join(req.argv) if req.argv else ""
        rec["gate"].append(cmd)
        rec["log"].append(("gate", cmd))
        if "-m POST" in cmd:
            return {"returncode": 0,
                    "stdout": f"[local_http_fetch] POST -> HTTP 200\n{FLAG} captured",
                    "stderr": "", "error": None}
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", flag_gate)

    st = _pending_login_mission()
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] == "complete"
    assert result["stopped_reason"] == "vulnerability_confirmed"
    assert FLAG in st.flags_captured
    assert rec["gate"] and "-m POST" in rec["gate"][-1], \
        "the POST validation must be the last executed command"


def test_report_reserve_preserved():
    """The validation reservation never dips into the reporting reserve: with
    remaining time below the reserve nothing is reserved and the mission ends
    honestly; the reserve stays visible in the denial reason."""
    from app.nexus.validation import (
        report_reserve, tool_budget_check, validation_reservation,
    )
    st = _pending_login_mission()
    reserve = report_reserve(st)
    assert reserve == pytest.approx(st.max_duration * 0.10)  # 10% REPORT share
    # remaining < reserve -> usable = 0 -> nothing reserved, no bypass
    st.start_time = time.time() - (st.max_duration - reserve + 3.0)
    assert validation_reservation(st) == 0.0
    ok, reason = tool_budget_check(st, "dirsearch")
    assert not ok
    assert "minus reporting reserve" in reason    # reserve intact in the model
    assert "validation reservation" not in reason  # no phantom reservation
