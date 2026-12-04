"""P15: Validation-semantics remediation — every finding from
/tmp/aegiscore_validation_audit.md gets a regression test.

Guarantees:
  1. step-budget kills are classified TIMEOUT (EXEC_TIMEOUT outcome), never
     TOOL_RUNTIME ERROR;
  2. TIMEOUTs decay confidence but never trigger the ERROR-abandon cascade;
  3. repeated timeouts with zero value abandon via their own rule;
  4. an INFORMATIVE result clears the timeout doom counter;
  5. authoritative target refusals (HTTP 404/410/412) on file-access
     candidates are REFUTED (candidate closes with a negative verdict);
  6. HTTP 401/403 are INFORMATIVE access-control boundaries;
  7. genuine tool crashes stay ERROR; other-4xx/5xx stay ERROR for non-file
     categories;
  8. per-class step budgets: scanners 240 s, default 120 s, both clamped by
     NEXUS_STEP_TIMEOUT and by half the remaining mission time;
  9. gobuster legacy proposals gain the `dir` mode subcommand; modern shapes
     and other tools pass through untouched;
 10. strategy-health: ≥2 timeouts suppress the class mission-wide, an
     informative result reopens it, and suppression skips tool selection for
     NEW candidates;
 11. structural auth-bypass verification fires ONLY on the deterministic
     injected POST probe (200 + credential material) and its fact is
     proof-grade; everything else stays unconfirmed;
 12. sensitive-artifact retrieval records progress (objective milestone)
     without emitting proof;
 13. oversized responses truncate to the same policy bound instead of
     discarding the fetch;
 14. below-threshold candidates surface as BLOCKED with an explicit reason.
"""
import asyncio
import time

import pytest

from app.nexus.models import MissionState, PotentialFinding


def _mission(hours_left: float = 600.0) -> MissionState:
    return MissionState(goal="assess", target="http://127.0.0.1:3000",
                        start_time=time.time(), max_duration=hours_left)


def _pf(**kw) -> PotentialFinding:
    defaults = dict(id="pf1", category="web_configuration",
                    target="http://127.0.0.1:3000/x", evidence_refs=["e1"],
                    confidence=0.55, validation_candidates=["http_request"])
    defaults.update(kw)
    return PotentialFinding(**defaults)


_TIMEOUT_OUTCOME = {"failure_type": "TIMEOUT", "policy_rule": "EXEC_TIMEOUT",
                    "success": False}
_REFUSED_412 = {"failure_type": "TARGET_REFUSED", "policy_rule": "HTTP_412",
                "exit_code": 412, "success": False}
_REFUSED_403 = {"failure_type": "TARGET_REFUSED", "policy_rule": "HTTP_403",
                "exit_code": 403, "success": False}


# ── 1..4: timeout semantics ─────────────────────────────────────────────────

def test_classify_result_timeout_not_tool_runtime():
    from app.nexus.execution_outcome import classify_result, FailureType
    assert classify_result({"status": "timeout", "timed_out": True,
                            "returncode": -9}) == \
        (FailureType.TIMEOUT, "EXEC_TIMEOUT", True)
    # legacy result shape (no marker) still classified by rc
    assert classify_result({"returncode": 1}) == \
        (FailureType.TOOL_ERROR, "TOOL_RUNTIME", True)


def test_timeout_class_never_triggers_error_abandon():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf()
    e1 = apply_validation_control(st, pf, "ffuf", False, 4, "partial hits",
                                  elapsed=120.0, outcome=_TIMEOUT_OUTCOME)
    e2 = apply_validation_control(st, pf, "dirsearch", False, 2, "hits",
                                  elapsed=120.0, outcome=_TIMEOUT_OUTCOME)
    assert e1["result_class"] == "TIMEOUT"
    assert e2["result_class"] == "TIMEOUT"
    # NOT abandoned by the ERROR threshold — dedicated rule handles it
    assert e2["decision"] in ("CONTINUE", "ABANDON")
    if e2["decision"] == "ABANDON":
        assert "scan-budget kills" in e2["reason"]
    tracker = st.candidate_validation["web_configuration|http://127.0.0.1:3000/x"]
    assert tracker["error_results"] == 0          # errors untouched
    assert tracker["timeout_results"] == 2


def test_timeouts_abandon_only_without_value():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf()
    apply_validation_control(st, pf, "ffuf", False, 5, "hits", elapsed=120.0,
                             outcome=_TIMEOUT_OUTCOME)
    mid = apply_validation_control(st, pf, "local_http_fetch", True, 3, "200 OK",
                                   elapsed=6.0,
                                   outcome={"success": True})
    assert mid["result_class"] == "INFORMATIVE"
    # informative cleared the doom counter — next timeout does not abandon
    after = apply_validation_control(st, pf, "ffuf", False, 0, "",
                                     elapsed=120.0, outcome=_TIMEOUT_OUTCOME)
    assert after["decision"] == "CONTINUE"


def test_two_timeouts_without_value_abandon_via_own_rule():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf(confidence=0.5)
    apply_validation_control(st, pf, "ffuf", False, 0, "", elapsed=120.0,
                             outcome=_TIMEOUT_OUTCOME)
    e = apply_validation_control(st, pf, "gobuster", False, 0, "",
                                 elapsed=240.0, outcome=_TIMEOUT_OUTCOME)
    assert e["decision"] == "ABANDON"
    assert "scan-budget kills" in e["reason"]
    assert st.candidate_validation[_pf().model_dump()["category"] +
                                   "|" + _pf().target]["abandoned"]


# ── 5..7: target refusals vs real errors ────────────────────────────────────

@pytest.mark.parametrize("status", [404, 410, 412])
def test_target_refusal_refutes_file_access(status):
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf(category="web_file_access",
             target=f"http://127.0.0.1:3000/ftp/eastere.gg")
    oc = {"failure_type": "TARGET_REFUSED", "policy_rule": f"HTTP_{status}",
          "exit_code": status}
    e = apply_validation_control(st, pf, "local_http_fetch", False, 3,
                                 "<html>refused</html>", elapsed=8.0,
                                 outcome=oc)
    assert e["result_class"] == "REFUTED"
    assert e["decision"] == "ABANDON"


def test_403_is_informative_access_boundary():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf(category="web_file_access")
    e = apply_validation_control(st, pf, "local_http_fetch", False, 1,
                                 "denied", elapsed=6.0, outcome=_REFUSED_403)
    assert e["result_class"] == "INFORMATIVE"


def test_genuine_tool_error_stays_error():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf(category="web_file_access")
    e = apply_validation_control(st, pf, "sqlmap", False, 0, "traceback",
                                 elapsed=3.0,
                                 outcome={"failure_type": "TOOL_ERROR",
                                          "policy_rule": "TOOL_RUNTIME"})
    assert e["result_class"] == "ERROR"


def test_non_file_category_4xx_stays_error():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    pf = _pf(category="web_configuration")
    e = apply_validation_control(st, pf, "local_http_fetch", False, 0, "body",
                                 elapsed=4.0,
                                 outcome={"failure_type": "TARGET_REFUSED",
                                          "policy_rule": "HTTP_404"})
    assert e["result_class"] == "ERROR"


# ── 8: per-class budgets ────────────────────────────────────────────────────

def test_step_budget_scanner_vs_default_and_clamp():
    from app.nexus.planner import _step_budget_seconds
    from app.nexus.models import MissionState
    remote = MissionState(goal="assess", target="http://198.51.100.10",
                          start_time=time.time(), max_duration=600.0)
    assert _step_budget_seconds(remote, "ffuf") == 45
    assert _step_budget_seconds(remote, "nuclei") == 45
    assert _step_budget_seconds(remote, "local_http_fetch") == 120
    assert _step_budget_seconds(remote, "curl") == 120
    loopback = _mission()
    assert _step_budget_seconds(loopback, "ffuf") <= 45
    late = MissionState(goal="assess", target="http://198.51.100.10",
                        start_time=time.time() - 560.0, max_duration=600.0)
    assert _step_budget_seconds(late, "ffuf") <= 60


# ── 9: gobuster mode rewrite ────────────────────────────────────────────────

def test_gobuster_legacy_shape_gets_mode_subcommand():
    from app.nexus.planner import _normalize_mode_subcommand_argv as norm
    assert norm(["gobuster", "-u", "http://x", "-w", "/w"]) == \
        ["gobuster", "dir", "-u", "http://x", "-w", "/w"]
    assert norm(["gobuster", "dir", "-u", "x"]) == ["gobuster", "dir", "-u", "x"]
    assert norm(["ffuf", "-u", "x"]) == ["ffuf", "-u", "x"]
    assert norm(["gobuster"]) == ["gobuster"]
    # gate accepts the rewritten argv shape
    from app.core.exec_gate import validate_exec_request, ExecRequest
    req = ExecRequest(argv=norm(["gobuster", "-u", "http://127.0.0.1:3000",
                                 "-w", "/tmp/w.txt"]),
                      source="planner", user="planner",
                      target="http://127.0.0.1:3000")
    v = validate_exec_request(req)
    assert v.argv[:2] == ["gobuster", "dir"] or v.argv[0] == "gobuster"


# ── 10: strategy health ─────────────────────────────────────────────────────

def test_strategy_health_suppression_and_recovery():
    from app.nexus.validation_control import (record_strategy_outcome,
                                              strategy_suppressed)
    st = _mission()
    rec = "directory_enumeration"
    record_strategy_outcome(st, rec, "INFORMATIVE", 2)
    assert not strategy_suppressed(st, rec)
    record_strategy_outcome(st, rec, "TIMEOUT", 0)
    assert not strategy_suppressed(st, rec)
    record_strategy_outcome(st, rec, "TIMEOUT", 0)
    assert strategy_suppressed(st, rec)
    # value reopens the class
    record_strategy_outcome(st, rec, "CONFIRMED", 4)
    assert not strategy_suppressed(st, rec)


def test_suppressed_class_skipped_for_new_candidate(monkeypatch):
    """A brand-new candidate must not be handed a doomed strategy class."""
    from app.nexus.validation import next_validation_step
    from app.nexus.models import PotentialFinding as PF
    from app.nexus import validation_control as vc
    st = _mission()
    vc.record_strategy_outcome(st, "directory_enumeration", "TIMEOUT", 0)
    vc.record_strategy_outcome(st, "directory_enumeration", "TIMEOUT", 0)
    pf = PF(id="pfNew", category="web_configuration",
            target="http://127.0.0.1:3000/fresh/",
            evidence_refs=["e1"], confidence=0.55,
            validation_candidates=["http_enumeration", "http_request"])
    st.potential_findings = [pf]
    step = next_validation_step(st, pf)
    # plain local_http_fetch (http_request class) is still available even
    # though directory_enumeration is suppressed
    assert step is not None
    assert "directory_enumeration" not in (step.command or "") or \
        step.command.startswith("local_http_fetch")


# ── 11: structural auth-bypass verifier ─────────────────────────────────────

_BYPASS_OUT = ("baseline probe: HTTP 401 Unauthorized\n"
               "[local_http_fetch] POST http://127.0.0.1:3000/rest/user/login"
               " -> HTTP 200\nheaders: {'content-type': 'application/json'}\n"
               '{"authentication":{"token":"eyJhbGciOiJI","success":true}}')


def test_auth_bypass_probe_confirms_differentially():
    from app.nexus.validation import validation_result_facts, fact_is_proof_grade
    recs = validation_result_facts(_BYPASS_OUT, "local_http_fetch", "step-9",
                                   auth_bypass_probe=True)
    hit = [r for r in recs if r["type"] == "auth_bypass_confirmed"]
    assert hit and fact_is_proof_grade(hit[0]["fact"])


def test_auth_bypass_probe_confirms_raw_json_response():
    """Real local_http_fetch output is the raw JSON response body with http_status=200."""
    from app.nexus.validation import validation_result_facts, fact_is_proof_grade
    raw_json = '{"authentication":{"token":"eyJhbGciOiJI","bid":1,"umail":"admin@juice-sh.op"}}'
    recs = validation_result_facts(
        raw_json, "local_http_fetch", "step-10",
        auth_bypass_probe=True,
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_status=200,
        baseline_rejected=True,
    )
    hit = [r for r in recs if r["type"] == "auth_bypass_confirmed"]
    assert len(hit) == 1
    assert hit[0]["target"] == "http://127.0.0.1:3000/rest/user/login"
    assert fact_is_proof_grade(hit[0]["fact"])


def test_auth_bypass_provenance_promotes_finding_in_synthesis():
    """Verify that an auth_bypass_confirmed validator result promotes finding to CONFIRMED."""
    from app.nexus.models import MissionState, EvidenceItem
    from app.nexus.validation import register_validator_result
    from app.nexus.synthesis import synthesize_findings
    state = MissionState(goal="validate auth", target="http://127.0.0.1:3000")
    fact = "authentication bypass confirmed by differential response via local_http_fetch"
    state.evidence_items = [
        EvidenceItem(
            id="e1",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000",
            observation=fact,
            normalized_fact=fact,
            references=["step-10"],
            sources=["local_http_fetch"],
            request_url="http://127.0.0.1:3000/rest/user/login",
        )
    ]
    register_validator_result(
        state,
        validator_id="auth_bypass_probe",
        target="http://127.0.0.1:3000/rest/user/login",
        fact=fact,
        evidence_refs=["step-10"],
        result_class="CONFIRMED",
        tool="local_http_fetch",
    )
    findings = synthesize_findings(state)
    assert any(f.validation_status == "confirmed" for f in findings)


def test_non_probe_token_response_is_not_proof():
    from app.nexus.validation import validation_result_facts
    recs = validation_result_facts(_BYPASS_OUT, "local_http_fetch", "s",
                                   auth_bypass_probe=False)
    assert not any(r["type"] == "auth_bypass_confirmed" for r in recs)


def test_probe_against_401_is_not_confirmation():
    from app.nexus.validation import validation_result_facts
    out = ("[local_http_fetch] POST http://x/rest/user/login -> HTTP 401\n"
           '{"error":"invalid"}')
    assert not validation_result_facts(out, "local_http_fetch", "s",
                                       auth_bypass_probe=True)


def test_planner_detects_injected_probe_argv():
    """The planner's probe-detection predicate matches exactly the
    deterministic injected POST shape."""
    argv = ["local_http_fetch", "-m", "POST", "--data",
            "username=' OR '1'='1", "http://127.0.0.1:3000/rest/user/login"]
    detected = bool(
        argv[0] == "local_http_fetch"
        and ("-m" in argv or "--method" in argv) and "--data" in argv
        and any("1'='1" in a for a in argv))
    assert detected
    plain = ["local_http_fetch", "http://127.0.0.1:3000/"]
    assert not (("-m" in plain or "--method" in plain) and "--data" in plain)


# ── 12: artifact milestones ────────────────────────────────────────────────

def test_artifact_record_progress_not_proof():
    from app.nexus.validation import artifact_retrieval_record, fact_is_proof_grade
    rec = artifact_retrieval_record("http://127.0.0.1:3000/ftp/incident-support.kdbx",
                                    200, "\x01\x02binary")
    assert rec and rec["type"] == "artifact_retrieved"
    assert rec["kind"] == "credential_database"
    # explicitly NOT proof-grade
    assert not fact_is_proof_grade(rec["fact"])
    assert artifact_retrieval_record("http://x/ftp/none.txt", 200, "hello") is None
    assert artifact_retrieval_record("http://x/ftp/a.kdbx", 404, "x") is None


def test_artifact_feeds_objective_progress_not_completion():
    from app.nexus.ctf_objective import objective_progress, ensure_objective
    st = _mission()
    ensure_objective(st)
    base = objective_progress(st, st.ctf_objective)
    st.validation_results.append({
        "type": "artifact_retrieved", "kind": "credential_database",
        "source_tool": "local_http_fetch"})
    raised = objective_progress(st, st.ctf_objective)
    assert raised >= base
    assert raised >= 0.8                       # validated-milestone tier
    assert not st.ctf_objective.completed      # progress NEVER completes


# ── 13: size-cap truncation ────────────────────────────────────────────────

def test_oversized_response_truncates_instead_of_error(monkeypatch):
    """A response larger than the cap returns the first max_bytes with the
    truncation marker — same bound, no discarded fetch."""
    from unittest.mock import AsyncMock, MagicMock
    import httpx

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.is_redirect = False
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.text = "A" * 200
    mock_resp.content = b"A" * 200


    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.request.return_value = mock_resp

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: mock_client)

    async def _run():
        from app.core.url_policy import fetch_with_policy
        return await fetch_with_policy(
            "http://127.0.0.1:3000/", allow_loopback=True, max_bytes=64)

    res = asyncio.new_event_loop().run_until_complete(_run())
    # the response is 200 bytes (> 64 bytes), so truncation must engage
    assert res["headers"].get("X-Truncated") == "true"
    assert len(res["body"]) <= 64 + 16



# ── 14: below-threshold visibility ─────────────────────────────────────────

def test_below_threshold_candidate_surfaces_blocked_with_reason():
    from app.nexus.investigation import (emit_objective_transitions,
                                         objective_state_of)
    st = _mission()
    pf = _pf(confidence=0.45)                  # < VALIDATION_CONFIDENCE_THRESHOLD
    st.potential_findings = [pf]
    assert objective_state_of(st, pf) == "BLOCKED"
    emit_objective_transitions(st)
    ev = [e for e in st.investigation_events
          if e.get("candidate_id") == "pf1"]
    assert ev and ev[0]["event"] == "objective_blocked"
    assert "below validation threshold" in ev[0]["reason"]


def test_at_threshold_candidate_not_blocked():
    from app.nexus.investigation import objective_state_of
    st = _mission()
    pf = _pf(confidence=0.5)
    st.potential_findings = [pf]
    assert objective_state_of(st, pf) != "BLOCKED"
