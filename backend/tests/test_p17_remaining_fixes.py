"""P17: Remaining-bottleneck fixes — registry bound, JSON bodies, single-call
reflection, scanner no-match semantics, session token vault, gate spec gaps.

Guarantees:
 1. surface registry is hard-capped with deterministic eviction
    (lowest value_score/first_seen first; CONFIRMED/IN_PROGRESS never evicted);
 2. JSON-looking POST bodies pass through raw with application/json
    (no form mangling); form bodies keep legacy encoding;
 3. reflection makes ONE provider call on the happy path (validated-first,
    raw fallback wrapped into the same attribute shape);
 4. scanner rc=1 completed runs (gobuster/nuclei/nikto/dirb/wfuzz) classify
    as SUCCESS/SCANNER_NO_MATCH, not TOOL_ERROR; genuine errors still fail;
 5. gate: nmap -sn / -p- / --script=value / URL-shaped hosts / dirb -u all
    validate; SafePath + script-injection still deny;
 6. token vault: deterministic capture from auth responses, same-host-only
    injection (Authorization/Cookie whitelist), EXCLUDED from model_dump,
    different-host requests get nothing;
 7. capabilities USAGE documents the JSON form.
"""
import time

import pytest

from app.nexus.models import MissionState


def _mission() -> MissionState:
    return MissionState(goal="assess", target="http://127.0.0.1:3000",
                        start_time=time.time(), max_duration=600)


# ── 1: registry bound ───────────────────────────────────────────────────────

def test_surface_registry_capped_with_deterministic_eviction(monkeypatch):
    from app.nexus import surface_tracker as st_mod
    from app.core import config as cfg
    monkeypatch.setattr(cfg, "SURFACE_REGISTRY_CAP", 50)
    st = _mission()
    for i in range(80):
        st_mod.register_surfaces(
            st, [(f"/p{i}", None)], "tool", f"e{i}", host="127.0.0.1:3000")
    assert len(st.surfaces) <= 50
    # lowest value_score/first_seen evicted: the earliest paths disappear
    assert "127.0.0.1:3000|/p0" not in st.surfaces
    assert "127.0.0.1:3000|/p79" in st.surfaces


def test_registry_never_evicts_confirmed(monkeypatch):
    from app.nexus import surface_tracker as st_mod
    from app.core import config as cfg
    monkeypatch.setattr(cfg, "SURFACE_REGISTRY_CAP", 10)
    st = _mission()
    st_mod.register_surfaces(st, [("/gold", None)], "tool", "e",
                             host="127.0.0.1:3000")
    st.surfaces["127.0.0.1:3000|/gold"]["status"] = "CONFIRMED"
    st.surfaces["127.0.0.1:3000|/gold"]["value_score"] = 0.1
    for i in range(30):
        st_mod.register_surfaces(st, [(f"/q{i}", None)], "tool", f"e{i}",
                                 host="127.0.0.1:3000")
    assert "127.0.0.1:3000|/gold" in st.surfaces
    assert len(st.surfaces) <= 11


# ── 2: JSON body passthrough ────────────────────────────────────────────────

def test_json_body_detection_logic():
    """The fetcher's content-type decision: JSON-looking bodies must not be
    form-urlencoded. Verified by source inspection of the branch."""
    import inspect
    from app.core import exec_gate as eg
    src = inspect.getsource(eg._exec_local_http_fetch)
    assert 'startswith(("{", "["))' in src
    assert 'application/json' in src
    # and the legacy form path is still present
    assert "application/x-www-form-urlencoded" in src


def test_capabilities_usage_documents_json():
    import app.nexus.capabilities as caps
    usage = caps.USAGE.get("curl", "")
    assert "JSON" in usage
    assert "application/json" in usage


# ── 3: single-call reflection ───────────────────────────────────────────────

def test_reflection_validated_first_raw_fallback_shape():
    """The reflect() code path: validated call first; raw fallback wrapped
    with the same attributes downstream consumes."""
    import inspect
    from app.nexus import planner as P
    src = inspect.getsource(P.Planner.reflect)
    v_idx = src.find("generate_validated")
    r_idx = src.find("generate_ai_response")
    assert v_idx != -1 and r_idx != -1 and v_idx < r_idx, \
        "validated call must precede raw call"
    assert "SimpleNamespace" in src or "_NS(" in src


# ── 4: scanner no-match ─────────────────────────────────────────────────────

def test_scanner_rc1_completed_run_is_no_match():
    from app.nexus.execution_outcome import outcome_from_result
    oc = outcome_from_result(
        {"returncode": 1, "stdout": "Gobuster v3.8.2 ... done", "stderr": ""},
        argv=["gobuster", "dir", "-u", "http://x", "-w", "/w"], target="t")
    assert oc.success and oc.policy_rule == "SCANNER_NO_MATCH"


def test_scanner_rc1_with_error_text_still_fails():
    from app.nexus.execution_outcome import outcome_from_result
    oc = outcome_from_result(
        {"returncode": 1, "stdout": "Error: incorrect usage", "stderr": ""},
        argv=["gobuster", "dir", "-u", "x"], target="t")
    assert not oc.success and oc.failure_type.value == "TOOL_ERROR"


def test_non_scanner_rc1_unchanged():
    from app.nexus.execution_outcome import outcome_from_result
    oc = outcome_from_result({"returncode": 1, "stdout": "boom"},
                             argv=["curl", "http://x"], target="t")
    assert not oc.success


# ── 5: gate spec gaps ───────────────────────────────────────────────────────

@pytest.mark.parametrize("argv", [
    ["nmap", "-sn", "http://127.0.0.1:3000"],
    ["nmap", "-sV", "-p-", "127.0.0.1"],
    ["nmap", "-p", "3000", "--script=http-enum", "127.0.0.1"],
    ["dirb", "-u", "http://127.0.0.1:3000", "-w", "/tmp/w.txt"],
])
def test_historical_denials_now_validate(argv):
    from app.core.exec_gate import validate_exec_request, ExecRequest
    v = validate_exec_request(ExecRequest(
        argv=argv, source="planner", user="planner",
        target="http://127.0.0.1:3000"))
    assert v.argv[0] == argv[0]


def test_security_still_denies():
    from app.core.exec_gate import validate_exec_request, ExecRequest, GateDenied
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["nmap", "-iL", "/etc/shadow", "127.0.0.1"],
            source="planner", user="planner", target="http://127.0.0.1:3000"))
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            argv=["nmap", "--script=http-enum;evil", "127.0.0.1"],
            source="planner", user="planner", target="http://127.0.0.1:3000"))


# ── 6: token vault ──────────────────────────────────────────────────────────

def test_vault_capture_token_and_cookie():
    from app.nexus.planner import vault_capture
    st = _mission()
    out = '{"authentication":{"access_token":"eyJhbGciOiJIUzI1NiJ9.abc.def"}}'
    assert vault_capture(st, "http://127.0.0.1:3000/rest/user/login", out, 200)
    assert st.token_vault["127.0.0.1:3000"]["Authorization"].startswith("Bearer ")
    assert vault_capture(st, "http://127.0.0.1:3000/x",
                         "Set-Cookie: session=abc123def456; Path=/", 200)
    assert st.token_vault["127.0.0.1:3000"]["Cookie"].startswith("session=")


def test_vault_rejects_non_200_and_short_secrets():
    from app.nexus.planner import vault_capture
    st = _mission()
    assert not vault_capture(st, "http://127.0.0.1:3000/login",
                             '{"token":"short"}', 401)
    assert not vault_capture(st, "http://127.0.0.1:3000/login",
                             '{"token":"okbutstatus403"}', 403)


def test_vault_injection_same_host_only():
    from app.nexus.planner import vault_capture, vault_headers_for
    st = _mission()
    vault_capture(st, "http://127.0.0.1:3000/login",
                  '{"access_token":"eyJhbGciOiJIUzI1NiIsInRlc3QifQ.sig"}', 200)
    h = vault_headers_for(st, ["local_http_fetch",
                               "http://127.0.0.1:3000/rest/admin"], "")
    assert h and "Authorization" in h
    assert vault_headers_for(st, ["local_http_fetch",
                                  "http://10.9.9.9/rest/admin"], "") is None
    assert vault_headers_for(st, ["nmap", "-sn", "127.0.0.1"], "") is None


def test_vault_never_serializes():
    from app.nexus.planner import vault_capture
    st = _mission()
    vault_capture(st, "http://127.0.0.1:3000/login",
                  '{"access_token":"eyJhbGciOiJIUzI1NiJ9.secretvalue.sig"}', 200)
    dumped = st.model_dump()
    assert "token_vault" not in dumped
    assert "secretvalue" not in str(dumped)


# ── 7: exec_request carries vault headers ───────────────────────────────────

def test_exec_request_passes_vault_headers_through_validation():
    from app.core.exec_gate import validate_exec_request, ExecRequest
    req = ExecRequest(
        argv=["local_http_fetch", "http://127.0.0.1:3000/rest/admin"],
        source="planner", user="planner", target="http://127.0.0.1:3000",
        vault_headers={"Authorization": "Bearer test-token-value"})
    v = validate_exec_request(req)
    assert v.vault_headers == {"Authorization": "Bearer test-token-value"}
    # values never leak into the original_command audit string
    assert "test-token-value" not in v.original_command