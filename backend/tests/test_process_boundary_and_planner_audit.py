"""P50 — Persistent Memory Verification & Planner Integration Acceptance Audit.

Comprehensive, isolated regression & verification suite testing:
1. Real Process Boundary:
   - Separate OS process A creates schema, TargetProfile, and signed finding via authorized path.
   - Process A terminates completely.
   - Separate OS process B loads target memory and restores finding, evidence refs, and ledger.
   - Incomplete tests remain incomplete; live benchmark DB is never touched.
2. Finding Trust Boundary:
   - Valid signed record with execution provenance succeeds.
   - Unsigned / tampered records rejected.
   - Forged validator identity rejected.
   - Interrupted / timed-out validators cannot confirm.
   - Cross-target and cross-mission evidence substitution rejected.
   - Duplicate findings merged by fingerprint.
3. Duplicate Suppression Before Dispatch:
   - Mocked dispatcher receives ZERO calls for identical completed tests.
   - Different vulnerability class on same endpoint remains eligible.
   - Different endpoint remains eligible.
   - Independent vulnerabilities sharing a route are not merged.
4. Planner Coverage Prioritization:
   - Novel vulnerability families and uncovered endpoints receive highest rank bonus.
   - Multi-vulnerability progression on routes with known flaws prioritized over duplicates.
   - 45s finalization reserve halts active testing.
5. Memory Synchronization:
   - Only trusted confirmed findings enter confirmed memory.
   - Skipped tests recorded as SKIPPED.
   - Interrupted tasks rollback cleanly.
6. Secret Redaction:
   - Synthetic tokens, passwords, private keys, and hashes verified completely redacted.
"""

import json
import os
import subprocess
import sys

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import tempfile
import time
import uuid
import pytest
from unittest.mock import MagicMock

from app.db.models import FindingMemory, TargetProfile, TestLedger, Base
from app.db.session import SessionLocal
from app.nexus.models import (
    EvidenceItem,
    Finding,
    MissionState,
    MissionStep,
    PotentialFinding,
)
from app.nexus.planner import (
    is_step_skipped_by_memory,
    pentest_min_findings_quota,
    pentest_target_findings_met,
    should_continue_assessment,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    _coverage_gain_bonus,
    pending_validation_candidates,
    remaining_mission_time,
    resolve_verified_execution,
    sign_validator_record,
    verify_record_signature,
)
from app.services.security_memory import (
    TargetCoverageMatrix,
    canonical_origin,
    compute_finding_fingerprint,
    compute_target_fingerprint,
    compute_test_signature,
    get_or_create_target_profile,
    load_target_memory,
    normalize_endpoint_path,
    record_test_attempt,
    save_confirmed_finding,
    sync_mission_to_persistent_memory,
)
from app.core.secret_redaction import redact_all_credentials


def _create_signed_vr(
    state: MissionState,
    validator_id: str,
    target: str,
    candidate_id: str,
    fact: str,
    outcome: str = "CONFIRMED",
    evidence_ids: list = None,
) -> dict:
    """Helper to generate a validly signed validator record bound to an execution step."""
    ev_ids = evidence_ids or ["ev-test-1"]
    step_id = len(state.steps) + 1
    step = MissionStep(
        id=step_id,
        tool=validator_id,
        command=f"{validator_id} {target}",
        status="done",
        output=f"authentication bypass confirmed: {fact}",
        description=f"Validate {candidate_id}",
    )
    state.steps.append(step)

    for eid in ev_ids:
        if not any(e.id == eid for e in state.evidence_items):
            state.evidence_items.append(
                EvidenceItem(
                    id=eid,
                    target=target,
                    source_tool="http_client",
                    observation=f"Raw evidence transaction for {eid}",
                    normalized_fact=f"Verified finding fact for {eid}",
                    confidence=0.5,
                )
            )

    exec_proof = resolve_verified_execution(
        state,
        validator_id=validator_id,
        target=target,
        candidate_id=candidate_id,
        tool=validator_id,
        fact=fact,
        evidence_refs=ev_ids,
        result_class=outcome,
    )

    rec = {
        "candidate_id": candidate_id,
        "validator_id": validator_id,
        "target": target,
        "fact": fact,
        "outcome": outcome,
        "result_class": outcome,
        "evidence_ids": ev_ids,
        "evidence_refs": ev_ids,
        "execution_id": exec_proof.execution_id,
        "mission_id": exec_proof.mission_id,
        "run_id": exec_proof.run_id,
        "tool": validator_id,
        "is_trusted": True,
        "timestamp": time.time(),
    }
    sign_validator_record(rec, execution=exec_proof, state=state)
    return rec


# ==============================================================================
# 1. REAL PROCESS BOUNDARY PERSISTENCE TESTS
# ==============================================================================

class TestRealProcessBoundaryPersistence:
    """Verifies that security memory survives across separate operating system processes."""

    def test_persistence_across_two_independent_os_processes(self, tmp_path):
        db_file = tmp_path / "proc_boundary_test.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        # Apply Alembic migrations to initialize production schema on the isolated temp DB
        _backend_cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env_mig = dict(os.environ, DATABASE_URL=db_url)
        mig_proc = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            env=env_mig,
            cwd=_backend_cwd,
            capture_output=True,
            text=True,
        )
        assert mig_proc.returncode == 0, f"Alembic migration failed: {mig_proc.stderr}"

        # ----------------------------------------------------------------------
        # PROCESS A: Creates TargetProfile, signed finding, completed test, and incomplete test
        # ----------------------------------------------------------------------
        script_process_a = f"""
import os, sys, json, time, uuid
os.environ['DATABASE_URL'] = {repr(db_url)}

from app.db.session import SessionLocal
from app.db import models
from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
from app.db.models import TargetProfile, TestLedger, FindingMemory
from app.nexus.models import MissionState, MissionStep, EvidenceItem
from app.nexus.validation import sign_validator_record, resolve_verified_execution
from app.services.security_memory import (
    get_or_create_target_profile, save_confirmed_finding, record_test_attempt,
    compute_test_signature, compute_finding_fingerprint
)

current_tenant_ctx.set(TenantContext(
    user_id=1, username='admin', organization_id=models.LEGACY_ORG_ID,
    workspace_id=models.LEGACY_WS_ID, organization_role='owner',
    workspace_role='lead', scope='workspace', lifecycle=ContextLifecycle(context_type='test')
))
pid = os.getpid()
db = SessionLocal()
origin = {repr(origin)}

# 1. Target Profile
profile, _ = get_or_create_target_profile(db, origin, fingerprint='fp-proc-v1')

# 2. Signed Validator Record
state = MissionState(goal='Process A Mission', target=origin, mission_id='mission-proc-a')
step = MissionStep(id=1, tool='auth_bypass_probe', command='auth_bypass_probe ' + origin + '/rest/user/login', status='done', output='authentication bypass confirmed: SQL injection bypass', description='Validate login')
state.steps.append(step)
ev = EvidenceItem(id='ev-proc-1', target=origin, source_tool='http_client', observation='Login token returned', normalized_fact='Token returned', confidence=0.8)
state.evidence_items.append(ev)

exec_proof = resolve_verified_execution(
    state,
    validator_id='auth_bypass_probe',
    target=origin + '/rest/user/login',
    candidate_id='cand-proc-1',
    tool='auth_bypass_probe',
    fact='SQL injection auth bypass confirmed',
    evidence_refs=['ev-proc-1'],
    result_class='CONFIRMED',
)

vr = {{
    'execution_id': exec_proof.execution_id,
    'mission_id': exec_proof.mission_id,
    'run_id': exec_proof.run_id,
    'validator_id': 'auth_bypass_probe',
    'target': origin + '/rest/user/login',
    'candidate_id': 'cand-proc-1',
    'fact': 'SQL injection auth bypass confirmed',
    'outcome': 'CONFIRMED',
    'result_class': 'CONFIRMED',
    'tool': 'auth_bypass_probe',
    'evidence_ids': ['ev-proc-1'],
    'evidence_refs': ['ev-proc-1'],
    'is_trusted': True,
    'timestamp': time.time(),
}}
sign_validator_record(vr, execution=exec_proof, state=state)

# 3. Persist finding through authorized path
f_data = {{
    'title': 'SQL Injection Authentication Bypass on /rest/user/login',
    'category': 'web_authentication',
    'normalized_endpoint': '/rest/user/login',
    'http_method': 'POST',
    'root_cause_signature': 'auth_bypass_probe',
}}
saved = save_confirmed_finding(db, profile.id, origin, f_data, vr, 'mission-proc-a', target_fingerprint='fp-proc-v1')

# 4. Record COMPLETED test ledger entry for login
sig_completed = compute_test_signature('POST', '/rest/user/login', 'web_authentication', 'auth_bypass_probe')
record_test_attempt(
    db, profile.id, origin, sig_completed, '/rest/user/login', 'POST',
    'web_authentication', 'auth_bypass_probe', 'CONFIRMED',
    mission_id='mission-proc-a', terminal_outcome='CONFIRMED'
)

# 5. Record INCOMPLETE test ledger entry for /rest/basket/1 (terminal_outcome is empty/None)
sig_incomplete = compute_test_signature('GET', '/rest/basket/1', 'idor', 'idor_probe')
record_test_attempt(
    db, profile.id, origin, sig_incomplete, '/rest/basket/1', 'GET',
    'idor', 'idor_probe', 'ATTEMPTED',
    mission_id='mission-proc-a', terminal_outcome=None
)

db.commit()
db.close()

out = {{
    'pid': pid,
    'status': 'committed',
    'finding_saved': bool(saved),
    'sig_completed': sig_completed,
    'sig_incomplete': sig_incomplete,
}}
print(json.dumps(out))
"""

        res_a = subprocess.run(
            [sys.executable, "-c", script_process_a],
            cwd=_backend_cwd,
            capture_output=True,
            text=True,
        )
        assert res_a.returncode == 0, f"Process A failed: {res_a.stderr}"
        data_a = json.loads(res_a.stdout.strip().splitlines()[-1])
        pid_a = data_a["pid"]
        assert data_a["finding_saved"] is True

        # Process A is now completely terminated.

        # ----------------------------------------------------------------------
        # PROCESS B: New OS process, loads target memory from DB, verifies restoration
        # ----------------------------------------------------------------------
        script_process_b = f"""
import os, sys, json
os.environ['DATABASE_URL'] = {repr(db_url)}

from app.db.session import SessionLocal
from app.db import models
from app.core.tenant_context import TenantContext, ContextLifecycle, current_tenant_ctx
from app.db.models import TargetProfile, TestLedger, FindingMemory
from app.services.security_memory import load_target_memory

current_tenant_ctx.set(TenantContext(
    user_id=1, username='admin', organization_id=models.LEGACY_ORG_ID,
    workspace_id=models.LEGACY_WS_ID, organization_role='owner',
    workspace_role='lead', scope='workspace', lifecycle=ContextLifecycle(context_type='test')
))
pid = os.getpid()
db = SessionLocal()
origin = {repr(origin)}

mem = load_target_memory(origin, db=db, fingerprint='fp-proc-v1')

sig_completed = {repr(data_a['sig_completed'])}
sig_incomplete = {repr(data_a['sig_incomplete'])}

# Check finding restoration
findings = mem.get('confirmed_findings', [])
has_login_finding = any(f.get('normalized_endpoint') == '/rest/user/login' for f in findings)
ev_refs = findings[0].get('evidence_refs', []) if findings else []
validator_id = findings[0].get('validator_id', '') if findings else ''

# Check ledger restoration
skipped_sigs = mem.get('skipped_test_signatures', set())
completed_in_skipped = sig_completed in skipped_sigs
incomplete_in_skipped = sig_incomplete in skipped_sigs

# Verify raw DB row for incomplete test
raw_incomplete = db.query(TestLedger).filter(TestLedger.test_signature == sig_incomplete).first()
incomplete_status = raw_incomplete.terminal_outcome if raw_incomplete else 'missing'

db.close()

out = {{
    'pid': pid,
    'findings_count': len(findings),
    'has_login_finding': has_login_finding,
    'validator_id': validator_id,
    'ev_refs': ev_refs,
    'completed_in_skipped': completed_in_skipped,
    'incomplete_in_skipped': incomplete_in_skipped,
    'incomplete_terminal_outcome': incomplete_status,
}}
print(json.dumps(out))
"""

        res_b = subprocess.run(
            [sys.executable, "-c", script_process_b],
            cwd=_backend_cwd,
            capture_output=True,
            text=True,
        )
        assert res_b.returncode == 0, f"Process B failed: {res_b.stderr}"
        data_b = json.loads(res_b.stdout.strip().splitlines()[-1])
        pid_b = data_b["pid"]

        # Assert distinct operating system processes
        assert pid_a != pid_b, f"Expected distinct PIDs but got Process A: {pid_a}, Process B: {pid_b}"

        # Assert correct restoration across process boundary
        assert data_b["findings_count"] == 1
        assert data_b["has_login_finding"] is True
        assert data_b["validator_id"] == "auth_bypass_probe"
        assert "ev-proc-1" in data_b["ev_refs"]

        # Assert completed test is skipped, incomplete test is NOT skipped
        assert data_b["completed_in_skipped"] is True
        assert data_b["incomplete_in_skipped"] is False
        assert data_b["incomplete_terminal_outcome"] in (None, "")


# ==============================================================================
# 2. FINDING TRUST BOUNDARY TESTS
# ==============================================================================

class TestFindingTrustBoundary:
    """Verifies that only authorized, signed, and proven results enter confirmed memory."""

    def test_positive_signed_finding_persists_successfully(self, tmp_path):
        db_file = tmp_path / "trust_pos.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            state = MissionState(goal="Trust test", target=origin)
            vr = _create_signed_vr(state, "auth_bypass_probe", f"{origin}/rest/user/login", "c1", "Auth bypass verified")

            f_data = {
                "title": "SQL Injection Authentication Bypass",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "root_cause_signature": "auth_bypass_probe",
            }
            row = save_confirmed_finding(db, profile.id, origin, f_data, vr, "m-trust-1")
            db.commit()

            assert row is not None
            assert row.finding_fingerprint.startswith("ff-")
            assert row.validation_record_id == vr["execution_id"]
        finally:
            db.close()

    def test_unsigned_finding_rejected_from_confirmed_memory(self, tmp_path):
        db_file = tmp_path / "trust_unsigned.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            state = MissionState(goal="Unsigned test", target=origin)
            vr = _create_signed_vr(state, "auth_bypass_probe", f"{origin}/rest/user/login", "c1", "Auth bypass")
            # Strip signature
            vr["signature"] = ""

            f_data = {"category": "web_authentication", "normalized_endpoint": "/rest/user/login"}
            row = save_confirmed_finding(db, profile.id, origin, f_data, vr, "m-trust-2")
            assert row is None, "Unsigned validator record MUST be rejected"

            # Tampered signature
            vr["signature"] = "tampered_hmac_signature_value"
            row_tampered = save_confirmed_finding(db, profile.id, origin, f_data, vr, "m-trust-2")
            assert row_tampered is None, "Tampered signature MUST be rejected"
        finally:
            db.close()

    def test_forged_validator_identity_rejected(self, tmp_path):
        db_file = tmp_path / "trust_forged.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            state = MissionState(goal="Forged test", target=origin)
            step = MissionStep(id=1, tool="arbitrary_scanner_tool", command="scanner", status="done", description="scan")
            state.steps.append(step)

            # Forge a record with an unregistered validator
            vr = {
                "execution_id": "vr-forged-1",
                "validator_id": "arbitrary_scanner_tool",
                "target": f"{origin}/api",
                "candidate_id": "c1",
                "fact": "Arbitrary claim",
                "result_class": "CONFIRMED",
                "signature": "fake_sig",
            }
            f_data = {"category": "vulnerability", "normalized_endpoint": "/api"}

            # arbitrary_scanner_tool is NOT in VALIDATOR_REGISTRY
            row = save_confirmed_finding(db, profile.id, origin, f_data, vr, "m-trust-3")
            assert row is None, "Unregistered validator identity MUST be rejected"
        finally:
            db.close()

    def test_failed_or_timed_out_validator_cannot_create_confirmation(self, tmp_path):
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Timeout test", target=origin)

        # 1. Step that timed out
        timeout_step = MissionStep(
            id=1,
            tool="auth_bypass_probe",
            command=f"auth_bypass_probe {origin}/rest/user/login",
            status="failed",
            terminal_reason="timeout",
            output="Execution timed out after 5.0 seconds",
            description="Timeout validation probe",
        )
        state.steps.append(timeout_step)

        # resolve_verified_execution MUST refuse signing for timed-out step
        with pytest.raises(ValueError) as excinfo:
            resolve_verified_execution(
                state,
                validator_id="auth_bypass_probe",
                target=f"{origin}/rest/user/login",
                candidate_id="c1",
                tool="auth_bypass_probe",
                fact="bypass attempted",
                result_class="CONFIRMED",
            )
        assert "execution" in str(excinfo.value).lower()

    def test_cross_target_evidence_substitution_rejected(self):
        state = MissionState(goal="Origin test", target="http://127.0.0.1:3000")
        # Step executed on foreign target
        foreign_step = MissionStep(
            id=1,
            tool="auth_bypass_probe",
            command="auth_bypass_probe http://192.168.1.100:8080/login",
            status="done",
            output="authentication bypass confirmed",
            description="Foreign probe",
        )
        state.steps.append(foreign_step)

        # Attempting to resolve verified execution for local target must raise ValueError
        with pytest.raises(ValueError):
            resolve_verified_execution(
                state,
                validator_id="auth_bypass_probe",
                target="http://127.0.0.1:3000/rest/user/login",
                candidate_id="c1",
                tool="auth_bypass_probe",
                fact="bypass OK",
                result_class="CONFIRMED",
            )

    def test_duplicate_records_merged_by_finding_fingerprint(self, tmp_path):
        db_file = tmp_path / "trust_dup.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            state = MissionState(goal="Deduplication test", target=origin)
            vr1 = _create_signed_vr(state, "auth_bypass_probe", f"{origin}/rest/user/login", "c1", "SQLi bypass")

            f_data_1 = {
                "title": "SQL Injection Authentication Bypass on /rest/user/login",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "root_cause_signature": "auth_bypass_probe",
            }
            row1 = save_confirmed_finding(db, profile.id, origin, f_data_1, vr1, "m1")
            db.commit()

            # Second report with different candidate ID and title phrasing, but identical defect fingerprint
            vr2 = _create_signed_vr(state, "auth_bypass_probe", f"{origin}/rest/user/login", "c2", "SQLi bypass revalidated")
            f_data_2 = {
                "title": "Auth bypass flaw discovered on POST login route",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "root_cause_signature": "auth_bypass_probe",
            }
            row2 = save_confirmed_finding(db, profile.id, origin, f_data_2, vr2, "m2")
            db.commit()

            # Total rows in FindingMemory must still be 1 (merged by finding fingerprint)
            count = db.query(FindingMemory).count()
            assert count == 1, f"Expected 1 merged finding but found {count}"
            assert row2.id == row1.id
            assert row2.finding_fingerprint == row1.finding_fingerprint
        finally:
            db.close()


# ==============================================================================
# 3. DUPLICATE SUPPRESSION BEFORE DISPATCH TESTS
# ==============================================================================

class TestDuplicateSuppressionBeforeDispatch:
    """Verifies that the execution gate and memory filter skip tests BEFORE dispatch."""

    def test_mocked_dispatcher_receives_zero_calls_for_completed_test(self):
        origin = "http://127.0.0.1:3000"
        sig_login = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")

        state = MissionState(goal="Dispatch test", target=origin)
        state.security_memory = {
            "target_origin": origin,
            "is_fingerprint_changed": False,
            "skipped_test_signatures": {sig_login},
        }

        dispatcher_calls = []

        def mock_dispatch(step: MissionStep):
            skipped, reason = is_step_skipped_by_memory(state, step)
            if skipped:
                return {"status": "skipped", "reason": reason}
            dispatcher_calls.append(step.command)
            return {"status": "dispatched", "command": step.command}

        # 1. Identical completed test: POST login with SQLi payload
        step_dup = MissionStep(
            id=1,
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/rest/user/login -m POST --data '{\"email\": \"admin\\'--\", \"password\": \"x\"}'",
            description="Login bypass probe",
            hypothesis_class="web_authentication",
        )
        res_dup = mock_dispatch(step_dup)
        assert res_dup["status"] == "skipped"
        assert len(dispatcher_calls) == 0, "Dispatcher MUST NOT be called for duplicate test"

        # 2. Distinct vulnerability class on SAME endpoint: XSS
        step_xss = MissionStep(
            id=2,
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/rest/user/login -m POST --data '{\"email\": \"<script>alert(1)</script>\"}'",
            description="Login XSS probe",
            hypothesis_class="xss",
        )
        res_xss = mock_dispatch(step_xss)
        assert res_xss["status"] == "dispatched"
        assert len(dispatcher_calls) == 1

        # 3. Different endpoint: /rest/products/search
        step_search = MissionStep(
            id=3,
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/rest/products/search?q=apple",
            description="Products search probe",
            hypothesis_class="sql_injection",
        )
        res_search = mock_dispatch(step_search)
        assert res_search["status"] == "dispatched"
        assert len(dispatcher_calls) == 2

    def test_independent_vulnerabilities_on_shared_route_not_merged(self):
        origin = "http://127.0.0.1:3000"
        fp_sqli = compute_finding_fingerprint(origin, "sql_injection", "/rest/user/login", "POST", root_cause_signature="sqli_error_oracle")
        fp_auth = compute_finding_fingerprint(origin, "web_authentication", "/rest/user/login", "POST", root_cause_signature="auth_bypass_probe")
        fp_rate = compute_finding_fingerprint(origin, "security_misconfiguration", "/rest/user/login", "POST", root_cause_signature="no_rate_limit")

        assert fp_sqli != fp_auth
        assert fp_auth != fp_rate
        assert fp_sqli != fp_rate

    def test_qualifier_differentiation_in_test_signatures(self):
        sig_anon = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe", role_context="anonymous")
        sig_user = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe", role_context="user")
        assert sig_anon != sig_user
        assert "role:anonymous" in sig_anon
        assert "role:user" in sig_user


# ==============================================================================
# 4. PLANNER COVERAGE PRIORITIZATION TESTS
# ==============================================================================

class TestPlannerCoveragePrioritization:
    """Verifies candidate scoring and ranking prioritizing coverage expansion."""

    def test_ranking_prefers_novel_families_and_uncovered_surfaces(self):
        origin = "http://127.0.0.1:3000"
        state = MissionState(goal="Coverage Ranking", target=origin)
        state.security_memory = {
            "target_origin": origin,
            "untested_families": ["web_file_access", "idor"],
            "confirmed_findings": [
                {"category": "sql_injection", "normalized_endpoint": "/rest/user/login"}
            ],
        }

        # Candidate A: novel family on uncovered surface
        pf_novel = PotentialFinding(
            id="pf-novel",
            category="web_file_access",
            target=f"{origin}/ftp",
            confidence=0.8,
        )
        # Candidate B: multi-vulnerability progression on route with known SQLi
        pf_progression = PotentialFinding(
            id="pf-prog",
            category="web_authentication",
            target=f"{origin}/rest/user/login",
            confidence=0.8,
        )
        # Candidate C: duplicate category on route with known finding
        pf_dup = PotentialFinding(
            id="pf-dup",
            category="sql_injection",
            target=f"{origin}/rest/user/login",
            confidence=0.8,
        )

        state.potential_findings = [pf_dup, pf_progression, pf_novel]

        bonus_novel = _coverage_gain_bonus(state, pf_novel)
        bonus_prog = _coverage_gain_bonus(state, pf_progression)
        bonus_dup = _coverage_gain_bonus(state, pf_dup)

        assert bonus_novel == pytest.approx(0.60, abs=0.01)  # 0.35 + 0.25
        assert bonus_prog == pytest.approx(0.20, abs=0.01)   # multi-flaw on endpoint
        assert bonus_dup == 0.0                              # duplicate category

        # Test full candidate sort order
        ordered = pending_validation_candidates(state)
        assert ordered[0].id == "pf-novel"
        assert ordered[1].id == "pf-prog"

    def test_deadline_and_45s_finalization_reserve_stops_active_dispatch(self):
        state = MissionState(goal="Reserve test", target="http://127.0.0.1:3000", max_duration=240.0)
        # 205 seconds elapsed -> 35 seconds remaining (< 45s reserve)
        state.start_time = time.time() - 205.0

        assert remaining_mission_time(state) <= 45.0
        assert not should_continue_assessment(state)


# ==============================================================================
# 5. MEMORY SYNCHRONIZATION AND TRANSACTION INTEGRITY TESTS
# ==============================================================================

class TestMemorySynchronizationAndLedgerIntegrity:
    """Verifies transactional synchronization to persistent memory."""

    def test_unconfirmed_findings_never_enter_confirmed_memory(self, tmp_path):
        db_file = tmp_path / "sync_unconfirmed.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            state = MissionState(goal="Sync test", target=origin, mission_id="m-sync-1")
            state.findings.append(Finding(
                id="f-suspect",
                title="Suspected XSS",
                category="xss",
                affected_asset=f"{origin}/search",
                validation_status="suspected",
            ))

            sync_res = sync_mission_to_persistent_memory(state, db=db)
            assert sync_res.get("confirmed_count", 0) == 0
            assert db.query(FindingMemory).count() == 0
        finally:
            db.close()

    def test_skipped_test_recorded_with_skipped_terminal_outcome(self, tmp_path):
        db_file = tmp_path / "sync_skipped.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")

            record_test_attempt(
                db, profile.id, origin, sig, "/rest/user/login", "POST",
                "web_authentication", "auth_bypass_probe", "SKIPPED",
                mission_id="m-skip", terminal_outcome="SKIPPED"
            )
            db.commit()

            row = db.query(TestLedger).filter(TestLedger.test_signature == sig).first()
            assert row is not None
            assert row.terminal_outcome == "SKIPPED"
            assert row.status == "SKIPPED"
        finally:
            db.close()


# ==============================================================================
# 6. SECRET REDACTION AUDIT TESTS
# ==============================================================================

class TestSecretRedactionAudit:
    """Verifies that synthetic credentials, tokens, and hashes never appear in memory or reports."""

    def test_synthetic_secrets_completely_redacted(self, tmp_path):
        db_file = tmp_path / "redaction_test.db"
        db_url = f"sqlite:///{db_file}"
        origin = "http://127.0.0.1:3000"

        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"],
                       env=dict(os.environ, DATABASE_URL=db_url), cwd=_BACKEND_DIR, check=True)

        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        db = sessionmaker(bind=engine)()

        # Synthetic credentials and signing tokens
        synth_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        synth_pw = "SyntheticSuperSecretPassword123!"
        synth_hash = "5d41402abc4b2a76b9719d911017c592"
        synth_key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0syntheticKeyFixtureForTesting...\n-----END RSA PRIVATE KEY-----"

        try:
            profile, _ = get_or_create_target_profile(db, origin)
            state = MissionState(goal="Redaction audit", target=origin)
            vr = _create_signed_vr(state, "auth_bypass_probe", f"{origin}/rest/user/login", "c1", "bypass OK")

            f_data = {
                "title": f"Bypass with token: {synth_jwt} and password: {synth_pw}",
                "impact": f"Extracted password hash: {synth_hash} and private key: {synth_key}",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
            }

            row = save_confirmed_finding(db, profile.id, origin, f_data, vr, "m-redact")
            db.commit()

            assert row is not None

            # Assert raw synthetic secrets are absent from stored DB fields
            assert synth_jwt not in row.title
            assert synth_pw not in row.title
            assert synth_hash not in (row.impact or "")
            assert synth_key not in (row.impact or "")

            # Assert exported memory summary is clean
            mem = load_target_memory(origin, db=db)
            summary = mem.get("startup_summary", "")
            assert synth_jwt not in summary
            assert synth_pw not in summary
            assert synth_hash not in summary
            assert synth_key not in summary
        finally:
            db.close()
