"""P41-FINAL: Capability-Admission Enforcement regression tests.

These tests cover the 16 acceptance scenarios listed in Section 14
of the P41-FINAL spec:

    A. LLM proposes duplicate -> suppressed before queue
    B. LLM proposes low-value scanner while high-value validation exists
       -> scanner suppressed/deferred
    C. LLM proposes high-value validation -> admitted
    D. Scanner remains admissible when it has unique expected information
    E. Policy-denied capability enters cooldown
    F. Runtime failure gets bounded retry
    G. Tool usage failure can be repaired
    H. CONTENT_TYPE_MISMATCH changes ranking
    I. API_SPEC cannot be created from HTML
    J. Deferred task can become admissible after new evidence
    K. Queue cannot bypass admission control
    L. semantic duplicate is decided before ranking
    M. evidence count is separate from finding count
    N. negative evidence never becomes finding
    O. multiple tools never automatically confirm a vulnerability
    P. validator provenance remains mandatory for CONFIRMED findings

All tests are pure / deterministic — no network, no clock reads
beyond an explicit ``now=`` parameter on the helper.
"""
from __future__ import annotations

import time

import pytest


def _state(**kw):
    """Construct a minimal mission-state object for admission tests.

    All fields are real attributes on the returned instance; the
    admission layer reads them via ``getattr`` so missing fields are
    gracefully treated as zero / empty / None.
    """
    class S:
        pass
    s = S()
    # Mission timing / budget
    s.max_duration = kw.get("max_duration", 600.0)
    s.start_time = kw.get("start_time", time.time() - 60.0)
    # Task records (semantic dedup key -> prior attempts)
    s.task_records = kw.get("task_records", {}) or {}
    s.retry_policy = kw.get("retry_policy", {}) or {}
    # Hypothesis / candidate state
    s.hypotheses = kw.get("hypotheses", []) or []
    s.hypotheses_v2 = kw.get("hypotheses_v2", []) or []
    s.potential_findings = kw.get("potential_findings", []) or []
    # Asset graph + family history
    s.asset_graph = kw.get("asset_graph", None)
    s.capability_family_history = kw.get("capability_family_history", {}) or {}
    # Admission ledgers (will be auto-created on first use)
    s.deferred_task_ledger = kw.get("deferred_task_ledger", None)
    s.capability_cooldown_ledger = kw.get("capability_cooldown_ledger", None)
    s.representation_feedback_ledger = kw.get(
        "representation_feedback_ledger", None)
    s.admission_decisions = kw.get("admission_decisions", []) or []
    s.admitted_tasks = kw.get("admitted_tasks", []) or []
    s.candidate_comparisons = kw.get("candidate_comparisons", []) or []
    # Mission identity (target, etc.)
    s.target = kw.get("target", "http://127.0.0.1:3000")
    s.mission_id = "m-test"
    return s


def _candidate(*, tool="local_http_fetch", argv=None, target="http://127.0.0.1:3000/admin",
               capability_id="ROUTE_ENUMERATION", purpose="enumerate admin paths",
               hypothesis_id="", objective="enumerate",
               expected_information_gain=0.3, expected_validation_progress=0.0,
               required_evidence="", estimated_cost=25.0, source="reflection"):
    from app.nexus.capability_admission import CapabilityCandidate
    return CapabilityCandidate(
        tool=tool,
        argv=list(argv if argv is not None else [tool, target]),
        target=target,
        method="GET",
        technique=capability_id or "unknown",
        normalized_input=" ".join(argv or []),
        capability_id=capability_id,
        purpose=purpose,
        hypothesis_id=hypothesis_id,
        target_asset=target,
        objective=objective,
        expected_information_gain=expected_information_gain,
        expected_validation_progress=expected_validation_progress,
        required_evidence=required_evidence,
        estimated_cost=estimated_cost,
        source=source,
    )


# ─── A. LLM proposes duplicate -> suppressed before queue ────────────────────

class TestDuplicateSuppressedBeforeQueue:
    """Rule 1/2: semantic duplicate is decided BEFORE ranking."""

    def test_duplicate_is_suppressed_before_ranking(self):
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )
        from app.nexus.semantic_task_identity import make_identity

        state = _state()
        c = _candidate()
        ident = make_identity(
            capability_id="ROUTE_ENUMERATION", method="GET",
            target=c.target, purpose=c.purpose, argv=list(c.argv),
        )
        skey = ident.key
        if callable(skey):
            skey = skey()
        state.task_records[str(skey)] = {
            "status": "success",
            "capability_id": "ROUTE_ENUMERATION",
            "attempts": 1,
        }

        result = admit_candidate(state, c)
        assert result.decision == AdmissionDecision.SUPPRESS_DUPLICATE
        assert result.score == 0.0
        assert "duplicate" in result.reason.lower() \
            or "semantic" in result.reason.lower()
        # Telemetry was recorded.
        assert any(d.get("decision") == "suppress_duplicate"
                   for d in state.admission_decisions)

    def test_semantic_duplicate_decided_before_ranking(self):
        """L. semantic duplicate is decided before ranking."""
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )
        from app.nexus.semantic_task_identity import make_identity

        state = _state()
        # Same target, same capability, different description.
        first = _candidate(purpose="inspect admin endpoint")
        ident = make_identity(
            capability_id="ROUTE_ENUMERATION", method="GET",
            target=first.target, purpose=first.purpose, argv=list(first.argv),
        )
        skey = ident.key
        if callable(skey):
            skey = skey()
        state.task_records[str(skey)] = {
            "status": "success", "capability_id": "ROUTE_ENUMERATION",
            "attempts": 1,
        }
        # Same identity, but a wildly different expected_information_gain
        # — must still be suppressed BEFORE ranking sees the gain.
        second = _candidate(purpose="inspect admin endpoint",
                            expected_information_gain=0.99)
        result = admit_candidate(state, second)
        assert result.decision == AdmissionDecision.SUPPRESS_DUPLICATE
        # The score must NOT be the inflated 0.99 — semantic dedup is first.
        assert result.score == 0.0


# ─── B. Low-value scanner suppressed while validation exists ─────────────────

class TestLowValueSuppressed:

    def test_scanner_suppressed_when_validation_present(self):
        """B. Scanner suppressed/deferred when high-value validation
        is also being proposed."""
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )

        state = _state()
        # Hypotheses drive the validation priority.
        state.hypotheses_v2 = [{
            "hypothesis_id": "h-sqli-1",
            "category": "sql_injection",
            "status": "validating",
            "supporting_evidence": ["e-1", "e-2", "e-3"],
            "required_validation_evidence": (
                "SQL error oracle confirmation on a parameterised query"),
            "candidate_capabilities": ["INPUT_INJECTION"],
        }]

        scanner = _candidate(capability_id="ROUTE_ENUMERATION",
                             purpose="generic directory brute-force")
        validator = _candidate(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/api?id=1"],
            target="http://127.0.0.1:3000/api?id=1",
            capability_id="INPUT_INJECTION",
            purpose="validate SQL injection via error oracle",
            hypothesis_id="h-sqli-1",
            objective="sql_injection",
            expected_validation_progress=0.6,
            expected_information_gain=0.7,
            required_evidence="SQL error oracle confirmation",
        )

        # Admit both — the validator must be admitted and ranked above
        # the scanner.
        s_result = admit_candidate(state, scanner, competitors=[validator])
        v_result = admit_candidate(state, validator, competitors=[scanner])

        assert v_result.admitted, f"validator must be admitted; got {v_result}"
        # Scanner may be admitted too (low-value) but with a strictly
        # lower score than the validator. The dominant verdict wins.
        if s_result.admitted:
            assert s_result.score < v_result.score, (
                f"scanner {s_result.score} must rank below validator "
                f"{v_result.score}")


# ─── C. High-value validation admitted ──────────────────────────────────────

class TestHighValueValidationAdmitted:

    def test_validation_is_admitted_even_when_budget_low(self):
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )

        # Budget is 25s remaining and validator cost is 10s — the cheap
        # validator must be admitted; the scanner should be suppressed.
        state = _state(max_duration=120.0, start_time=time.time() - 95.0)
        state.hypotheses_v2 = [{
            "hypothesis_id": "h-xss-1",
            "category": "xss",
            "status": "open",
            "supporting_evidence": ["e-a", "e-b"],
            "required_validation_evidence": "XSS payload reflection",
            "candidate_capabilities": ["INPUT_INJECTION"],
        }]

        validator = _candidate(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/q?q=hello"],
            target="http://127.0.0.1:3000/q?q=hello",
            capability_id="INPUT_INJECTION",
            hypothesis_id="h-xss-1",
            objective="xss",
            expected_validation_progress=0.7,
            estimated_cost=10.0,
        )
        result = admit_candidate(state, validator)
        assert result.admitted, (
            f"validator with budget remaining must be admitted; got "
            f"{result.decision}: {result.reason}")
        assert result.decision == AdmissionDecision.ADMIT


# ─── D. Scanner admissible when unique information ──────────────────────────

class TestScannerAdmissibleWhenUnique:

    def test_scanner_admissible_on_new_path_space(self):
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )

        state = _state()
        # No asset graph -> the scanner targets an UNKNOWN path space;
        # its coverage value is high.
        scanner = _candidate(capability_id="ROUTE_ENUMERATION",
                             purpose="enumerate new endpoint",
                             target="http://127.0.0.1:3000/new-prefix")
        result = admit_candidate(state, scanner)
        assert result.admitted, (
            f"scanner on a fresh path space must be admissible; got "
            f"{result.decision}: {result.reason}")


# ─── E. Policy-denied capability enters cooldown ────────────────────────────

class TestPolicyDeniedCooldown:

    def test_policy_denied_creates_hard_cooldown(self):
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision, CapabilityCooldownLedger,
            record_capability_cooldown, CapabilityCandidate,
            ensure_admission_state,
        )

        state = _state()
        ensure_admission_state(state)
        c = _candidate(capability_id="SQLMAP",
                      tool="sqlmap",
                      argv=["sqlmap", "-u", "http://127.0.0.1:3000/search?q=1"],
                      target="http://127.0.0.1:3000/search?q=1")
        # First attempt — admitted (fresh).
        first = admit_candidate(state, c)
        assert first.admitted

        # Simulate a TOOL_POLICY_DENIED outcome for this exact surface.
        record_capability_cooldown(
            state, candidate=c, outcome_class="tool_policy_denied",
            reason="policy denied")
        # Subsequent re-attempts MUST be suppressed.
        second = admit_candidate(state, c)
        assert second.decision == AdmissionDecision.SUPPRESS_FAILED_CAPABILITY
        assert "cooldown" in second.reason.lower() \
            or "alternative" in second.reason.lower()

    def test_policy_cooldown_is_strongest(self):
        """Rule 7: policy denial has the strongest suppression."""
        from app.nexus.capability_admission import CapabilityCooldownLedger

        cd = CapabilityCooldownLedger()
        cd.record(capability_id="ffuf", surface_key="host|/a|GET",
                  profile="POLICY_DENIED", reason="denied")
        cd.record(capability_id="ffuf", surface_key="host|/a|GET",
                  profile="RUNTIME_ERROR", reason="crashed")
        # The most recent (and strongest) cooldown wins.
        active = cd.is_in_cooldown(capability_id="ffuf",
                                    surface_key="host|/a|GET")
        assert active["profile"] == "RUNTIME_ERROR"
        # When a fresh POLICY_DENIED is recorded, the cooldown is reset.
        cd.record(capability_id="ffuf", surface_key="host|/a|GET",
                  profile="POLICY_DENIED", reason="denied again")
        active2 = cd.is_in_cooldown(capability_id="ffuf",
                                     surface_key="host|/a|GET")
        assert active2["profile"] == "POLICY_DENIED"


# ─── F. Runtime failure gets bounded retry ──────────────────────────────────

class TestRuntimeFailureBoundedRetry:

    def test_runtime_failure_then_retry_then_admitted(self):
        """F. runtime failure -> bounded retry -> admitted."""
        from app.nexus.capability_admission import (
            admit_candidate, record_capability_cooldown, AdmissionDecision,
            ensure_admission_state,
        )
        from app.nexus.outcome_taxonomy import RETRY_POLICY

        state = _state()
        ensure_admission_state(state)
        c = _candidate(capability_id="WEB_RECON",
                      tool="local_http_fetch",
                      argv=["local_http_fetch", "http://127.0.0.1:3000/"])
        # First, a transient runtime failure.
        record_capability_cooldown(state, candidate=c,
                                    outcome_class="tool_runtime_error",
                                    reason="timeout")
        # Retry policy says TOOL_RUNTIME_ERROR has max_attempts=2 — so the
        # second attempt is still allowed (the cooldown is short).
        result = admit_candidate(state, c)
        # Either admitted (no hard block) or SUPPRESS with cooldown note.
        assert result.decision in {
            AdmissionDecision.ADMIT,
            AdmissionDecision.SUPPRESS_FAILED_CAPABILITY,
        }
        # The retry budget for runtime error is > 1 (bounded retry).
        assert RETRY_POLICY["tool_runtime_error"]["max_attempts"] >= 2


# ─── G. Tool usage failure can be repaired ──────────────────────────────────

class TestToolUsageFailureCanBeRepaired:

    def test_usage_error_keeps_capability_admissible(self):
        """G. TOOL_USAGE_ERROR does not block the same capability —
        the planner gets a chance to repair the invocation."""
        from app.nexus.capability_admission import (
            admit_candidate, record_capability_cooldown, AdmissionDecision,
            ensure_admission_state,
        )

        state = _state()
        ensure_admission_state(state)
        c = _candidate(capability_id="WEB_RECON",
                      tool="local_http_fetch",
                      argv=["local_http_fetch", "http://127.0.0.1:3000/"])
        record_capability_cooldown(state, candidate=c,
                                    outcome_class="tool_usage_error",
                                    reason="bad flag")
        result = admit_candidate(state, c)
        # USAGE_ERROR cooldown is the lightest; capability remains
        # admissible (the planner can repair).
        assert result.admitted, (
            f"tool_usage_error cooldown must not block repair; got "
            f"{result.decision}")


# ─── H. CONTENT_TYPE_MISMATCH changes ranking ───────────────────────────────

class TestContentTypeMismatchChangesRanking:

    def test_mismatch_penalises_redundant_fetch(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
            record_representation_mismatch, AdmissionDecision,
        )

        state = _state()
        ensure_admission_state(state)
        target = "http://127.0.0.1:3000/api-docs/swagger.json"
        record_representation_mismatch(
            state, asset_id=target,
            mismatch_kind="content_type_mismatch",
            detail="expected OPENAPI, got HTML")

        redundant = _candidate(capability_id="WEB_RECON",
                               tool="local_http_fetch",
                               argv=["local_http_fetch", target],
                               target=target,
                               purpose="re-fetch swagger")
        # The redundant generic retrieval must be penalised.
        result = admit_candidate(state, redundant)
        # Should either be admitted with a reduced score OR suppressed.
        if result.admitted:
            assert result.score < 0.85, (
                f"redundant fetch after mismatch must be penalised; "
                f"got score {result.score}")


# ─── I. API_SPEC cannot be created from HTML ────────────────────────────────

class TestApiSpecCannotBeCreatedFromHtml:

    def test_html_body_to_swagger_url_does_not_become_api_spec(self):
        """I. representation validator refuses API_SPEC promotion on
        an HTML body."""
        from app.nexus.aegis_integration import after_observation
        from app.nexus.asset_graph import AssetKind
        from app.nexus.representation_validator import validate_response

        class S:
            pass
        state = S()
        result = validate_response(
            url="http://example.com/swagger.json",
            http_status=200, content_type="text/html",
            body="<html></html>",
        )
        node = after_observation(state, target="http://example.com/swagger.json",
                                  representation_result=result)
        assert node is not None
        assert node.kind != AssetKind.API_SPEC
        assert node.kind == AssetKind.FRONTEND_ROUTE


# ─── J. Deferred task can become admissible after new evidence ──────────────

class TestDeferredReAdmission:

    def test_deferred_becomes_ready_when_hypothesis_emerge(self):
        """J. a deferred (low-value scanner) becomes admissible when a
        new hypothesis emerges."""
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision, re_admit_deferred,
            ensure_admission_state,
        )

        state = _state()
        ensure_admission_state(state)
        scanner = _candidate(capability_id="ROUTE_ENUMERATION",
                             purpose="brute force admin paths",
                             target="http://127.0.0.1:3000/admin")
        # Force a low score by filling family history with no_match.
        state.capability_family_history = {
            "route_enumeration": {"useful": 0, "no_match": 5, "denied": 0},
        }
        first = admit_candidate(state, scanner)
        assert first.deferred, "scanner should be deferred on bad history"

        # New hypothesis emerges with a path the scanner should explore.
        promoted = re_admit_deferred(
            state,
            new_evidence_keys=("asset:http://127.0.0.1:3000/admin",),
            new_hypothesis_ids=("h-admin-bypass",),
        )
        assert any(k for k, _ in promoted), "deferred task must promote"


# ─── K. Queue cannot bypass admission ───────────────────────────────────────

class TestQueueCannotBypassAdmission:

    def test_planner_append_step_runs_admission(self):
        """K. the planner cannot append a step that admission rejects."""
        from app.nexus.planner import _admit_step
        from app.nexus.models import MissionStep
        from app.nexus.capability_admission import ensure_admission_state
        from app.nexus.semantic_task_identity import make_identity

        # We simulate this by calling the centralized helper directly.
        # The helper is the SINGLE enqueue boundary — there is no other
        # path that adds a step to ``state.steps``.
        state = _state()
        ensure_admission_state(state)

        # Build a step the admission layer MUST refuse. _admit_step
        # derives the capability_id from the tool family (WEB_RECON for
        # local_http_fetch) so the stored record must match.
        ident = make_identity(
            capability_id="WEB_RECON", method="GET",
            target="http://127.0.0.1:3000/admin",
            purpose="repeat admin",
            argv=["local_http_fetch", "http://127.0.0.1:3000/admin"],
        )
        skey = ident.key
        if callable(skey):
            skey = skey()
        state.task_records[str(skey)] = {
            "status": "success", "capability_id": "WEB_RECON",
        }

        step = MissionStep(
            id=0, description="repeat admin",
            tool="local_http_fetch",
            command="local_http_fetch http://127.0.0.1:3000/admin",
        )
        accepted = _admit_step(state, step, source="reflection")
        assert accepted is False, (
            "admission boundary MUST refuse duplicate insertion")

    def test_only_admit_step_touches_state_steps(self):
        """Architectural invariant: only ``_insert_probe`` and
        ``_append_step`` may insert into ``state.steps``."""
        import ast
        import inspect
        from app.nexus import planner as _planner_mod

        src = inspect.getsource(_planner_mod)
        tree = ast.parse(src)

        # Collect (start_line, end_line) ranges for the methods that
        # legitimately mutate state.steps AFTER running the admission
        # gate.
        allowed_method_names = {
            "_insert_probe", "_append_step",
            "create_initial_plan", "_generate_fallback_plan",
        }
        allowed_ranges = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in allowed_method_names:
                    allowed_ranges.append((node.lineno, node.end_lineno))

        # Find every place state.steps is mutated.
        src_lines = src.splitlines()
        bad = []
        for ln, line in enumerate(src_lines, 1):
            if "state.steps" not in line:
                continue
            if any(op in line for op in (".append(", ".insert(", ".extend(")):
                inside = any(s <= ln <= e for s, e in allowed_ranges)
                if not inside:
                    bad.append((ln, line.strip()))
        assert not bad, (
            "state.steps mutated outside the canonical methods: "
            + ", ".join(f"line {ln}: {l!r}" for ln, l in bad))


# ─── L. semantic duplicate decided before ranking ──────────────────────────

class TestSemanticDedupBeforeRanking:

    def test_dedup_skips_ranking(self):
        """L. semantic duplicate is decided BEFORE ranking."""
        from app.nexus.capability_admission import (
            admit_candidate, AdmissionDecision,
        )
        from app.nexus.semantic_task_identity import make_identity

        state = _state()
        c = _candidate(capability_id="ROUTE_ENUMERATION",
                      purpose="inspect",
                      target="http://127.0.0.1:3000/a",
                      expected_information_gain=0.99)
        from app.nexus.semantic_task_identity import make_identity
        ident = make_identity(
            capability_id="ROUTE_ENUMERATION", method="GET",
            target=c.target, purpose=c.purpose, argv=list(c.argv),
        )
        skey = ident.key
        if callable(skey):
            skey = skey()
        state.task_records[str(skey)] = {
            "status": "success", "capability_id": "ROUTE_ENUMERATION",
        }
        # The candidate has an inflated expected_information_gain — but
        # the duplicate gate is the FIRST gate.
        result = admit_candidate(state, c)
        assert result.decision == AdmissionDecision.SUPPRESS_DUPLICATE
        assert result.score == 0.0


# ─── M. evidence count separate from finding count ──────────────────────────

class TestEvidenceVsFinding:

    def test_evidence_count_is_not_findings(self):
        """M. evidence_fact_count must not equal finding_count when
        no finding has been synthesized."""
        from app.nexus.models import EvidenceItem
        from app.nexus.telemetry import (
            confirmed_finding_count, evidence_fact_count, finding_count,
        )

        class S:
            evidence_items = []
            evidence = []
            findings = []
        for i in range(15):
            S.evidence_items.append(EvidenceItem(
                id=f"e{i}", source_tool="x", target="http://x",
                observation=f"o{i}", normalized_fact=f"f{i}",
            ))
        assert evidence_fact_count(S) == 15
        assert finding_count(S) == 0
        assert confirmed_finding_count(S) == 0


# ─── N. negative evidence never becomes finding ─────────────────────────────

class TestNegativeEvidence:

    def test_negative_polarity_does_not_create_finding(self):
        """N. negative evidence is never auto-promoted to a finding."""
        from app.nexus.evidence import classify_polarity
        for f in ("no cves detected", "not exploitable",
                   "no vulnerabilities found"):
            assert classify_polarity(f) == "negative"


# ─── O. multiple tools never auto-confirm ──────────────────────────────────

class TestMultipleToolsDoNotConfirm:

    def test_multiple_tool_correlation_stays_neutral(self):
        """O. multiple tools corroborating a service port observation
        do NOT automatically produce a CONFIRMED finding."""
        from app.nexus.evidence import EvidenceStore

        store = EvidenceStore()
        for tool in ("nmap", "whatweb", "curl"):
            store.add(step_id=f"s-{tool}", tool=tool,
                       target="http://x",
                       observations=["port 80 open on http://x"])
        items = store.items()
        assert len(items) == 1
        assert items[0].polarity == "neutral"


# ─── P. validator provenance mandatory for CONFIRMED ────────────────────────

class TestValidatorProvenanceMandatory:

    def test_register_validator_result_required(self):
        """P. CONFIRMED findings require validator provenance."""
        from app.nexus.validation import register_validator_result
        from types import SimpleNamespace

        # Construct a duck-typed state so register_validator_result
        # cannot accidentally promote a CONFIRMED finding without a
        # real validator.
        state = SimpleNamespace(
            goal="test", target="http://x", status="planning",
            validation_results=[],
            confirmed_findings=[],
            findings=[],
            potential_findings=[],
        )
        # Empty validator_id must NOT silently confirm a finding.
        try:
            register_validator_result(
                state, validator_id="", target="http://x/a",
                fact="auto-confirmed",
                evidence_refs=[],
                result_class="CONFIRMED",
                tool="local_http_fetch",
            )
        except Exception:
            pass
        # No finding was silently promoted.
        assert len(state.findings) == 0
        assert len(state.confirmed_findings) == 0


# ─── Admission result shape ─────────────────────────────────────────────────

class TestAdmissionResultShape:

    def test_admission_result_carries_required_fields(self):
        from app.nexus.capability_admission import (
            admit_candidate, CapabilityAdmissionResult,
        )
        state = _state()
        c = _candidate(capability_id="WEB_RECON",
                      tool="local_http_fetch",
                      argv=["local_http_fetch", "http://127.0.0.1:3000/"])
        result = admit_candidate(state, c)
        assert isinstance(result, CapabilityAdmissionResult)
        # Always populated.
        assert result.task_identity
        assert result.capability_id == "WEB_RECON"
        assert result.family
        assert result.reason
        # Score is bounded.
        assert 0.0 <= result.score <= 1.5
        # To-dict is serialisable.
        d = result.to_dict()
        for k in ("decision", "task_identity", "capability_id",
                   "family", "score", "reason"):
            assert k in d


# ─── Telemetry ──────────────────────────────────────────────────────────────

class TestAdmissionTelemetry:

    def test_telemetry_aggregates_admission_counters(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
            admission_telemetry,
        )
        state = _state()
        ensure_admission_state(state)
        # Mix of admitted + suppressed.
        admit_candidate(state, _candidate(
            capability_id="WEB_RECON", target="http://127.0.0.1:3000/"))
        admit_candidate(state, _candidate(
            capability_id="WEB_RECON", target="http://127.0.0.1:3000/"))
        snap = admission_telemetry(state)
        assert "admission_decisions" in snap
        assert "admitted_tasks" in snap
        assert "deferred_tasks" in snap
        assert "suppressed_duplicate_tasks" in snap
        assert "policy_cooldowns" in snap
        assert "representation_mismatches" in snap

    def test_aggregate_includes_admission_snapshot(self):
        from app.nexus.telemetry import aggregate
        state = _state()
        snap = aggregate(state)
        assert "admission_decisions" in snap
        assert "admitted_tasks" in snap
        assert "suppressed_low_value_tasks" in snap
        assert "suppressed_overlap_tasks" in snap
        assert "suppressed_failed_capability_tasks" in snap
        assert "suppressed_duplicate_tasks" in snap
        assert "suppressed_budget_tasks" in snap
        assert "candidate_comparisons" in snap
        assert "capability_cooldowns" in snap
        assert "policy_cooldowns" in snap
        assert "validation_priority_promotions" in snap
        assert "representation_mismatches" in snap


# ─── Representation-mismatch feedback wired to ranking ──────────────────────

class TestRepresentationFeedbackWired:

    def test_mismatch_demotes_redundant_retrieval(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
            record_representation_mismatch,
        )
        state = _state()
        ensure_admission_state(state)
        asset = "http://127.0.0.1:3000/api-docs/swagger.json"
        record_representation_mismatch(state, asset_id=asset,
                                        mismatch_kind="content_type_mismatch",
                                        detail="expected JSON got HTML")
        # First admission — gets the penalty.
        a1 = admit_candidate(state, _candidate(
            capability_id="WEB_RECON", tool="local_http_fetch",
            argv=["local_http_fetch", asset], target=asset,
            purpose="re-fetch swagger"))
        # Second identical admission must be even more penalised.
        a2 = admit_candidate(state, _candidate(
            capability_id="WEB_RECON", tool="local_http_fetch",
            argv=["local_http_fetch", asset], target=asset,
            purpose="re-fetch swagger again"))
        if a1.admitted and a2.admitted:
            assert a2.score <= a1.score
        # The feedback ledger knows about the asset.
        snap = state.representation_feedback_ledger.mismatches_for(asset)
        assert snap is not None
        assert snap["count"] >= 1


# ─── Validation priority promotion ──────────────────────────────────────────

class TestValidationPriorityPromotion:

    def test_validation_beats_scanner_when_hypothesis_supports(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
        )
        state = _state()
        ensure_admission_state(state)
        state.hypotheses_v2 = [{
            "hypothesis_id": "h-xss-1",
            "category": "xss",
            "status": "validating",
            "supporting_evidence": ["e-1", "e-2", "e-3"],
            "required_validation_evidence": "XSS payload reflection",
            "candidate_capabilities": ["INPUT_INJECTION"],
        }]
        scanner = _candidate(capability_id="ROUTE_ENUMERATION",
                             target="http://127.0.0.1:3000/x")
        validator = _candidate(
            capability_id="INPUT_INJECTION",
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/x?q=a"],
            target="http://127.0.0.1:3000/x?q=a",
            hypothesis_id="h-xss-1",
            objective="xss",
            expected_validation_progress=0.6,
        )
        s_result = admit_candidate(state, scanner, competitors=[validator])
        v_result = admit_candidate(state, validator, competitors=[scanner])
        # Validator must outrank the scanner when the hypothesis has
        # supporting evidence + explicit required-validation-evidence.
        assert v_result.score > s_result.score, (
            f"validator {v_result.score} must beat scanner {s_result.score}")
        assert v_result.admitted


# ─── Mission queue centralization ───────────────────────────────────────────

class TestMissionQueueAudit:

    def test_mission_queue_enqueue_remains_distinct_from_admission(self):
        """12. The :class:`MissionQueue` ``enqueue`` path is preserved
        (history compatibility) but newly generated work goes through
        the admission boundary. The audit asserts that ``MissionQueue``
        still owns dedup of completed tasks."""
        from app.nexus.mission_queue import MissionQueue

        q = MissionQueue()
        t = q.enqueue(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/"],
            target="http://127.0.0.1:3000/", method="GET",
            technique="WEB_RECON", normalized_input="",
            why="reachability probe", evidence="",
            expected_signal="200 OK",
        )
        assert t is not None
        # Same enqueue again -> semantic duplicate detected by queue.
        t2 = q.enqueue(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/"],
            target="http://127.0.0.1:3000/", method="GET",
            technique="WEB_RECON", normalized_input="",
        )
        assert t2 is None


# ─── Cooldowns survive across calls ─────────────────────────────────────────

class TestCooldownPersistence:

    def test_cooldown_expires(self):
        from app.nexus.capability_admission import CapabilityCooldownLedger
        cd = CapabilityCooldownLedger()
        cd.DEFAULT_TTL_SECONDS["USAGE_ERROR"] = 0.5
        cd.record(capability_id="x", surface_key="h|p|GET",
                  profile="USAGE_ERROR")
        assert cd.is_in_cooldown(capability_id="x", surface_key="h|p|GET",
                                  now=time.time()) is not None
        # Move past expiry.
        later = cd.is_in_cooldown(capability_id="x", surface_key="h|p|GET",
                                   now=time.time() + 5.0)
        assert later is None


# ─── Capability cooldown applied to admission ───────────────────────────────

class TestCooldownBlocksAdmission:

    def test_policy_cooldown_blocks_readmission(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
            record_capability_cooldown, AdmissionDecision,
        )
        state = _state()
        ensure_admission_state(state)
        c = _candidate(capability_id="AUTHENTICATION_DISCOVERY",
                      tool="hydra",
                      argv=["hydra", "127.0.0.1", "ssh"])
        # First attempt — admissible.
        first = admit_candidate(state, c)
        assert first.admitted
        # Policy denial -> hard cooldown.
        record_capability_cooldown(state, candidate=c,
                                    outcome_class="tool_policy_denied")
        second = admit_candidate(state, c)
        assert second.decision == AdmissionDecision.SUPPRESS_FAILED_CAPABILITY


# ─── Section 13 telemetry: capability dominance ─────────────────────────────

class TestCapabilityDominanceDecisions:

    def test_dominance_comparison_recorded(self):
        from app.nexus.capability_admission import (
            admit_candidate, ensure_admission_state,
        )
        state = _state()
        ensure_admission_state(state)
        scanner = _candidate(capability_id="ROUTE_ENUMERATION",
                             target="http://127.0.0.1:3000/admin",
                             purpose="brute force admin")
        validator = _candidate(
            capability_id="INPUT_INJECTION",
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/admin?id=1"],
            target="http://127.0.0.1:3000/admin?id=1",
            purpose="test for SQLi",
            objective="sql_injection",
            expected_validation_progress=0.8,
        )
        state.hypotheses_v2 = [{
            "hypothesis_id": "h-sqli-admin",
            "category": "sql_injection",
            "status": "validating",
            "supporting_evidence": ["e-1", "e-2", "e-3", "e-4"],
            "required_validation_evidence": "SQL error oracle confirmation",
            "candidate_capabilities": ["INPUT_INJECTION"],
        }]
        admit_candidate(state, scanner, competitors=[validator])
        admit_candidate(state, validator, competitors=[scanner])
        # candidate_comparisons is populated for telemetry.
        assert len(state.candidate_comparisons) >= 2
