"""Phase 7 fixes — regression tests for the discovery/budget failures
observed in benchmark shop_ctf_postfix_oxalpha_v3 (Ox-Alpha, Juice Shop).

Areas covered:
A. soft-200 detection (SOFT_200_DETECTED behavioral signal)
B. scanner repetition suppression (canonical strategy budget)
C. auth surface candidate creation (registry -> web_authentication candidate)
D. JS login-route extraction (general JS/REST patterns -> auth surface)
E. auth probe target binding (' OR true-- never redirected to admin config)
F. canonical candidate identity (URL spelling variants are one candidate)
G. generate_validated model telemetry
H. provider rate-limit fallback/cooldown (bounded, never mission-long)
"""
import time
import types

import pytest


# ── helpers ──────────────────────────────────────────────────────────────────

def _mk_state(**kw):
    from app.nexus.models import MissionState
    st = MissionState(goal="black-box assessment", target="http://127.0.0.1:3000",
                      start_time=time.time(), max_duration=600.0)
    for k, v in kw.items():
        setattr(st, k, v)
    return st


FFUF_SOFT200 = "\n".join(
    f"/p{i} [Status: 200, Size: 9393, Words: 466, Lines: 34]" for i in range(12))


def _pf(category, target):
    from app.nexus.models import PotentialFinding
    return PotentialFinding(
        id="pfX", category=category, target=target,
        evidence_refs=["e1"], confidence=0.55,
        validation_candidates=("HTTP request/response",),
        priority="medium")


# ── A. soft-200 detection ────────────────────────────────────────────────────

class TestSoft200Detection:
    def test_ffuf_soft200_output_sets_signal(self):
        from app.nexus.surface_tracker import record_soft200_signal, soft200_detected
        st = _mk_state()
        assert record_soft200_signal(st, FFUF_SOFT200, "ffuf",
                                     host="127.0.0.1:3000") is True
        assert soft200_detected(st) is True
        sig = st.behavioral_signals["SOFT_200_DETECTED"]
        assert sig["status"] == 200 and sig["size"] == 9393
        assert sig["hits"] >= 10
        # second recording is not a new event
        assert record_soft200_signal(st, FFUF_SOFT200, "dirsearch") is False

    def test_non_scanner_tool_never_sets_signal(self):
        from app.nexus.surface_tracker import record_soft200_signal
        st = _mk_state()
        assert record_soft200_signal(st, FFUF_SOFT200, "local_http_fetch") is False
        assert record_soft200_signal(st, FFUF_SOFT200, "nmap") is False

    def test_heterogeneous_scan_output_is_not_soft200(self):
        from app.nexus.surface_tracker import record_soft200_signal
        out = "\n".join(
            f"/p{i} [Status: 200, Size: {1000 + i}, Words: 46, Lines: 3]"
            for i in range(15))
        st = _mk_state()
        assert record_soft200_signal(st, out, "ffuf") is False

    def test_directory_enumeration_suspended_under_signal(self):
        """The deterministic validation chain must refuse wordlist scanners
        once SOFT_200_DETECTED is active for the target host."""
        from app.nexus.validation import next_validation_step
        st = _mk_state()
        st.behavioral_signals = {"SOFT_200_DETECTED": {
            "hosts": ["127.0.0.1:3000"], "hits": 12, "status": 200,
            "size": 9393, "tools": ["ffuf"]}}
        pf = _pf("web_configuration", "http://127.0.0.1:3000/")
        step = next_validation_step(st, pf)
        if step is not None:
            scanner_names = {"ffuf", "dirsearch", "gobuster", "dirb",
                             "feroxbuster", "wfuzz", "dirbuster", "katana"}
            assert step.tool not in scanner_names
            assert "-w" not in (step.command or "")   # no wordlist scanners

    def test_directive_rendered_for_reflection(self):
        from app.nexus.surface_tracker import render_soft200_directive
        st = _mk_state()
        st.behavioral_signals = {"SOFT_200_DETECTED": {
            "hosts": [], "hits": 14, "status": 200, "size": 9393,
            "tools": ["ffuf"]}}
        block = render_soft200_directive(st)
        assert "SOFT_200_DETECTED" in block
        assert "ffuf" in block or "wordlist" in block


# ── B/F. canonical identity + repetition suppression ─────────────────────────

class TestCanonicalIdentity:
    def test_equivalent_url_forms_share_one_key(self):
        from app.nexus.validation_control import candidate_key
        a = candidate_key("web_configuration", "http://127.0.0.1:3000/")
        b = candidate_key("web_configuration", "http://127.0.0.1:3000")
        c = candidate_key("web_configuration", "http://127.0.0.1:3000//")
        d = candidate_key("web_configuration", "http://127.0.0.1:3000///x/")
        assert a == b == c
        assert d == "web_configuration|http://127.0.0.1:3000/x"

    def test_case_and_fragment_normalized(self):
        from app.nexus.validation_control import canonical_target as ct
        assert ct("HTTP://LOCALHOST:3000/Login") == \
               ct("http://localhost:3000/Login#signin")
        assert ct("http://h:80/x?b=2&a=1").endswith("/x?b=2&a=1")

    def test_benchmark_repetition_reproduced_and_blocked(self):
        """Reproduce the exact v3 failure: ffuf then dirsearch on slash-
        variant targets must share ONE tracker; gobuster/dirb/feroxbuster
        must be refused for that candidate afterwards."""
        from app.nexus.validation_control import (
            apply_validation_control, tracker_for, candidate_key)

        st = _mk_state()
        pf_alias_1 = _pf("web_configuration", "http://127.0.0.1:3000/")
        pf_alias_2 = _pf("web_configuration", "http://127.0.0.1:3000")

        r1 = apply_validation_control(st, pf_alias_1, "ffuf", True, 5,
                                      "output", elapsed=77.0)
        r2 = apply_validation_control(st, pf_alias_2, "dirsearch", True, 4,
                                      "output", elapsed=121.0)
        # one shared canonical tracker despite different spellings
        key = candidate_key("web_configuration", "http://127.0.0.1:3000//")
        t = tracker_for(st, key)
        assert t["attempts"] == 2
        assert t["strategy_uses"]["directory_enumeration"] == 2
        assert r2["candidate"] == r1["candidate"]

        # further wordlist scanners must be refused for this candidate:
        from app.nexus.validation import next_validation_step
        pf = _pf("web_configuration", "http://127.0.0.1:3000")
        for _ in range(6):
            step = next_validation_step(st, pf)
            if step is None:
                break
            assert step.tool not in ("ffuf", "dirsearch", "gobuster", "dirb",
                                     "feroxbuster", "wfuzz", "katana"), step.command

    def test_probe_registry_canonical_dedup(self):
        from app.nexus.validation import _used_probes
        st = _mk_state()
        st.probed_urls = ["http://127.0.0.1:3000/ftp"]
        used = _used_probes(st)
        assert ("local_http_fetch", "http://127.0.0.1:3000/ftp/") not in used
        assert ("local_http_fetch", "http://127.0.0.1:3000/ftp") in used


# ── C. auth surface -> web_authentication candidate ─────────────────────────

class TestAuthSurfaceBinding:
    def test_login_surface_creates_auth_candidate(self):
        from app.nexus.surface_tracker import register_surfaces
        from app.nexus.validation import generate_validation_candidates
        st = _mk_state()
        register_surfaces(st, [("/login", None)], source_tool="browser_observe",
                          evidence_ref="e7", host="127.0.0.1:3000")
        cands = generate_validation_candidates(st)
        auth = [c for c in cands if c.category == "web_authentication"
                and c.target.rstrip("/") == "http://127.0.0.1:3000/login"]
        assert auth, [c.target for c in cands]
        assert auth[0].confidence >= 0.45
        assert auth[0].confidence < 0.9      # candidate, never proof

    def test_terminal_auth_surface_not_resurrected(self):
        from app.nexus.surface_tracker import (
            register_surfaces, mark_surface_status, SURFACE_STATUS_ABANDONED)
        from app.nexus.validation import generate_validation_candidates
        st = _mk_state()
        register_surfaces(st, [("/login", None)], source_tool="browser_observe",
                          host="127.0.0.1:3000")
        mark_surface_status(st, "/login", SURFACE_STATUS_ABANDONED,
                            host="127.0.0.1:3000", reason="closed")
        cands = generate_validation_candidates(st)
        assert not [c for c in cands
                    if "/login" in (c.target or "")
                    and c.category == "web_authentication"]

    def test_auth_candidate_ranks_above_root_config_candidate(self):
        """The v3 failure mode: /login ignored while root noise candidates
        were validated six cycles running."""
        from app.nexus.surface_tracker import register_surfaces
        from app.nexus.validation import (
            generate_validation_candidates, pending_validation_candidates)
        st = _mk_state()
        register_surfaces(st, [("/login", None)], source_tool="browser_observe",
                          host="127.0.0.1:3000")
        # stale root noise like the benchmark's
        item = types.SimpleNamespace(
            id="e1", normalized_fact="endpoint '/config' found in dirsearch output",
            target="http://127.0.0.1:3000", sources=["dirsearch"],
            source_tool="dirsearch", observation="", timestamp=time.time())
        st.evidence_items.append(item)
        update_pf = generate_validation_candidates(st)
        st.potential_findings = update_pf
        pending = pending_validation_candidates(st)
        assert pending, "queue must not be empty"
        assert pending[0].category == "web_authentication"
        assert "/login" in pending[0].target


# ── D. JS -> REST route extraction ───────────────────────────────────────────

MINIFIED_MAIN_JS = (
    '(function(){var e=angular.module("app",[...]);'
    'e.factory("authService",["$http",function(t){return{'
    'login:function(n){return t.post("/rest/user/login",{email:n.email,password:n.password})},'
    'logout:function(){return t.post("/rest/user/logout",{})}};}]);'
    'e.config([ "$routeProvider",function(r){r.when("/login",{templateUrl:"views/login.html",controller:"LoginCtrl"})'
    '.when("/profile",{templateUrl:"views/profile.html"})'
    '.otherwise({redirectTo:"/"});}]);'
    'var s="/rest/user/whoami";t.get(s);})();'
)


class TestJsRouteExtraction:
    def test_js_bundle_body_yields_rest_login_surface(self):
        from app.nexus.surface_tracker import (
            extract_surface_hints, register_surfaces, classify_surface)
        hints = extract_surface_hints(MINIFIED_MAIN_JS, "local_http_fetch")
        paths = [p for p, _ in hints]
        assert "/rest/user/login" in paths, paths
        cls, _score = classify_surface("/rest/user/login")
        assert cls == "auth"

    def test_extracted_route_becomes_candidate_and_injection_probe(self):
        """End-to-end deterministic path: JS body -> auth surface ->
        web_authentication candidate -> credential-injection POST against
        /rest/user/login."""
        from app.nexus.surface_tracker import (
            extract_surface_hints, register_surfaces)
        from app.nexus.validation import (
            generate_validation_candidates, next_validation_step)
        st = _mk_state()
        register_surfaces(st, extract_surface_hints(MINIFIED_MAIN_JS,
                                                    "local_http_fetch"),
                          source_tool="local_http_fetch",
                          evidence_ref="e9", host="127.0.0.1:3000")
        cands = generate_validation_candidates(st)
        login_cands = [c for c in cands
                       if c.category == "web_authentication"
                       and c.target.rstrip("/")
                       == "http://127.0.0.1:3000/rest/user/login"]
        assert login_cands
        st.potential_findings = cands
        # Baseline probe runs first (differential proof requires baseline 401/403 before SQLi bypass)
        baseline_step = next_validation_step(st, login_cands[0])
        assert baseline_step is not None
        assert "wrong_pass__baseline" in (baseline_step.command or "")
        baseline_step.outcome = {"http_status": 401}
        baseline_step.status = "done"
        st.steps.append(baseline_step)

        step = next_validation_step(st, login_cands[0])
        assert step is not None
        assert "-m POST" in step.command or "--method POST" in step.command
        assert "/rest/user/login" in step.command
        assert "OR true--" in step.command

    def test_no_hardcoded_juiceshop_strings_in_extractor(self):
        """Generalization guard: an equivalent route on ANY other API prefix /
        naming scheme must classify identically (no target special-cases)."""
        from app.nexus.surface_tracker import classify_surface
        for p in ("/api/v2/authenticate", "/rest/session",
                  "/graphql/signin", "/svc/user/login"):
            cls, _ = classify_surface(p.lstrip("/"))
            assert cls in ("auth", "api"), p


# ── E. auth probe target consistency ─────────────────────────────────────────

class TestAuthProbeTargetBinding:
    ADMIN_URL = "http://127.0.0.1:3000/rest/admin/application-configuration"
    LOGIN_URL = "http://127.0.0.1:3000/rest/user/login"

    def test_admin_config_is_not_an_auth_path_anymore(self):
        from app.nexus.validation import _auth_path, ensure_auth_probe_target
        assert _auth_path(self.ADMIN_URL) is False
        assert ensure_auth_probe_target(self.ADMIN_URL) is False
        assert ensure_auth_probe_target(self.LOGIN_URL) is True

    def test_admin_config_candidate_gets_get_probe_not_injection(self):
        """Exact v3 reproduction: payload "' OR true--" must NOT be executed
        against /rest/admin/application-* ."""
        from app.nexus.validation import next_validation_step
        st = _mk_state()
        pf = _pf("web_configuration", self.ADMIN_URL)
        step = next_validation_step(st, pf)
        if step is not None and "application-configuration" in (step.command or ""):
            assert "--data" not in (step.command or "")
            assert "OR true--" not in (step.command or "")
        elif step is not None:
            # Authentication context acquisition redirects strictly to an auth login path, never /rest/admin/application-*
            assert "application-" not in (step.command or "")

    def test_web_authentication_category_required_for_injection(self):
        """Even on an auth-classified URL, a NON-authentication category
        candidate must not receive credential-injection probes (the probe
        must belong to an authentication candidate)."""
        from app.nexus.validation import next_validation_step
        st = _mk_state()
        # /admin classifies auth but the candidate category is configuration
        pf = _pf("web_configuration", "http://127.0.0.1:3000/admin")
        step = next_validation_step(st, pf)
        if step is not None:
            assert "--data" not in (step.command or "")

    def test_misdirected_post_is_not_bypass_proof(self):
        """Planner labeling: an injected-credential POST to a non-auth URL is
        never treated as an auth-bypass probe (no proof can derive)."""
        from app.nexus.validation import validation_result_facts
        out = ("[local_http_fetch] POST http://127.0.0.1:3000/"
               "rest/admin/application-configuration -> HTTP 200\n"
               '{"configuration": {"showDiscontinuedProducts": false}}')
        recs = validation_result_facts(out, "local_http_fetch", "s19",
                                       auth_bypass_probe=False)
        assert not [r for r in recs if r.get("type") == "auth_bypass_confirmed"]

    def test_genuine_login_success_is_bypass_proof(self):
        from app.nexus.validation import validation_result_facts
        tok = ".".join([
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJ1c2VySWQiOjEsImVtYWlsIjoiYUBiLmMifQ",
            "4f8BqD_example_signature_token",
        ])
        out = ('[local_http_fetch] POST '
               'http://127.0.0.1:3000/rest/user/login -> HTTP 200\n'
               f'{{"authentication":{{"token":"{tok}","umail":"a@b.c"}}}}')
        recs = validation_result_facts(out, "local_http_fetch", "s20",
                                       auth_bypass_probe=True,
                                       baseline_rejected=True)
        assert any(r.get("type") == "auth_bypass_confirmed"
                   and "/rest/user/login" in (r.get("target") or "")
                   for r in recs)


# ── G/H. model telemetry + bounded cooldown ──────────────────────────────────

@pytest.fixture()
def trace_file(tmp_path, monkeypatch):
    p = tmp_path / "ai_traces_test.jsonl"
    import app.nexus.tracing as tracing
    monkeypatch.setattr(tracing, "TRACE_FILE", str(p))
    yield p


def _read_calls(path):
    import json
    out = []
    with open(path) as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("agent") == "ModelCall":
                out.append(rec)
    return out


class TestModelTelemetryAndCooldown:
    def setup_method(self):
        from app.nexus.router import reset_model_blacklist
        reset_model_blacklist()

    def teardown_method(self):
        from app.nexus.router import reset_model_blacklist
        reset_model_blacklist()

    @pytest.mark.asyncio
    async def test_successful_call_logs_requested_and_used_model(
            self, trace_file, monkeypatch):
        _instructor = pytest.importorskip("instructor")
        from pydantic import BaseModel as _BM

        class Out(_BM):
            ok: bool = True

        async def _fake_create(**kw):
            raw = types.SimpleNamespace(usage=types.SimpleNamespace(
                prompt_tokens=11, completion_tokens=3))
            return Out(), raw

        class FakeCompletions:
            create_with_completion = staticmethod(_fake_create)

        class FakeClient:
            chat = types.SimpleNamespace(completions=FakeCompletions())

        monkeypatch.setattr(_instructor, "from_litellm",
                            lambda ac, mode=None: FakeClient())
        from app.nexus.router import generate_validated
        await generate_validated("primary-model-x", "prompt", Out)
        calls = _read_calls(trace_file)
        assert calls, "telemetry record missing"
        rec = [c for c in calls if c.get("event") != "model_cooldown"][0]
        assert rec["model_requested"] == "primary-model-x"
        assert rec["model_used"] == "primary-model-x"
        assert rec["fallback"] is False
        assert rec["status"] == "ok"
        assert rec["latency_ms"] >= 0
        assert rec["prompt_tokens"] == 11 and rec["completion_tokens"] == 3
        assert "prompt" not in json_keys(rec)

    @pytest.mark.asyncio
    async def test_rate_limit_falls_back_with_telemetry_and_cooldown(
            self, trace_file, monkeypatch):
        _instructor = pytest.importorskip("instructor")
        from pydantic import BaseModel as _BM

        class Out(_BM):
            ok: bool = True

        FLAKY = {"n": 0}

        async def _fake_create(**kw):
            if kw["model"] == "primary-model-x":
                raise RuntimeError("429 Too Many Requests: rate limited")
            return Out(), types.SimpleNamespace(usage=None)

        class FakeCompletions:
            create_with_completion = staticmethod(_fake_create)

        class FakeClient:
            chat = types.SimpleNamespace(completions=FakeCompletions())

        monkeypatch.setattr(_instructor, "from_litellm",
                            lambda ac, mode=None: FakeClient())
        monkeypatch.setattr("app.core.config.HEXSTRIKE_PRIMARY_MODEL",
                            "primary-model-x")
        monkeypatch.setattr("app.core.config.HEXSTRIKE_FALLBACK_MODEL",
                            "fallback-model-y")

        from app.nexus.router import generate_validated, model_available
        res = await generate_validated("primary-model-x", "p", Out)
        assert res.ok is True
        calls = _read_calls(trace_file)
        errs = [c for c in calls if c.get("status") == "error"]
        oks = [c for c in calls if c.get("status") == "ok"]
        cooldowns = [c for c in calls if c.get("event") == "model_cooldown"]
        assert errs and errs[0]["rate_limit_event"] is True
        assert errs[0]["failure_category"] == "rate_limit"
        assert oks and oks[0]["fallback"] is True
        assert oks[0]["model_used"] == "fallback-model-y"
        assert cooldowns, "cooldown transition not recorded"
        # primary is cooling, but BOUNDED — it recovers automatically
        assert model_available("primary-model-x") is False
        rec = None
        from app.nexus import router as router_mod
        with router_mod._model_cooldown_lock:
            rec = dict(router_mod._model_cooldowns["primary-model-x"])
        assert 0 < rec["until"] - time.time() <= 3600
        assert rec["events"] >= 1

    def test_cooldown_is_bounded_and_eventually_permanent_only_after_cap(
            self):
        from app.nexus.router import (
            blacklist_model, model_available, _MAX_MODEL_COOLDOWN_EVENTS)
        secs = blacklist_model("m-1", error="429 rate limit exceeded")
        assert 0 < secs <= 3600 * 8
        assert model_available("m-1") is False
        # simulate cooldown expiry
        from app.nexus import router as router_mod
        with router_mod._model_cooldown_lock:
            router_mod._model_cooldowns["m-1"]["until"] = time.time() - 1
        assert model_available("m-1") is True
        # after MAX events the model is dropped for good (bounded retries)
        for _ in range(_MAX_MODEL_COOLDOWN_EVENTS):
            blacklist_model("m-2", error="429")
        assert model_available("m-2") is False

    def test_queue_filter_keeps_last_resort_when_all_cooling(self):
        from app.nexus.router import blacklist_model, _queue_with_cooldowns
        blacklist_model("a", error="429")
        blacklist_model("b", error="connection refused to 127.0.0.1:1")
        q = _queue_with_cooldowns(["a", "b"])
        assert q, "last-resort attempt must always exist"

    def test_reset_clears_all_cooldowns(self):
        from app.nexus.router import (blacklist_model, model_available,
                                      reset_model_blacklist)
        blacklist_model("m-9", error="429")
        assert model_available("m-9") is False
        reset_model_blacklist()
        assert model_available("m-9") is True


def json_keys(obj, acc=None):
    acc = acc or []
    if isinstance(obj, dict):
        for k, v in obj.items():
            acc.append(str(k).lower())
            json_keys(v, acc)
    elif isinstance(obj, list):
        for x in obj:
            json_keys(x, acc)
    return acc


class TestSurfaceTemplateIsolation:
    """Phase 8: register_surfaces must deep-copy the _EMPTY_SURFACE template.

    Regression: the shallow dict() copy aliased the template's
    evidence_refs/test_history/evidence_item_refs lists, so the first
    mission's evidence leaked into every later mission in the same process —
    surfacing as the order-dependent failure of
    TestAuthSurfaceBinding::test_login_surface_creates_auth_candidate
    (phantom evidence inflated n_src and pushed candidate confidence to the
    0.9 proof cap).
    """

    def test_register_surfaces_never_mutates_template(self):
        from app.nexus import surface_tracker
        from app.nexus.models import MissionState
        before = repr(surface_tracker._EMPTY_SURFACE)
        st = MissionState(goal="g", target="http://127.0.0.1:3000")
        surface_tracker.register_surfaces(
            st, [("/login", None)], source_tool="browser_observe",
            evidence_ref="e7", host="127.0.0.1:3000")
        assert repr(surface_tracker._EMPTY_SURFACE) == before

    def test_second_mission_inherits_no_phantom_evidence(self):
        from app.nexus import surface_tracker
        from app.nexus.models import MissionState

        def fresh():
            return MissionState(goal="g", target="http://127.0.0.1:3000")

        a = fresh()
        surface_tracker.register_surfaces(a, [("/login", None)],
                                          source_tool="browser_observe",
                                          evidence_ref=["a1", "a2"],
                                          host="127.0.0.1:3000")
        b = fresh()
        surface_tracker.register_surfaces(b, [("/login", None)],
                                          source_tool="browser_observe",
                                          evidence_ref="b1",
                                          host="127.0.0.1:3000")
        s = surface_tracker.get_surface(b, "/login", "127.0.0.1:3000")
        assert s["evidence_refs"] == ["b1"]
        assert s["test_history"] == []
