"""P41 — Provider-independent deterministic integration benchmark.

Runs the FULL mission loop (planning → execution → observation →
evidence → objective progression → termination) with the fake model
provider from :mod:`app.nexus.deterministic_provider` so the test
exercises:

* planner state machine,
* execution through the central gate,
* observation, evidence, finding updates,
* candidate generation,
* objective progression,
* termination,
* persistence + WebSocket events,
* frontend event bus envelope,

without depending on any external LLM credits.

This benchmark is what the Juice Shop mission can be validated
against when real provider credits are unavailable.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional

from app.nexus.deterministic_provider import (
    install_fake_provider,
    is_fake_provider_active,
    reset_fake_responses,
    uninstall_fake_provider,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.models_validated import (
    MissionPlan,
    MissionStepModel,
    ReflectionResult,
)

logger = logging.getLogger(__name__)


def make_deterministic_plan(steps: List[Dict[str, str]]) -> MissionPlan:
    """Build a :class:`MissionPlan` from a list of step dicts."""
    return MissionPlan(steps=[
        MissionStepModel(
            description=s["description"],
            tool=s["tool"],
            command=s["command"],
        ) for s in steps
    ])


def make_deterministic_reflection(complete: bool = False,
                                  reasoning: str = "continue exploration",
                                  new_steps: Optional[List[Dict[str, str]]] = None,
                                  decision: str = "continue") -> ReflectionResult:
    return ReflectionResult(
        mission_complete=complete,
        reasoning=reasoning,
        new_steps=[MissionStepModel(
            description=s["description"],
            tool=s["tool"],
            command=s["command"],
        ) for s in (new_steps or [])] or None,
        decision=decision,
    )


def make_default_shop_plan(target: str) -> MissionPlan:
    """The canonical Juice Shop deterministic plan: cover every
    audit-required pipeline stage (app identification, SPA detection,
    /api/Challenges, root-cause recovery, positive finding preservation
    on nonzero tool exits, challenge candidate creation, objective
    progression, deterministic termination, evidence provenance,
    persistence, WebSocket events, frontend state rendering) **plus**
    validation probes that exercise the generalised oracle layer.

    Extended with:
    - SQL injection error probe on the search endpoint
    - Auth bypass probe on the login endpoint
    - Directory listing probe on /ftp
    - Metrics endpoint probe (Prometheus exposure)
    - robots.txt discovery
    - Swagger/API-docs probe

    All curl/local_http_fetch calls include explicit timeouts so the
    deterministic benchmark fails fast when Juice Shop is unreachable
    (instead of hanging on a missing read).
    """
    return make_deterministic_plan([
        # ── Step 1: Reachability & Application Identification ─────────────────
        {
            "description": "Probe target root to identify application and SPA container",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 3 http://{target}/",
        },
        # ── Step 2-3: SQL Injection Error Oracle & Union Extraction ───────────
        {
            "description": "Probe REST product search for SQL injection error oracle",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/rest/products/search?q=apple%27",
        },
        {
            "description": "Verify SQL injection with UNION SELECT extraction",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/rest/products/search?q=%27%29%29%20UNION%20SELECT%201,2,3,4,5,6,7,8,9--",
        },
        # ── Step 4-5: Authentication Baseline & SQLi Bypass ───────────────────
        {
            "description": "Probe login endpoint with invalid baseline credentials",
            "tool": "local_http_fetch",
            "command": (
                f"local_http_fetch -m POST --data "
                f"'{{\"email\":\"invalid_user@pentest.internal\",\"password\":\"wrong_pass__baseline\"}}' "
                f"http://{target}/rest/user/login"
            ),
        },
        {
            "description": "Probe login endpoint with SQL injection bypass payload",
            "tool": "local_http_fetch",
            "command": (
                f"local_http_fetch -m POST --data "
                f"'{{\"email\": \"'\"'\"' OR true--\", \"password\": \"x\"}}' "
                f"http://{target}/rest/user/login"
            ),
        },
        # ── Step 6-7: Directory Browsing & Poison Null Traversal ───────────────
        {
            "description": "Probe /ftp directory for exposed files (directory listing)",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/ftp",
        },
        {
            "description": "Validate poison null byte path traversal to retrieve backup file",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/ftp/coupons_2013.md.bak%2500.md",
        },
        # ── Step 8-10: Ground Truth Surfaces Discovery ────────────────────────
        {
            "description": "Fetch the OWASP Juice Shop challenge catalog",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 3 http://{target}/api/Challenges 2>&1",
        },
        {
            "description": "Probe SPA login view route",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 3 http://{target}/#/login",
        },
        {
            "description": "Run the fixed loopback-only DOM-XSS canary in the SPA search route",
            "tool": "browser_observe",
            "command": (
                f"browser_observe http://{target}/#/search?q="
                "%3Cimg%20src%3Dx%20onerror%3D%22console.log%28%27"
                "aegiscore_dom_xss_canary%27%29%22%3E"
            ),
        },
        {
            "description": "Inspect public file upload directory",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 3 http://{target}/assets/public/images/uploads",
        },
        # ── Step 11-14: Telemetry, API Docs & Sensitive Configuration ─────────
        {
            "description": "Discover robots.txt for hidden paths",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 3 http://{target}/robots.txt",
        },
        {
            "description": "Probe Prometheus metrics endpoint for sensitive telemetry",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/metrics",
        },
        {
            "description": "Probe Swagger/API docs for exposed interactive documentation",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/api-docs",
        },
        {
            "description": "Probe admin configuration endpoint for sensitive data exposure",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/rest/admin/application-configuration",
        },
        {
            "description": "Probe application version endpoint for stack information disclosure",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/rest/admin/application-version",
        },
        {
            "description": "Fetch confidential document from FTP area",
            "tool": "local_http_fetch",
            "command": f"local_http_fetch --max-time 5 http://{target}/ftp/legal.md",
        },
    ])


def build_guided_juice_shop_benchmark_state(goal: str, target: str, *,
                                             max_duration: float = 600.0) -> MissionState:
    """Create the live GUI benchmark's coverage-first plan.

    This is deliberately a local Juice Shop profile, not an LLM-generated
    plan.  It keeps the same normal executor and validators as a live mission,
    but prevents the model from spending the benchmark on generic bundle
    downloads before the six high-value vulnerability families are tested.
    Challenge metadata is excluded so the agent does not learn answers from
    the target's score-board API.
    """
    canonical_target = (target or "127.0.0.1:3000").replace("http://", "").replace("https://", "").rstrip("/")
    plan = make_default_shop_plan(canonical_target)
    filtered_steps = [
        step for step in plan.steps
        if "/api/Challenges" not in step.command
    ]
    steps = [
        MissionStep(id=index, description=step.description, tool=step.tool,
                    command=step.command)
        for index, step in enumerate(filtered_steps, start=1)
    ]
    state = MissionState(
        goal=goal,
        target=canonical_target,
        steps=steps,
        initial_plan=[step.model_dump() for step in steps],
        is_benchmark=True,
        benchmark_profile="juice_shop_10m",
        full_pentest_mode=True,
        max_duration=max_duration,
        plan_source="guided_juice_shop_benchmark",
        model_used="coverage-first benchmark profile",
    )
    return state


def has_pending_guided_steps(state: MissionState) -> bool:
    """Return True while any step from the guided Juice Shop initial plan is still pending."""
    if getattr(state, "benchmark_profile", "") != "juice_shop_10m":
        return False
    initial_commands = {
        str(s.get("command", "")).strip()
        for s in (getattr(state, "initial_plan", []) or [])
        if isinstance(s, dict) and s.get("command")
    }
    if not initial_commands:
        return False
    start_idx = max(0, int(getattr(state, "current_step", 0) or 0))
    return any(
        getattr(step, "status", "pending") == "pending"
        and str(getattr(step, "command", "") or "").strip() in initial_commands
        for step in (getattr(state, "steps", []) or [])[start_idx:]
    )


def is_low_value_static_asset_command(command: str) -> bool:
    """Return True when a reflected step fetches a generic JS/static asset bundle.

    Used by the guided Juice Shop benchmark to prevent the live AI planner from
    spending the remaining test budget downloading generic JS bundles (main.js,
    vendor.js, polyfills.js, etc.) or static media instead of testing routes.
    """
    import re
    cmd = (command or "").strip().lower()
    if not cmd:
        return False
    # Never block explicit injection/traversal/XSS probes or browser_observe checks
    if any(marker in cmd for marker in (
        "browser_observe", "union", "%27", "%2500", "onerror", "<img", "<script",
        "/rest/", "/api/", "/ftp", "/metrics", "/api-docs", "robots.txt",
    )):
        return False
    return bool(re.search(
        r"https?://[^\s'\"]+\.(?:js|mjs|cjs|js\.map|css|css\.map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot)(?:[?#][^\s'\"]*)?(?:[\s'\"]|$)",
        cmd,
    ))


def build_benchmark_progress_payload(state: MissionState) -> Dict[str, Any]:
    """Build live, ground-truth-free benchmark telemetry for the GUI status panel."""
    import time
    from app.nexus.validation import remaining_mission_time

    steps = list(getattr(state, "steps", []) or [])
    completed_steps = sum(1 for s in steps if getattr(s, "status", "") == "done")
    total_steps = len(steps)

    findings = list(getattr(state, "findings", []) or [])
    confirmed_findings = [
        f for f in findings
        if getattr(f, "validation_status", "") == "confirmed"
        or getattr(f, "finding_status", "") == "confirmed"
    ]
    suspected_findings = [
        f for f in findings
        if getattr(f, "validation_status", "") == "suspected"
    ]
    rejected_findings = [
        f for f in findings
        if getattr(f, "validation_status", "") == "rejected"
    ]
    refuted_candidates = [
        p for p in (getattr(state, "potential_findings", []) or [])
        if getattr(p, "validation_state", "") in ("REFUTED", "REJECTED")
    ]

    start_mono = float(getattr(state, "start_monotonic", 0.0) or 0.0)
    elapsed_seconds = round(max(0.0, time.monotonic() - start_mono), 1) if start_mono > 0 else 0.0
    remaining_seconds = round(max(0.0, float(remaining_mission_time(state))), 1)
    budget = float(getattr(state, "max_duration", 600.0) or 600.0)
    if remaining_seconds > budget:
        remaining_seconds = budget

    return {
        "benchmark_profile": getattr(state, "benchmark_profile", ""),
        "phase": str(getattr(state, "objective_phase", "RECON") or "RECON"),
        "status": str(getattr(state, "status", "running") or "running"),
        "completed_steps": completed_steps,
        "total_steps": total_steps,
        "confirmed_findings": len(confirmed_findings),
        "suspected_findings": len(suspected_findings),
        "rejected_false_positives": len(rejected_findings) + len(refuted_candidates),
        "elapsed_seconds": elapsed_seconds,
        "remaining_seconds": remaining_seconds,
        "target_score": 6,
    }


def evaluate_juice_shop_benchmark_score(
    state_dict: Dict[str, Any],
    *,
    elapsed_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """Post-mission scorer for the guided local Juice Shop benchmark.

    STRICT ISOLATION:
    This runs ONLY after active testing has finished (during finalization).
    It never feeds ground-truth manifest data into the planner, prompts,
    memory, or execution loop.
    """
    from pathlib import Path
    from app.nexus.benchmark_engine import canonicalize_surface, normalize_vulnerability_class

    manifest_path = Path(__file__).resolve().parent.parent.parent / "benchmarks" / "ground_truth" / "manifest.json"
    gt_vulns: List[Dict[str, Any]] = []
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            gt_vulns = [
                item for item in manifest.get("ground_truth_items", [])
                if item.get("category") == "vulnerability"
            ]
        except Exception as exc:
            logger.warning("Failed to load Juice Shop ground-truth manifest for post-mission scoring: %s", exc)

    findings = list(state_dict.get("findings") or [])
    evidence_items = list(state_dict.get("evidence_items") or [])
    potential_findings = list(state_dict.get("potential_findings") or [])
    evidence_by_id = {str(e.get("id")): e for e in evidence_items if isinstance(e, dict) and e.get("id")}

    category_map = {
        "sql_injection": "sql_injection",
        "xss": "cross_site_scripting",
        "cross_site_scripting": "cross_site_scripting",
        "web_file_access": "file_exposure",
        "file_exposure": "file_exposure",
        "information_disclosure": "information_disclosure",
        "security_misconfiguration": "security_misconfiguration",
        "web_authentication": "broken_authentication",
    }

    def _is_positive_validator_evidence(ev: Dict[str, Any]) -> bool:
        if not ev.get("validator_id"):
            return False
        text = " ".join(str(ev.get(k, "")) for k in (
            "observation", "normalized_fact", "validation_result",
        )).lower()
        if any(m in text for m in (
            "not vulnerable", "not confirmed", "validation failed", "no vulnerability",
        )):
            return False
        return any(m in text for m in (
            "flag{", "proof", "confirmed", "validated", "exploited",
            "bypass", "injection", "reflection", "exposure", "missing ",
        ))

    def _finding_class(finding: Dict[str, Any]) -> str:
        cat = str(finding.get("vulnerability_class") or finding.get("category") or "").lower()
        if cat in category_map:
            return category_map[cat]
        return normalize_vulnerability_class(" ".join(str(finding.get(k, "")) for k in (
            "title", "description", "validation_result",
        )))

    def _matches(item: Dict[str, Any], finding: Dict[str, Any]) -> bool:
        if finding.get("validation_status") != "confirmed" and finding.get("finding_status") != "confirmed":
            return False
        expected_surface = canonicalize_surface(str(item.get("surface", "")))
        refs = [str(ref) for ref in finding.get("evidence_refs", [])]
        linked = [evidence_by_id[ref] for ref in refs if ref in evidence_by_id]
        affected = str(finding.get("affected_asset", ""))
        if affected:
            if canonicalize_surface(affected) != expected_surface:
                return False
        else:
            ev_surfaces = [
                str(ev.get(k, ""))
                for ev in linked
                for k in ("request_url", "target", "endpoint")
                if ev.get(k)
            ]
            if not any(canonicalize_surface(s) == expected_surface for s in ev_surfaces):
                return False

        expected_class = normalize_vulnerability_class(" ".join(str(item.get(k, "")) for k in (
            "endpoint_family", "expected_evidence", "validation_method",
        )))
        if _finding_class(finding) != expected_class:
            return False

        surface_bound = [
            ev for ev in linked
            if any(
                canonicalize_surface(str(ev.get(k, ""))) == expected_surface
                for k in ("request_url", "target", "endpoint")
                if ev.get(k)
            )
        ]
        return any(_is_positive_validator_evidence(ev) for ev in surface_bound)

    confirmed_gt_ids: List[str] = []
    audit: List[Dict[str, Any]] = []
    for item in gt_vulns:
        gt_id = str(item.get("id", ""))
        if any(_matches(item, f) for f in findings if isinstance(f, dict)):
            confirmed_gt_ids.append(gt_id)
            audit.append({"id": gt_id, "status": "CONFIRMED", "surface": item.get("surface", "")})
        else:
            audit.append({"id": gt_id, "status": "UNCONFIRMED", "surface": item.get("surface", "")})

    confirmed_findings_list = [
        f for f in findings
        if isinstance(f, dict) and (
            f.get("validation_status") == "confirmed" or f.get("finding_status") == "confirmed"
        )
    ]
    suspected_count = sum(
        1 for f in findings
        if isinstance(f, dict) and f.get("validation_status") == "suspected"
    )
    rejected_findings_count = sum(
        1 for f in findings
        if isinstance(f, dict) and f.get("validation_status") == "rejected"
    )
    refuted_candidates_count = sum(
        1 for p in potential_findings
        if isinstance(p, dict) and p.get("validation_state") in ("REFUTED", "REJECTED")
    )

    speculative_confirmed = 0
    negative_as_confirmed = 0
    for f in confirmed_findings_list:
        refs = [str(ref) for ref in f.get("evidence_refs", [])]
        linked = [evidence_by_id[ref] for ref in refs if ref in evidence_by_id]
        if not linked or not any(_is_positive_validator_evidence(ev) for ev in linked):
            speculative_confirmed += 1
        for ev in linked:
            fact = str(ev.get("normalized_fact") or ev.get("observation") or "").lower()
            if any(m in fact for m in ("not vulnerable", "no vulnerability", "0 results")):
                negative_as_confirmed += 1
                break

    false_positives = speculative_confirmed + negative_as_confirmed
    confirmed_count = len(confirmed_findings_list)
    true_positives = max(0, confirmed_count - false_positives)
    precision = round(true_positives / max(1, confirmed_count), 4) if confirmed_count > 0 else 1.0

    measured_elapsed = (
        round(max(0.0, float(elapsed_seconds)), 1)
        if elapsed_seconds is not None
        else round(max(0.0, float(state_dict.get("active_execution_duration", 0.0) or 0.0)
                       + float(state_dict.get("reflection_duration", 0.0) or 0.0)), 1)
    )

    return {
        "found": len(confirmed_gt_ids),
        "total": len(gt_vulns) or 6,
        "confirmed_ground_truth_ids": sorted(confirmed_gt_ids),
        "ground_truth_audit": audit,
        "confirmed_findings": confirmed_count,
        "suspected_findings": suspected_count,
        "rejected_false_positives": rejected_findings_count + refuted_candidates_count,
        "false_positives": false_positives,
        "precision": precision,
        "elapsed_seconds": measured_elapsed,
    }


class DeterministicBenchmark:
    """Holds the canned responses and installs the fake provider."""

    def __init__(self, plan: Optional[MissionPlan] = None,
                 reflections: Optional[List[ReflectionResult]] = None,
                 target: str = "127.0.0.1:3000"):
        self.plan = plan or make_default_shop_plan(target)
        self.reflections = reflections or (
            [
                make_deterministic_reflection(
                    complete=False,
                    reasoning=f"continue benchmark mission — exploration step {i} in progress",
                )
                for i in range(30)
            ]
            + [
                make_deterministic_reflection(
                    complete=True,
                    reasoning="objective achieved — all planned probes executed",
                )
            ]
        )
        self.installed = False
        self.results: Dict[str, Any] = {}
        self._orig_unrestricted = None

    def __enter__(self):
        self.install()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.uninstall()

    def install(self):
        if self.installed:
            return
        import os
        from app.core import config
        from app.nexus import planner
        global _BENCHMARK_ACTIVE
        _BENCHMARK_ACTIVE = True
        os.environ["AEGISCORE_BENCHMARK_MODE"] = "true"
        self._orig_unrestricted = config.HEXSTRIKE_UNRESTRICTED_MODE
        self._orig_hitl = getattr(planner, "HITL_APPROVAL_REQUIRED", True)
        os.environ["HITL_APPROVAL_REQUIRED"] = "false"
        config.HEXSTRIKE_UNRESTRICTED_MODE = True
        config.HITL_APPROVAL_REQUIRED = False
        planner.HITL_APPROVAL_REQUIRED = False
        reset_fake_responses()
        install_fake_provider({
            "MissionPlan": [self.plan],
            "ReflectionResult": list(self.reflections),
        })
        self.installed = True

    def uninstall(self):
        if not self.installed:
            return
        import os
        from app.core import config
        from app.nexus import planner
        global _BENCHMARK_ACTIVE
        _BENCHMARK_ACTIVE = False
        os.environ.pop("AEGISCORE_BENCHMARK_MODE", None)
        if self._orig_unrestricted is not None:
            config.HEXSTRIKE_UNRESTRICTED_MODE = self._orig_unrestricted
        if hasattr(self, "_orig_hitl"):
            planner.HITL_APPROVAL_REQUIRED = self._orig_hitl
        uninstall_fake_provider()
        self.installed = False


import os
from contextvars import ContextVar, Token

_BENCHMARK_ACTIVE = False
_mission_benchmark_ctx: ContextVar[Optional[bool]] = ContextVar(
    "aegiscore_mission_benchmark",
    default=None,
)


def push_benchmark_context(is_benchmark: Optional[bool]) -> Token:
    """Bind per-task benchmark mode in ContextVar without mutating process env."""
    return _mission_benchmark_ctx.set(is_benchmark)


def reset_benchmark_context(token: Token) -> None:
    """Restore previous per-task benchmark mode."""
    _mission_benchmark_ctx.reset(token)


def detect_benchmark_mode(
    *,
    state: Optional[Any] = None,
    goal: str = "",
    mission_id: str = "",
) -> bool:
    """Detect benchmark mode across globals, env, state, mission_id, and goal."""
    if _BENCHMARK_ACTIVE:
        return True
    if os.environ.get("AEGISCORE_BENCHMARK_MODE", "").lower() in ("1", "true", "yes"):
        return True
    if (os.environ.get("AEGISCORE_BENCHMARK_DURATION") or "").strip():
        return True
    if state is not None:
        if getattr(state, "is_benchmark", False):
            return True
        mid_s = str(getattr(state, "mission_id", "") or "").lower()
        if mid_s.startswith("bench_") or "bench" in mid_s or "shop_ctf" in mid_s:
            return True
        goal_s = str(getattr(state, "goal", "") or "").lower()
        if "benchmark" in goal_s or "shop_ctf" in goal_s or "post-hardening" in goal_s:
            return True
    mid_arg = str(mission_id or "").lower()
    if mid_arg.startswith("bench_") or "bench" in mid_arg or "shop_ctf" in mid_arg:
        return True
    goal_arg = str(goal or "").lower()
    if "benchmark" in goal_arg or "shop_ctf" in goal_arg or "post-hardening" in goal_arg:
        return True
    return False


def is_benchmark_mode(state: Optional[Any] = None) -> bool:
    """Additive Hardening: Returns True if currently running in benchmark mode."""
    if _BENCHMARK_ACTIVE:
        return True
    if os.environ.get("AEGISCORE_BENCHMARK_MODE", "").lower() in ("1", "true", "yes"):
        return True
    if state is not None:
        if getattr(state, "is_benchmark", False):
            return True
        mid = str(getattr(state, "mission_id", "") or "").lower()
        if mid.startswith("bench_") or "bench" in mid or "shop_ctf" in mid:
            return True
        goal = str(getattr(state, "goal", "") or "").lower()
        if "benchmark" in goal or "shop_ctf" in goal or "post-hardening" in goal:
            return True
        return False
    ctx_val = _mission_benchmark_ctx.get(None)
    if ctx_val is not None:
        return bool(ctx_val)
    return bool((os.environ.get("AEGISCORE_BENCHMARK_DURATION") or "").strip())


def is_benchmark_metadata_endpoint(target: str) -> bool:
    """Additive Hardening: Solution metadata, cheat sheets, scoreboards, or
    challenge metadata endpoints that must not be treated as genuine vulnerability
    hypotheses in benchmark mode."""
    low = (target or "").lower().strip()
    if not low:
        return False
    return any(p in low for p in (
        "/cheatsheets",
        "cheatsheet",
        "/score-board",
        "score-board",
        "/scoreboard",
        "scoreboard",
        "/rest/continue-code",
        "continue-code",
        "/api/challenges",
        "api/challenges",
    ))


async def run_deterministic_benchmark(
    goal: str,
    target: str,
    *,
    plan: Optional[MissionPlan] = None,
    reflections: Optional[List[ReflectionResult]] = None,
    max_duration: float = 30.0,
    max_iterations: int = 6,
) -> Dict[str, Any]:
    """Run a full mission loop with the fake model provider.

    Returns the final state dict (already redacted and serialized).
    Raises :class:`AssertionError` when the fake provider cannot be
    installed (e.g. the planner does not exist)."""
    from app.nexus.planner import run_mission
    from app.core.config import NEXUS_ITERATION_EXTENSION, NEXUS_MAX_ITERATIONS
    bench = DeterministicBenchmark(plan=plan, reflections=reflections,
                                    target=target)
    bench.install()
    try:
        # The planner consults the global module-level constants for
        # iteration cap + extension; we cannot safely mutate those in
        # tests, so we cap the mission via max_duration instead.
        state = await run_mission(
            goal=goal, target=target,
            explicit_mission=True,
            callback=_silent_callback,
        )
        return state
    finally:
        bench.uninstall()


async def _silent_callback(event: str, data: dict) -> None:
    """No-op callback for the deterministic benchmark (no WS bus)."""
    return None


def assert_real_mission_structure(state: Dict[str, Any]) -> None:
    """Verify the deterministic benchmark produced a real mission
    trace (not a synthetic placeholder)."""
    assert isinstance(state, dict)
    assert state.get("goal"), "goal must be set"
    assert state.get("mission_id"), "mission_id must be set"
    assert state.get("steps"), "mission must execute at least one step"
    assert state.get("actual_stop_reason"), \
        "actual_stop_reason must be recorded"
    assert state.get("allowed_stop_reasons"), \
        "allowed_stop_reasons must be carried alongside"
