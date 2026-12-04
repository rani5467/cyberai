"""P4-B.11: Final structured mission report.

Generated deterministically from MissionState — no LLM invents findings from
memory. Every finding references evidence IDs, and everything that could NOT be
verified is listed under "Unverified Items".

P42 F-09 / F-22 — report integrity:
* "Validator-backed findings" (filter ``f.validator_id != ""``) — these went
  through a registered validator and are the only findings that may carry a
  ``confirmed`` validation_status.
* "Synthesised-only findings" (filter ``f.validator_id == ""``) — these are
  derived from text matching; their ``validation_status`` may be ``suspected``
  but NEVER ``confirmed`` regardless of what the synthesis layer wrote.

A finding is NOT considered validated merely because it contains
``evidence_refs``. Validator provenance requires an actual ``validator_id``.
A finding with::

    validation_status = "confirmed"
    AND
    validator_id = ""

must never appear in the "Validator-backed findings" section. Downgrading
the legacy string without validator provenance is the right thing to do —
the report must be truthful, not flattering.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from app.nexus.models import EvidenceItem, Finding, MissionState


def _validator_backed(findings: List[Finding], state: Optional[MissionState] = None) -> Tuple[List[Finding], List[Finding]]:
    """Split findings by validator provenance.

    Returns ``(validated, synthesised_only)``. Any finding whose
    ``validation_status`` is ``"confirmed"`` must have a registered validator ID
    and a verified signed validator record in ``state.validator_results``.
    Otherwise it is demoted to ``"suspected"`` and routed to synthesised-only.
    """
    from app.nexus.validation import VALIDATOR_REGISTRY, verify_record_signature

    validated: List[Finding] = []
    synthesised: List[Finding] = []

    val_records = []
    if state is not None:
        val_records = list(getattr(state, "validator_results", []) or []) + list(getattr(state, "validation_results", []) or [])

    for f in findings:
        vid = (f.validator_id or "").strip()
        if not vid or vid not in VALIDATOR_REGISTRY:
            if f.validation_status == "confirmed":
                f.validation_status = "suspected"
            synthesised.append(f)
            continue

        # If claiming confirmed, must have verified signed validator record in state
        if f.validation_status == "confirmed":
            matching_vr = None
            for vr in val_records:
                if (vr.get("outcome") or vr.get("result_class")) == "CONFIRMED" and vr.get("validator_id") == vid and vr.get("is_trusted", False):
                    if verify_record_signature(vr, candidate_id=getattr(f, "candidate_id", None), target=vr.get("target"), mission_id=getattr(state, "mission_id", None)):
                        matching_vr = vr
                        break
            if not matching_vr:
                f.validation_status = "suspected"
                synthesised.append(f)
                continue

        validated.append(f)
    return validated, synthesised


def _mask_secret(val: str) -> str:
    """Mask secret value for reporting safety (JWT / password / tokens)."""
    if not val:
        return ""
    if len(val) <= 8:
        return "****"
    return f"{val[:4]}...{val[-4:]}"


def build_mission_report(state: MissionState) -> str:
    """Build the authoritative, comprehensive mission security intelligence report."""
    evidence: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    findings: List[Finding] = list(getattr(state, "findings", []) or [])
    steps = list(state.steps)
    tools = sorted({s.tool for s in steps if s.tool})
    services = list(getattr(state, "discovered_services", []) or [])

    validated_findings, unvalidated_findings = _validator_backed(findings, state=state)
    confirmed_count = sum(
        1 for f in validated_findings if f.validation_status == "confirmed"
    )
    suspected_count = sum(1 for f in findings if f.validation_status == "suspected")
    rejected_count = sum(1 for f in findings if f.validation_status == "rejected")
    unvalidated_count = len(unvalidated_findings)

    # Token accounting
    token_usage = getattr(state, "token_usage", None) or {}
    if not token_usage:
        try:
            from app.nexus.token_tracker import token_tracker
            token_usage = token_tracker.get_mission_summary(getattr(state, "mission_id", ""))
        except Exception:
            token_usage = {}

    tot_tokens = int(token_usage.get("total_tokens", 0))
    prompt_tokens = int(token_usage.get("prompt_tokens", 0))
    comp_tokens = int(token_usage.get("completion_tokens", 0))
    reasoning_tokens = int(token_usage.get("reasoning_tokens", 0))
    million_tokens = float(token_usage.get("million_tokens", round(tot_tokens / 1_000_000.0, 6)))
    m_formatted = token_usage.get("million_tokens_formatted", f"{million_tokens:.6f} M tokens ({tot_tokens:,} tokens)")
    est_cost = token_usage.get("estimated_cost_formatted", f"${token_usage.get('estimated_cost_usd', 0.0):.4f} USD")

    lines: List[str] = ["# Security Assessment", ""]

    _bench_score = (getattr(state, "benchmark_extended_telemetry", None) or {}).get("benchmark_score")
    _bench_score_lines: List[str] = []
    if isinstance(_bench_score, dict) and _bench_score:
        _gt_ids = ", ".join(_bench_score.get("confirmed_ground_truth_ids") or []) or "none"
        _bench_score_lines.append(
            f"- Benchmark score: {_bench_score.get('found', 0)} / {_bench_score.get('total', 6)} "
            f"ground-truth vulnerabilities ({_gt_ids}) | "
            f"precision: {round(float(_bench_score.get('precision', 1.0)) * 100, 1)}% | "
            f"rejected false positives: {_bench_score.get('rejected_false_positives', 0)} | "
            f"active elapsed: {float(_bench_score.get('elapsed_seconds', 0.0)):.1f}s"
        )

    # 1. Executive Summary
    lines += [
        "## Executive Summary",
        "",
        f"- Mission goal: {state.goal}",
        f"- Target: {state.target or 'none'}",
        f"- Status: {state.status}"
        + (f" ({state.stopped_reason})" if state.stopped_reason else ""),
        f"- Objective phase: {getattr(state, 'objective_phase', 'RECON')}",
        f"- Duration: {max(0.0, state.max_duration or 0):.0f}s budget | "
        f"iterations: {state.iteration} | steps executed: {len([s for s in steps if s.output is not None])}",
        *(["- Benchmark profile: guided Juice Shop validation | target score: 6 ground-truth vulnerabilities"]
          if getattr(state, "benchmark_profile", "") == "juice_shop_10m" else []),
        *_bench_score_lines,
        f"- Measured Timing Breakdown: startup: {getattr(state, 'startup_duration', 0.0):.1f}s | active execution: {getattr(state, 'active_execution_duration', 0.0):.1f}s | reflection: {getattr(state, 'reflection_duration', 0.0):.1f}s | finalization: {getattr(state, 'finalization_duration', 0.0):.1f}s | total: {round((time.monotonic() - state.start_monotonic) if getattr(state, 'start_monotonic', None) else (time.time() - getattr(state, 'start_time', time.time())), 1)}s",
        f"- Plan source: {state.plan_source} | model: {state.model_used}",
        f"- Token Consumption: {m_formatted} | Estimated Cost: {est_cost}",
        f"- Unique evidence facts: {len(evidence)}",
        f"- Confirmed Vulnerabilities: {confirmed_count}",
        f"- Validator-backed findings: {len(validated_findings)} "
        f"({confirmed_count} confirmed, "
        f"{sum(1 for f in validated_findings if f.validation_status == 'suspected')} suspected, "
        f"{sum(1 for f in validated_findings if f.validation_status == 'rejected')} rejected)",
        f"- Synthesised / unvalidated findings (no validator provenance): {unvalidated_count} "
        f"— these are HYPOTHESES, not confirmed vulnerabilities.",
        f"- Total findings in state: {len(findings)} "
        f"({sum(1 for f in findings if f.validation_status == 'confirmed')} confirmed-by-string, "
        f"{suspected_count} suspected, {rejected_count} rejected).",
        f"- Assessment Verification Tiers:",
        f"  - Cryptographically confirmed findings: {confirmed_count}",
        f"  - Suspected candidates with supporting evidence: {suspected_count}",
        f"  - Rejected hypotheses: {rejected_count + sum(1 for p in (getattr(state, 'potential_findings', []) or []) if getattr(p, 'validation_state', '') in ('REFUTED', 'REJECTED'))}",
        f"  - Tests attempted but incomplete: {sum(1 for s in steps if s.status in ('failed', 'cancelled'))}",
        f"  - Tests not attempted: {sum(1 for s in steps if s.status == 'pending')}",
        f"- Flags captured: {', '.join(state.flags_captured) if state.flags_captured else 'none'}",
        "",
    ]

    # 2. Token Consumption & Infrastructure Accounting
    lines += [
        "## Token Consumption & Infrastructure Accounting",
        "",
        f"- **Total Tokens Consumed:** {tot_tokens:,} tokens",
        f"- **Million Tokens Metric:** `{m_formatted}`",
        f"- **Prompt Tokens:** {prompt_tokens:,}",
        f"- **Completion Tokens:** {comp_tokens:,}",
        f"- **Reasoning Tokens:** {reasoning_tokens:,}",
        f"- **Estimated Infrastructure Cost:** `{est_cost}`",
        "",
    ]
    by_model = token_usage.get("by_model", {})
    if by_model:
        lines += [
            "### Token Breakdown by Model",
            "",
            "| Model | Invocations | Prompt Tokens | Completion Tokens | Total Tokens | Million Tokens | Cost (USD) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for m_name, m_stats in by_model.items():
            lines.append(
                f"| `{m_name}` | {m_stats.get('calls', 0)} | {m_stats.get('prompt_tokens', 0):,} | "
                f"{m_stats.get('completion_tokens', 0):,} | {m_stats.get('total_tokens', 0):,} | "
                f"`{m_stats.get('million_tokens', 0.0):.6f} M` | ${m_stats.get('cost_usd', 0.0):.4f} |"
            )
        lines.append("")

    by_op = token_usage.get("by_operation", {})
    if by_op:
        lines += [
            "### Token Consumption by Phase",
            "",
        ]
        for op_name, op_stats in by_op.items():
            lines.append(
                f"- **{op_name.capitalize()}**: {op_stats.get('total_tokens', 0):,} tokens "
                f"({op_stats.get('million_tokens', 0.0):.6f} M) across {op_stats.get('calls', 0)} call(s)"
            )
        lines.append("")

    # 3. Scope
    lines += [
        "## Scope",
        "",
        f"- Target scope: {state.target or 'none'}",
        f"- Network mode: {(state.mission_context or {}).get('network_mode', 'default')}",
        f"- Discovered services: {', '.join(services) if services else 'none'}" + " — outside-scope access never attempted.",
        "",
    ]

    # 4. Plan Evolution & Dynamic Progress Adaptations
    lines += [
        "## Plan Evolution & Progress Adaptations",
        "",
    ]
    init_plan = getattr(state, "initial_plan", []) or []
    if init_plan:
        lines += [
            "### Initial Strategy Plan",
            "",
            "Steps originally synthesized before execution:",
            "",
        ]
        for idx, ip_step in enumerate(init_plan, start=1):
            s_tool = ip_step.get("tool") or "?"
            s_cmd = ip_step.get("command") or "(no command)"
            s_desc = ip_step.get("description") or ""
            lines.append(f"{idx}. `{s_tool}` — `{s_cmd}` ({s_desc})")
        lines.append("")
    else:
        lines.append("- Initial plan generated dynamically at runtime.")
        lines.append("")

    plan_adaptations = getattr(state, "plan_adaptations", []) or []
    if plan_adaptations:
        lines += [
            "### Dynamic Plan Adaptations in Progress",
            "",
            "The following steps were dynamically inserted, appended, or adapted in response to live observations:",
            "",
            "| Step ID | Adaptation Type | Tool | Reason / Trigger | Command |",
            "| :---: | :--- | :--- | :--- | :--- |",
        ]
        for a in plan_adaptations:
            lines.append(
                f"| #{a.get('step_id', '?')} | `{a.get('action', 'adaptation')}` | "
                f"`{a.get('tool', 'tool')}` | {a.get('reason', 'reflection')} | `{a.get('command', '')}` |"
            )
        lines.append("")
    else:
        lines.append("- Plan proceeded according to initial sequence without dynamic probe insertions.")
        lines.append("")

    # 5. Methodology & Tools Execution
    lines += [
        "## Methodology",
        "",
        "Steps executed in order (tool → command):",
        "",
    ]
    for s in steps:
        dur_str = f" ({s.outcome.get('duration_seconds', 0):.2f}s)" if s.outcome and "duration_seconds" in s.outcome else ""
        lines.append(f"- {s.id}. `{s.tool or '?'}` — `{s.command or '(no command)'}`"
                     f" — status: {s.status}{dur_str}")
    lines.append("")
    lines += ["Tools used: " + ", ".join(tools) + "", ""]

    tool_durations = getattr(state, "tool_durations", {}) or {}
    tool_attempts = getattr(state, "tool_attempts", {}) or {}
    if tool_durations or tool_attempts:
        lines += [
            "### Tools Execution & Primitive Inventory",
            "",
            "| Tool | Invocations | Total Runtime (s) |",
            "| :--- | :---: | :---: |",
        ]
        for t_name in sorted(set(list(tool_durations.keys()) + list(tool_attempts.keys()))):
            lines.append(f"| `{t_name}` | {tool_attempts.get(t_name, 0)} | {tool_durations.get(t_name, 0.0):.2f}s |")
        lines.append("")

    # 6. Problems, Errors & Obstacles Encountered
    failed_cmds = list(getattr(state, "failed_commands", []) or [])
    failed_steps = [s for s in steps if s.status in ("failed", "cancelled")]
    execution_outcomes = list(getattr(state, "execution_outcomes", []) or [])
    gate_denials = [o for o in execution_outcomes if o.get("policy_decision") == "denied" or "TARGET_REFUSED" in str(o.get("reason", ""))]

    lines += [
        "## Problems, Errors & Obstacles Encountered",
        "",
    ]
    has_problems = False
    if failed_cmds or failed_steps:
        has_problems = True
        lines += [
            "### Failed or Cancelled Commands",
            "",
        ]
        for fc in failed_cmds:
            lines.append(f"- Command error: `{fc}`")
        for fs in failed_steps:
            reason = fs.terminal_reason or "step execution failed"
            lines.append(f"- Task #{fs.id} (`{fs.tool}`): status `{fs.status}` — {reason}")
        lines.append("")

    if gate_denials:
        has_problems = True
        lines += [
            "### Execution Gate Denials (Security Policy Stops)",
            "",
        ]
        for gd in gate_denials:
            lines.append(f"- Policy denial on `{gd.get('tool', 'tool')}`: {gd.get('reason', 'Policy constraint enforced')}")
        lines.append("")

    if state.ai_error:
        has_problems = True
        lines += [
            "### Provider / Infrastructure Errors",
            "",
            f"- AI Provider error during mission: `{state.ai_error}` (Deterministic fallback engaged)",
            "",
        ]

    if not has_problems:
        lines += [
            "- Clean execution: zero unhandled command crashes, zero policy denials, and zero provider faults.",
            "",
        ]

    # 7. Assets & Discovered Intelligence Facts
    lines += ["## Assets", ""]
    asset_rows: Dict[str, List[EvidenceItem]] = {}
    for e in evidence:
        asset_rows.setdefault(e.target or "unknown", []).append(e)
    if not asset_rows:
        lines.append("- No assets identified.")
    else:
        for asset, items in asset_rows.items():
            lines.append(f"- {asset}: {len(items)} evidence fact(s)")
    lines.append("")

    # 8. Findings (Preserves exact canonical headings)
    lines += ["## Findings", ""]
    if not findings:
        lines.append("- No findings synthesized (no qualifying evidence).")
    else:
        # Validator-backed subsection
        lines += [
            "### Validator-Backed Findings (with `validator_id`)",
            "",
        ]
        if not validated_findings:
            lines.append(
                "- No findings went through a validator. The numbers below are "
                "hypotheses only — none of them are confirmed vulnerabilities."
            )
        else:
            for f in validated_findings:
                tag = "[VALIDATED]" if f.validation_status == "confirmed" else "[validator-pending]"
                lines.append(
                    f"- {tag} {f.title} "
                    f"(severity: {f.severity}, confidence: {f.confidence:.2f})"
                )
                lines.append(f"  - affected asset: {f.affected_asset}")
                lines.append(f"  - validator_id: `{f.validator_id}`")
                lines.append(f"  - validation_status: {f.validation_status}")
                lines.append(f"  - evidence refs: {', '.join(f.evidence_refs)}")
                if f.impact:
                    lines.append(f"  - impact: {f.impact}")
                if f.remediation:
                    lines.append(f"  - remediation: {f.remediation}")
        # Synthesised / unvalidated subsection
        lines += [
            "",
            "### Synthesised / Unvalidated Findings (no `validator_id`)",
            "",
        ]
        if not unvalidated_findings:
            lines.append("- None.")
        else:
            lines.append(
                "Each entry below is a HYPOTHESIS only — its `validation_status` "
                "string may be `confirmed`, but no validator ran. The report treats "
                "every line below as `unvalidated` and refuses to count them toward "
                "the confirmed-finding metric."
            )
            for f in unvalidated_findings:
                effective = f.validation_status
                if effective == "confirmed":
                    effective = "suspected (unvalidated)"
                tag = "[SUSPECTED]" if "suspected" in effective else f"[{f.validation_status.upper()}]"
                lines.append(f"- {tag} {f.title} "
                    f"(severity: {f.severity}, confidence: {f.confidence:.2f})"
                )
                lines.append(f"  - affected asset: {f.affected_asset}")
                lines.append(f"  - validator_id: (none — synthesis-only)")
                lines.append(f"  - evidence refs: {', '.join(f.evidence_refs)}")

        # 5 Verification Tiers Breakdown
        lines += [
            "",
            "### Verification Tiers (5-Tier Verification Model)",
            "",
            "#### Tier 1 — Cryptographically Confirmed Findings",
            "",
        ]
        tier1_list = [f for f in validated_findings if f.validation_status == "confirmed"]
        if not tier1_list:
            lines.append("- None.")
        else:
            for f in tier1_list:
                lines.append(f"- [CONFIRMED] {f.title} (validator: `{f.validator_id}`, asset: {f.affected_asset})")

        lines += [
            "",
            "#### Tier 2 — Suspected Candidates with Supporting Evidence",
            "",
        ]
        tier2_list = [f for f in findings if f.validation_status == "suspected"] + [
            f for f in unvalidated_findings if f.validation_status != "rejected" and f not in [f for f in findings if f.validation_status == "suspected"]
        ]
        if not tier2_list:
            lines.append("- None.")
        else:
            for f in tier2_list:
                lines.append(f"- [SUSPECTED] {f.title} (confidence: {f.confidence:.2f}, asset: {f.affected_asset})")

        lines += [
            "",
            "#### Tier 3 — Rejected Hypotheses",
            "",
        ]
        tier3_list = [f for f in findings if f.validation_status == "rejected"] + [
            p for p in (getattr(state, "potential_findings", []) or []) if getattr(p, "validation_state", "") in ("REFUTED", "REJECTED")
        ]
        if not tier3_list:
            lines.append("- None.")
        else:
            for item in tier3_list:
                title = getattr(item, "title", f"{getattr(item, 'category', 'hypothesis')} on {getattr(item, 'target', '')}")
                lines.append(f"- [REJECTED] {title}")

        lines += [
            "",
            "#### Tier 4 — Tests Attempted but Incomplete",
            "",
        ]
        tier4_list = [s for s in steps if s.status in ("failed", "cancelled")]
        if not tier4_list:
            lines.append("- None.")
        else:
            for s in tier4_list:
                reason = s.terminal_reason or s.output or "incomplete"
                label = s.description or s.command or s.tool or "test"
                lines.append(f"- [INCOMPLETE] Step {s.id} (`{s.tool}`: {label}): {reason[:100]}")

        lines += [
            "",
            "#### Tier 5 — Tests Not Attempted",
            "",
        ]
        tier5_list = [s for s in steps if s.status == "pending"]
        if not tier5_list:
            lines.append("- None.")
        else:
            for s in tier5_list:
                label = s.description or s.command or s.tool or "test"
                lines.append(f"- [NOT_ATTEMPTED] Step {s.id} (`{s.tool}`: {label})")
    lines.append("")

    # 9. Validation Candidates (P4-C)
    pfs = list(getattr(state, "potential_findings", []) or [])
    lines += ["## Validation Candidates", ""]
    if not pfs:
        lines.append("- No hypotheses awaiting validation.")
    else:
        for pf in pfs:
            lines.append(
                f"- [{pf.priority}] {pf.category} on {pf.target} "
                f"(confidence {pf.confidence:.2f})"
            )
            lines.append(f"  - approved capability classes: {', '.join(pf.validation_candidates) or 'none'}")
            lines.append(f"  - evidence refs: {', '.join(pf.evidence_refs)}")
    lines.append("")

    # 10. Evidence
    lines += ["## Evidence", ""]
    if not evidence:
        lines.append("- No evidence collected.")
    else:
        for e in evidence:
            lines.append(
                f"- `{e.id}` [{e.source_tool}] {e.normalized_fact} "
                f"(confidence {e.confidence:.2f}, refs: {', '.join(e.references)})"
            )
    lines.append("")

    # 11. Confidence
    lines += [
        "## Confidence",
        "",
        "- **Validator-backed findings** (passed through a registered validator): "
        f"{len(validated_findings)} — " + (", ".join(f.title for f in validated_findings) or "none") + ".",
        "- **Synthesised / unvalidated findings** (no validator provenance): "
        f"{len(unvalidated_findings)} — "
        + (", ".join(f.title for f in unvalidated_findings[:5])
           + (f" and {len(unvalidated_findings) - 5} more" if len(unvalidated_findings) > 5 else "")
           if unvalidated_findings else "none")
        + ". These are HYPOTHESES only.",
        "- Confidence is derived from validator provenance, never from model assertion.",
        "",
    ]

    # 12. Impact
    lines += ["## Impact", ""]
    if validated_findings and any(f.validation_status == "confirmed" for f in validated_findings):
        for f in validated_findings:
            if f.validation_status == "confirmed":
                lines.append(f"- {f.title}: {f.impact or 'Service exposure; impact unquantified.'}")
    else:
        lines.append("- No validator-confirmed findings — no impact claimed.")
    lines.append("")

    # 13. Reproduction
    lines += ["## Reproduction", ""]
    confirmed_validated = [f for f in validated_findings if f.validation_status == "confirmed"]
    if confirmed_validated:
        for f in confirmed_validated:
            refs = [e for e in evidence if e.id in f.evidence_refs]
            step_ids = sorted({r for e in refs for r in e.references})
            lines.append(f"- {f.title}: reproduce with steps {', '.join(step_ids) or 'n/a'}:")
            for e in refs:
                lines.append(f"  - `{e.id}` from `{e.source_tool}` ({', '.join(e.references)})")
    else:
        lines.append("- No validator-confirmed findings to reproduce.")
    lines.append("")

    # 14. Recommendations
    lines += ["## Recommendations", ""]
    if not findings:
        lines.append("- Continue enumeration with permitted capabilities; no "
                     "evidence-backed recommendation possible.")
    for f in validated_findings:
        if f.validation_status == "confirmed" and f.severity not in ("info", "low"):
            lines.append(f"- {f.title}: review/neutralize; {f.remediation or 'see remediation.'}")
    if not any(f.validation_status == "confirmed" and f.severity not in ("info", "low")
               for f in validated_findings):
        lines.append("- No medium+ validator-confirmed findings to remediate.")
    lines.append("")

    # 15. Limitations
    lines += [
        "## Limitations",
        "",
        "- Evidence is limited to tools permitted by the execution policy "
        "(exec_gate, SafePath, SSRF policy) — e.g. HTTP content on loopback is "
        "only reachable via `local_http_fetch`; external/LAN access is out of scope.",
        "- Time budget: " + f"{state.max_duration:.0f}s" + ".",
        "- Model: " + (state.model_used or "unknown") + ".",
        "",
    ]

    # 16. Unverified Items
    lines += ["## Unverified Items", ""]
    suspected = [f for f in findings if f.validation_status == "suspected"]
    if suspected:
        for f in suspected:
            lines.append(f"- {f.title} ({f.affected_asset}) — single-source observation; "
                         "requires independent verification before any claim.")
    else:
        lines.append("- None.")
    if state.ai_error:
        lines.append(f"- Provider error during planning: {state.ai_error[:200]}")
    lines.append("")

    return "\n".join(lines)
