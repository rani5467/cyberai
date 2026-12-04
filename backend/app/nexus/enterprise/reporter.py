import json
from typing import Optional
from app.core import config as _config
from app.core.config import HEXSTRIKE_LOCAL_MODEL, HEXSTRIKE_PRIMARY_MODEL

def _pick_model():
    return _config.HEXSTRIKE_PRIMARY_MODEL

COMPLIANCE_REPORT_PROMPT = """You are the Lead Cybersecurity Compliance Officer for an Algerian Enterprise.
Your task is to transform raw technical evidence into a "C-Level Executive Summary Report" aligned with National Digital Sovereignty regulations.

Raw Evidence Collected:
{evidence_text}

Output MUST be valid JSON matching this structure:
{{
  "report_title": "Enterprise Cyber Sovereignty & Risk Assessment",
  "threats_blocked": ["List of threats mitigated or actions blocked by the Validation Gate"],
  "policy_violations": ["List of non-compliant configurations (e.g., unauthorized assets, open cleartext ports)"],
  "compliance_status": "COMPLIANT, WARNING, or NON-COMPLIANT",
  "executive_summary": "A concise 3-sentence summary prioritizing sovereign risk and business impact.",
  "recommended_actions": ["List of strict recommendations to enforce local security policies"]
}}

Do NOT provide markdown. ONLY valid JSON. Keep the tone highly professional, objective, and risk-focused.
"""

async def generate_compliance_report(
    evidence: list[str],
    blocked_actions: list[str] = None,
    *,
    strict_model: Optional[bool] = None,
) -> dict:
    """"Generates an AI-driven compliance report using E4B based on collected mission evidence."""
    from app.nexus.benchmark import is_benchmark_mode
    from app.nexus.router import generate_ai_response, optional_strict_kwargs
    if not evidence and not blocked_actions:
        return {"error": "No evidence or actions provided for the compliance report."}
        
    # Append blocked actions to the evidence text so the E4B model knows about them
    combined = list(evidence)
    if blocked_actions:
        combined.append(f"ACTIONS BLOCKED BY SOVEREIGNTY GATE: {blocked_actions}")
        
    evidence_text = "\n".join(combined)
    
    prompt = COMPLIANCE_REPORT_PROMPT.format(evidence_text=evidence_text)
    effective_strict = is_benchmark_mode() if strict_model is None else bool(strict_model)
    
    response = await generate_ai_response(
        model=_pick_model(),
        prompt=prompt,
        format_type="json",
        **optional_strict_kwargs(generate_ai_response, effective_strict),
    )
    
    try:
        report = json.loads(response)
        return report
    except json.JSONDecodeError:
        print(f"[REPORTER ERROR] JSON decode failed: {response}")
        return {"error": "Failed to map executive report. Model output was not valid JSON.", "raw_output": response}
