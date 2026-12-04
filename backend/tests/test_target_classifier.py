"""Tests for Target Classification, Domain-Tailored Methodologies, and Tool Selection.
"""
import pytest
from app.nexus.target_classifier import (
    classify_target,
    TargetType,
    TargetClassification,
)
from app.nexus.capability_admission import (
    CapabilityCandidate,
    _check_tool_suitability,
    admit_candidate,
)
from app.nexus.planner import Planner, _generate_fallback_plan
from app.nexus.models import MissionState, MissionStep


def test_classify_google_tv_and_cast():
    goal = """AegisCore — Google TV LAN Security and Internet Exposure Assessment
    Target device: Google TV / Google Cast device
    Current LAN address: 192.168.100.19
    Known device name: GoogleTV9595
    Investigate these TCP ports: 6465, 6466, 6467, 8008, 8009, 8443, 9000, 36245, 38205, 56789, 56790"""
    target = "192.168.100.19"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.IOT_EMBEDDED
    assert classification.is_web_application is False
    assert "ffuf" in classification.prohibited_tools
    assert "dirsearch" in classification.prohibited_tools
    assert "openssl" in classification.recommended_tools
    assert "curl" in classification.recommended_tools


def test_classify_network_infrastructure():
    goal = "Assess home router security and inspect open ports and gateway configuration"
    target = "192.168.1.1"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.NETWORK_INFRASTRUCTURE
    assert classification.is_web_application is False
    assert "snmpwalk" in classification.recommended_tools
    assert "ffuf" in classification.prohibited_tools


def test_classify_windows_host():
    goal = "Perform vulnerability assessment on Windows Active Directory domain controller"
    target = "10.0.0.5"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.WINDOWS_HOST
    assert classification.is_web_application is False
    assert "smbmap" in classification.recommended_tools
    assert "dirsearch" in classification.prohibited_tools


def test_classify_database_service():
    goal = "Inspect Redis cache and PostgreSQL database instance for security misconfigurations"
    target = "10.0.0.20"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.DATABASE_SERVICE
    assert classification.is_web_application is False


def test_classify_web_application():
    goal = "Find OWASP Top 10 vulnerabilities in the Juice Shop web application"
    target = "http://127.0.0.1:3000"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.WEB_APPLICATION
    assert classification.is_web_application is True
    assert "curl" in classification.recommended_tools


def test_classify_general_host():
    goal = "Investigate host reachability and identify listening services"
    target = "192.168.1.55"
    classification = classify_target(goal=goal, target=target)

    assert classification.target_type == TargetType.GENERAL_HOST
    assert classification.is_web_application is False


def test_prohibited_tool_rejected_by_admission():
    state = MissionState(
        goal="Audit Google TV on 192.168.100.19",
        target="192.168.100.19",
    )
    # ffuf is prohibited for IoT devices
    candidate = CapabilityCandidate(
        tool="ffuf",
        argv=["ffuf", "-u", "http://192.168.100.19/FUZZ", "-w", "/wordlists/common.txt"],
        target="192.168.100.19",
    )
    rej_reason = _check_tool_suitability(state, candidate)
    assert rej_reason is not None
    assert "prohibited for target category" in rej_reason or "defensive" in rej_reason


def test_fallback_plan_for_google_tv_does_not_contain_robots_or_gobuster():
    goal = """AegisCore — Google TV LAN Security and Internet Exposure Assessment
    Target device: Google TV / Google Cast device
    Current LAN address: 192.168.100.19
    Investigate these TCP ports: 6465, 6466, 6467, 8008, 8009, 8443, 9000, 36245, 38205, 56789, 56790"""
    target = "192.168.100.19"

    steps = _generate_fallback_plan(goal, target)
    assert len(steps) >= 3

    commands = [s["command"] for s in steps]
    tools = [s["tool"] for s in steps]

    # No robots.txt, no gobuster
    assert not any("robots.txt" in c for c in commands)
    assert not any("gobuster" in t for t in tools)
    assert not any("dirsearch" in t for t in tools)

    # Should have nmap reachability/scan and cast eureka/openssl
    assert any("nmap" in t for t in tools)
    assert any("192.168.100.19" in c for c in commands)
    assert any("8008" in c or "8009" in c for c in commands)


def test_fallback_plan_for_windows_host():
    goal = "Inspect Windows Active Directory Domain Controller"
    target = "10.0.0.15"

    steps = _generate_fallback_plan(goal, target)
    commands = [s["command"] for s in steps]
    tools = [s["tool"] for s in steps]

    assert any("smb" in c for c in commands)
    assert not any("robots.txt" in c for c in commands)
    assert not any("gobuster" in t for t in tools)


def test_fallback_plan_for_router():
    goal = "Assess home router and gateway configuration"
    target = "192.168.1.1"

    steps = _generate_fallback_plan(goal, target)
    commands = [s["command"] for s in steps]
    tools = [s["tool"] for s in steps]

    assert any("snmp" in c for c in commands)
    assert not any("robots.txt" in c for c in commands)
    assert not any("gobuster" in t for t in tools)


@pytest.mark.asyncio
async def test_reflection_discovered_services_avoids_curling_non_http(monkeypatch):
    import app.nexus.planner as planner_mod

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False,
            reasoning="continue probing discovered services",
            new_steps=[],
            decision="continue",
            next_capability="",
            arguments=[],
            objective="probe discovered LAN services",
            expected_evidence="service details",
        )

    async def fake_air(*a, **kw):
        return '{"mission_complete": false, "new_steps": []}'

    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)
    monkeypatch.setattr(planner_mod, "generate_ai_response", fake_air)
    monkeypatch.setattr(
        planner_mod, "route_task",
        lambda *a, **kw: type("D", (), {"model": "test-model"})(),
    )
    monkeypatch.setattr(planner_mod, "get_model_name", lambda m: "test-model")
    monkeypatch.setattr(planner_mod, "is_full_pentest_mission", lambda s: True)
    monkeypatch.setattr(planner_mod, "pentest_target_findings_met", lambda s: False)

    planner = Planner()
    state = MissionState(
        goal="Assess LAN device",
        target="192.168.1.100",
        discovered_services=["192.168.1.100:445", "192.168.1.100:161", "192.168.1.100:8009"],
    )

    # Trigger reflection
    await planner.reflect(state)

    # The appended probe step should be SMB, not curl http://...:445/
    assert len(state.steps) > 0
    first_probe = state.steps[0]
    assert first_probe.tool in ("nmap", "enum4linux", "smbmap")
    assert "http://" not in first_probe.command
