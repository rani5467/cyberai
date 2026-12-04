import os
import shutil
import socket
import pytest
from fastapi.testclient import TestClient
from app.main import app


def _juice_shop_reachable() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 3000), timeout=1.0):
            return True
    except OSError:
        return False


def _has_cli(*bins: str) -> bool:
    return all(shutil.which(b) is not None for b in bins)


@pytest.fixture
def auth_client(admin_token):
    return TestClient(app, headers={"Authorization": f"Bearer {admin_token}"})


@pytest.mark.skipif(
    not _has_cli("subfinder", "wafw00f", "sherlock"),
    reason="External OSINT CLI tools (subfinder/wafw00f/sherlock) not installed on runner",
)
def test_osint_sources_catalog(auth_client):
    """Verify that OSINT sources endpoint discovers all installed production tools."""
    resp = auth_client.get("/api/v1/osint/sources")
    assert resp.status_code == 200, resp.text
    sources = resp.json()["sources"]
    
    # Check that real CLI tools are listed and marked available
    assert "subfinder" in sources
    assert "theharvester" in sources
    assert "wafw00f" in sources
    assert "sherlock" in sources
    assert "whois" in sources
    assert "dig" in sources
    assert "browser_agent" in sources
    assert "crtsh" in sources

    assert sources["subfinder"]["available"] is True
    assert sources["wafw00f"]["available"] is True
    assert sources["sherlock"]["available"] is True
    assert sources["browser_agent"]["available"] is True


@pytest.mark.skipif(
    not _juice_shop_reachable(),
    reason="OWASP Juice Shop is not running on 127.0.0.1:3000",
)
def test_osint_browser_agent_real_crawl(auth_client):
    """Verify real headless Chromium crawling against local web application."""
    resp = auth_client.post("/api/v1/osint/browse", json={
        "url": "http://127.0.0.1:3000",
        "timeout_ms": 6000
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # Verify real browser DOM extraction
    assert "page" in data
    assert data["page"]["status"] == 200
    assert "OWASP Juice Shop" in data["page"]["title"]
    assert "links" in data
    assert len(data["links"]) > 0
    # Angular Single Page Application links
    link_paths = [l["path"] for l in data["links"]]
    assert any("/login" in p or "/about" in p for p in link_paths)
    assert "api_requests" in data
    assert len(data["api_requests"]) > 0


@pytest.mark.skipif(
    not _has_cli("wafw00f") or not _juice_shop_reachable(),
    reason="wafw00f binary or OWASP Juice Shop on 127.0.0.1:3000 not available",
)
def test_osint_waf_fingerprinting(auth_client):
    """Verify real wafw00f fingerprinting via OSINT API."""
    resp = auth_client.post("/api/v1/osint/waf", json={
        "domain": "http://127.0.0.1:3000"
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "detection" in data
    assert "WAFW00F" in data["detection"] or "Checking" in data["detection"] or "is behind" in data["detection"] or "No WAF" in data["detection"]


@pytest.mark.skipif(
    not _has_cli("sherlock"),
    reason="sherlock CLI tool not installed on runner",
)
def test_osint_sherlock_identity_hunt(auth_client):
    """Verify real sherlock identity correlation."""
    resp = auth_client.post("/api/v1/osint/identities", json={
        "username": "torvalds",
        "site": "GitHub",
        "timeout": 5
    })
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["username"] == "torvalds"
    assert "profiles" in data
    assert any("github.com/torvalds" in p.lower() for p in data["profiles"])


@pytest.mark.skipif(
    not _juice_shop_reachable(),
    reason="OWASP Juice Shop is not running on 127.0.0.1:3000",
)
def test_osint_full_mission_orchestration(auth_client):
    """Verify autonomous end-to-end OSINT mission with browser crawl and DNS."""
    resp = auth_client.post("/api/v1/osint/mission", json={
        "domain": "127.0.0.1",
        "include_browser": True,
        "browser_timeout_ms": 5000
    })
    assert resp.status_code == 200, resp.text
    mission = resp.json()

    assert mission["target_domain"] == "127.0.0.1"
    assert "phases_executed" in mission
    assert "browser_spa_crawl" in mission["phases_executed"]
    assert "mitre_attack" in mission
    assert len(mission["mitre_attack"]) >= 5
    assert "browser_intel" in mission
    assert mission["browser_intel"]["title"] == "OWASP Juice Shop"
