"""P1-D regressions: unified mission-scope SSRF enforcement on URL tools.

Old behavior (vulnerable):
- gobuster/ffuf/wfuzz/whatweb/wpscan/dirsearch/katana/feroxbuster/httpx used
  ValueRule("url") with NO safe_kind — validate_url never ran, so `-u` could
  point at ANY host (cloud metadata, internal admin panels).
- nuclei's `-u` was registered as a VALUELESS flag and its positional was
  unchecked — the URL escaped every rule regardless of spelling.
- nikto/whatweb/dalfox/dirbuster accepted arbitrary positional targets.
- dirb's positional demanded a PUBLIC url via full SSRF policy while its -u
  flag checked nothing — two contradictory policies in one tool.

Contract:
- every URL-shaped flag/positional carries safe_kind="mission_url" (or
  "url" for internet-facing fetchers) — enforced by the schema invariant
  test below so adding a tool FORCES a policy decision
- URL hosts must be members of the structured mission target scope
- outbound intel enrichment is pinned to the INTEL_HOSTS allowlist
"""
import itertools

import pytest

from app.core.exec_gate import (
    ExecRequest, TOOL_SPECS, ValueRule, validate_exec_request, GateDenied,
)
from app.core.url_policy import INTEL_HOSTS, assert_pinned_host


def _v(cmd: str, target: str = "", **kw):
    return validate_exec_request(ExecRequest.from_string(
        cmd, source="test", target=target, **kw))


MISSION = "http://10.0.0.11:3000"


@pytest.fixture(scope="module", autouse=True)
def _wordlist(tmp_path_factory):
    """Real wordlist files — SafePath read checks require existing files."""
    wl = tmp_path_factory.mktemp("wl") / "common.txt"
    wl.write_text("admin\nbackup\n")
    patcher = pytest.MonkeyPatch()
    patcher.chdir(tmp_path_factory.mktemp("cwd"))
    yield
    patcher.undo()


# ── schema invariant: no unchecked URL-shaped values may exist ────────────────

def _iter_spec_rules():
    for name, spec in TOOL_SPECS.items():
        for flag, fs in spec.flags.items():
            if fs.value_rule is not None:
                yield name, f"flag {flag}", fs.value_rule
        for idx, rule in enumerate(spec.positional):
            yield name, f"positional #{idx}", rule


def test_every_url_rule_has_a_safe_policy_kind():
    """A URL-kind value rule MUST declare safe_kind ("url" = full internet
    SSRF validation, "mission_url"/"mission_urlhost" = target-scope clamp).
    Bare ValueRule("url") / ("urlhost") are forbidden — new tools must make
    an explicit policy decision."""
    bad = [
        (tool, where) for tool, where, rule in _iter_spec_rules()
        if rule.kind in ("url", "urlhost") and not rule.safe_kind
        and tool != "local_http_fetch"   # loopback-pinned fetcher: transport policy in executor
    ]
    assert not bad, f"URL rules without policy kind: {bad}"


def test_known_url_tools_are_mission_scoped():
    expected_flags = {
        "gobuster": "-u", "ffuf": "-u", "wfuzz": "-u",
        "whatweb": "-h", "wpscan": "--url", "dirsearch": "-u",
        "katana": "-u", "feroxbuster": "-u", "httpx": "-u",
        "nuclei": "-u",
    }
    for tool, flag in expected_flags.items():
        rule = TOOL_SPECS[tool].flags[flag].value_rule
        assert rule.safe_kind == "mission_url", (tool, flag, rule.safe_kind)


def test_nuclei_u_flag_takes_value():
    """Regression: nuclei's -u used to sit in the valueless flag group."""
    assert TOOL_SPECS["nuclei"].flags["-u"].takes_value
    assert TOOL_SPECS["nuclei"].flags["-u"].value_rule.safe_kind == "mission_url"


def test_positional_target_tools_have_scope_rules():
    for tool in ("nikto", "whatweb", "dalfox", "nuclei", "dirbuster"):
        assert TOOL_SPECS[tool].positional, f"{tool} has no positional rule"
        assert TOOL_SPECS[tool].positional[0].safe_kind == "mission_url"


# ── enforcement ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("cmd", [
    f"gobuster dir -u http://169.254.169.254/latest -w /usr/share/wordlists/dirb/common.txt",
    f"ffuf -u http://169.254.169.254/latest/meta-data/ -w w.txt",
    f"wfuzz -u http://169.254.169.254/ -w w.txt",
    f"dirsearch -u http://169.254.169.254/",
    f"katana -u http://169.254.169.254/",
    f"nuclei -u http://169.254.169.254/",
])
def test_metadata_ip_denied(cmd):
    with pytest.raises(GateDenied):
        _v(cmd, target=MISSION)


@pytest.mark.parametrize("cmd", [
    "gobuster dir -u http://10.9.9.9 -w /usr/share/wordlists/dirb/common.txt",
    "nikto -h http://10.9.9.9",
    "whatweb http://10.9.9.9",
    "dalfox http://10.9.9.9",
    "dirbuster http://10.9.9.9",
    "nuclei http://10.9.9.9",
    "wpscan --url http://10.9.9.9",
    "feroxbuster -u http://10.9.9.9 -w w.txt",
])
def test_out_of_scope_private_hosts_denied(cmd):
    with pytest.raises(GateDenied):
        _v(cmd, target=MISSION)


@pytest.mark.parametrize("cmd", [
    "gobuster dir -u http://10.0.0.11:3000 -w w.txt",
    "nikto -h http://10.0.0.11:3000",
    "whatweb http://10.0.0.11:3000",
    "dalfox 'http://10.0.0.11:3000/?x=1'",
    "nuclei -u http://10.0.0.11:3000",
    "dirsearch -u http://10.0.0.11:3000",
    "katana -u http://10.0.0.11:3000",
    "httpx -u http://10.0.0.11:3000",
    "ffuf -u http://10.0.0.11:3000/FUZZ -w w.txt",
    "wpscan --url http://10.0.0.11:3000",
])
def test_in_scope_targets_allowed_no_hitl_change(cmd, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = _v(cmd, target=MISSION)
    assert v.risk == RiskClass.NETWORK


def test_cidr_scope_admits_neighbors():
    v = _v("nikto -h http://192.168.100.42", target="192.168.100.0/24")
    assert v.risk == RiskClass.NETWORK


def test_browser_observe_still_same_host():
    """browser_observe keeps its strict same-host clamp (now also via spec)."""
    with pytest.raises(GateDenied):
        _v("browser_observe http://10.9.9.9/", target=MISSION)
    with pytest.raises(GateDenied):  # port mismatch still denied by inline check
        _v("browser_observe http://10.0.0.11:8081/", target=MISSION)


# ── pinned intel allowlist ────────────────────────────────────────────────────

def test_intel_allowlist_rejects_foreign_and_insecure():
    with pytest.raises(Exception):
        assert_pinned_host("http://services.nvd.nist.gov/rest/json/cves/2.0")
    with pytest.raises(Exception):
        assert_pinned_host("https://evil.example.com/api")
    assert assert_pinned_host("https://api.github.com/search/repositories")


import sys
from app.core.exec_gate import RiskClass  # noqa: E402  (used above)
