from typing import Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class OSINTLookupRequest(BaseModel):
    source: str
    query: str

class OSINTDomainRequest(BaseModel):
    domain: str

class OSINTSourceCheck(BaseModel):
    source: str

class OSINTMissionRequest(BaseModel):
    domain: str
    username: Optional[str] = None
    include_browser: bool = True
    browser_timeout_ms: int = 12000

class OSINTBrowseRequest(BaseModel):
    url: str
    timeout_ms: int = 15000

class OSINTIdentityRequest(BaseModel):
    username: str
    timeout: int = 15
    site: Optional[str] = None


@router.post("/osint/lookup")
async def osint_lookup(req: OSINTLookupRequest):
    from app.services.osint_suite import run_osint_lookup
    result = await run_osint_lookup(req.source, req.query)
    return {"result": result}


@router.post("/osint/full")
async def osint_full(req: OSINTDomainRequest):
    from app.services.osint_suite import run_osint_full
    result = await run_osint_full(req.domain)
    return {"result": result}


@router.get("/osint/sources")
async def list_osint_sources():
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return {"sources": mgr.get_all_sources()}


@router.post("/osint/check-source")
async def check_osint_source(req: OSINTSourceCheck):
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return mgr.check_source(req.source)


@router.post("/osint/mission")
async def execute_osint_mission(req: OSINTMissionRequest):
    """Run an autonomous end-to-end OSINT mission utilizing real system tools."""
    from app.services.osint_suite import run_osint_mission
    results = await run_osint_mission(
        domain=req.domain,
        username=req.username,
        include_browser=req.include_browser,
        browser_timeout_ms=req.browser_timeout_ms
    )
    return results


@router.post("/osint/browse")
async def browse_target_site(req: OSINTBrowseRequest):
    """Execute live headless Chromium crawling to observe DOM, SPA links, and background APIs."""
    from app.services.osint_suite import run_osint_browse
    data = await run_osint_browse(req.url, timeout_ms=req.timeout_ms)
    return data


@router.post("/osint/subdomains")
async def enumerate_subdomains(req: OSINTDomainRequest):
    """Discover subdomains using passive subfinder and Certificate Transparency."""
    from app.services.gated_exec import gated_exec
    import shutil
    subs = []
    if shutil.which("subfinder"):
        res = await gated_exec(["subfinder", "-d", req.domain, "-silent"], source="osint", timeout=30)
        subs = [s.strip() for s in res.stdout.splitlines() if s.strip()]
    return {"domain": req.domain, "subdomains": sorted(list(set(subs))), "count": len(subs)}


@router.post("/osint/identities")
async def hunt_identities(req: OSINTIdentityRequest):
    """Correlate a target username across social platforms using sherlock."""
    from app.services.gated_exec import gated_exec
    import shutil
    profiles = []
    if shutil.which("sherlock"):
        cmd = ["sherlock", "--local", "--timeout", str(req.timeout)]
        if req.site:
            cmd.extend(["--site", req.site])
        cmd.append(req.username)
        res = await gated_exec(cmd, source="osint", timeout=40)
        for line in res.stdout.splitlines():
            if "[+]" in line and "http" in line:
                profiles.append(line.replace("[+]", "").strip())
    return {"username": req.username, "profiles": profiles, "count": len(profiles)}


@router.post("/osint/waf")
async def detect_waf(req: OSINTDomainRequest):
    """Detect WAF and perimeter defenses using wafw00f."""
    from app.services.gated_exec import gated_exec
    import shutil
    if shutil.which("wafw00f"):
        target = req.domain if req.domain.startswith("http") else f"https://{req.domain}"
        res = await gated_exec(["wafw00f", target], source="osint", target=target, timeout=25)
        clean = [l for l in res.stdout.splitlines() if "[*]" in l or "[+]" in l or "[-]" in l]
        return {"target": target, "detection": "\n".join(clean)}
    return {"error": "wafw00f not installed"}


@router.post("/osint/crtsh")
async def osint_crtsh(req: OSINTDomainRequest):
    from app.core.url_policy import fetch_with_policy, SSRFError
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    cmds = mgr.generate_commands("crtsh", req.domain)
    outputs = []
    for cmd in cmds:
        try:
            cmd_tokens = cmd.split()
            url = cmd_tokens[cmd_tokens.index("-s") + 1].strip("'\"") if "-s" in cmd_tokens else cmd.strip("'\"")
            result = await fetch_with_policy(url, method="GET", timeout=20)
            outputs.append({"command": cmd, "output": result["body"][:3000]})
        except SSRFError as e:
            outputs.append({"command": cmd, "output": f"SSRF policy: {e}"})
        except Exception as e:
            outputs.append({"command": cmd, "output": str(e)})
    return {"results": outputs}
