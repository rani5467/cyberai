import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file — try project root first, then cwd.
# Sensitive offline recovery policy and backup-encryption variables must NEVER be
# accepted from repository/CWD .env files into process environment.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_BLOCKED_RECOVERY_DOTENV_KEYS = frozenset({
    "AEGISCORE_VAULT_RECOVERY_OPERATORS",
    "AEGISCORE_VAULT_BACKUP_KEY",
    "AEGISCORE_VAULT_BACKUP_KEY_FILE",
})
_pre_dotenv_recovery_env = {k: os.environ.get(k) for k in _BLOCKED_RECOVERY_DOTENV_KEYS}
load_dotenv(dotenv_path=_PROJECT_ROOT / ".env")
load_dotenv()
for _rk, _prev_rval in _pre_dotenv_recovery_env.items():
    if _prev_rval is None:
        os.environ.pop(_rk, None)
    else:
        os.environ[_rk] = _prev_rval


def _env(name: str, legacy: str, default: str = "") -> str:
    """Canonical AEGISCORE_* variable first, legacy HEXSTRIKE_* fallback."""
    return os.environ.get(name, os.environ.get(legacy, default))


def _env_bool(name: str, legacy: str, default: str = "false") -> bool:
    """Boolean variant of _env — identical semantics for both names."""
    return os.environ.get(name, os.environ.get(legacy, default)).lower() == "true"

# ──────────────────────────────────────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
ENV_FILE = _PROJECT_ROOT / ".env"

# Frontend discovery — AegisCore serves the HTML dashboard directly
FRONTEND_DIRS = [
    _PROJECT_ROOT,                  # /home/kam/Desktop/files (6)/
    _PROJECT_ROOT / "frontend",
    BASE_DIR / "static",
]

# ──────────────────────────────────────────────────────────────────────────────
# App Identity
# ──────────────────────────────────────────────────────────────────────────────
TITLE       = "AegisCore Enterprise Agent"
DESCRIPTION = "AegisCore — Autonomous Security Assessment & Orchestration Platform"
VERSION     = "4.0.0"
PLATFORM    = "Kali Linux"
RUNTIME_ENV = (
    os.environ.get("AEGISCORE_ENV")
    or os.environ.get("ENVIRONMENT")
    or os.environ.get("NODE_ENV")
    or os.environ.get("APP_ENV")
    or "development"
).strip().lower()
PRODUCTION_MODE = RUNTIME_ENV in ("production", "prod", "staging")

# ──────────────────────────────────────────────────────────────────────────────
# Database
# ──────────────────────────────────────────────────────────────────────────────
_default_db = _PROJECT_ROOT / "cyberai.db"
DATABASE_URL              = os.environ.get("DATABASE_URL", f"sqlite:///{_default_db}")
SQLALCHEMY_DATABASE_URL   = DATABASE_URL  # used by session.py   # alias used by session.py

# ──────────────────────────────────────────────────────────────────────────────
# Security / Auth — Static & Production-Safe Secret Key Management
# ──────────────────────────────────────────────────────────────────────────────
import sys as _sys
import secrets as _secrets

_MIN_SECRET_LENGTH = 32
_KNOWN_WEAK_SECRETS = {
    "secret", "secretkey", "supersecret", "changeme", "change_me", "password",
    "admin", "12345678", "1234567890", "12345678901234567890123456789012",
    "default_secret_key_change_me_please", "cyberai_secret_key_change_me_now",
    "aegiscore_default_insecure_secret_key", "your-secret-key-here-minimum-32",
    "insecure_secret_key_for_testing_purposes"
}

def _validate_secret_strength(secret: str, context: str = "SECRET_KEY") -> None:
    """Validate secret length, entropy, and rejection of known placeholder values."""
    cleaned = secret.strip()
    if len(cleaned) < _MIN_SECRET_LENGTH:
        raise ValueError(
            f"Configured {context} does not meet minimum security requirements: "
            f"must be at least {_MIN_SECRET_LENGTH} characters (got {len(cleaned)})."
        )
    if cleaned.lower() in _KNOWN_WEAK_SECRETS or len(set(cleaned)) < 6:
        raise ValueError(
            f"Configured {context} is an insecure or low-entropy default value. "
            "Please provide a cryptographically random, high-entropy secret."
        )

def _load_secret_from_file(file_path: Path) -> str:
    """Load secret from a provisioned file with restrictive POSIX permission checks."""
    if not file_path.exists():
        raise FileNotFoundError(f"Provisioned key file does not exist: {file_path}")
    if os.name == 'posix':
        mode = file_path.stat().st_mode
        if mode & 0o077 != 0:
            import warnings
            warnings.warn(
                f"Security Warning: Key file {file_path} has loose permissions ({oct(mode & 0o777)}). "
                "Ensure permissions are restricted to owner-only (e.g. chmod 0600)."
            )
    return file_path.read_text(encoding="utf-8").strip()

def _resolve_secret_key() -> str:
    """Resolve and validate SECRET_KEY according to RUNTIME_ENV."""
    env_secret = os.environ.get("SECRET_KEY", "").strip()
    file_path_env = os.environ.get("SECRET_KEY_FILE", "").strip()

    raw_secret = ""
    source = ""

    if env_secret:
        raw_secret = env_secret
        source = "environment variable SECRET_KEY"
    elif file_path_env:
        raw_secret = _load_secret_from_file(Path(file_path_env))
        source = f"key file ({file_path_env})"
    else:
        # Check standard system provisioning location if present
        sys_key_file = Path("/etc/aegiscore/secret.key")
        if sys_key_file.exists():
            raw_secret = _load_secret_from_file(sys_key_file)
            source = "system key file (/etc/aegiscore/secret.key)"

    # 1. Production Profile: Fail-closed if absent or weak
    if RUNTIME_ENV == "production":
        if not raw_secret:
            raise RuntimeError(
                "FATAL: AegisCore is configured for production (AEGISCORE_ENV=production) "
                "but no static signing secret was provisioned. "
                "Production requires an explicitly provisioned SECRET_KEY environment variable "
                "or a secure SECRET_KEY_FILE path. Application startup halted."
            )
        _validate_secret_strength(raw_secret, context=f"production {source}")
        return raw_secret

    # 2. Test Profile: Accept configured secret if valid, else use stable test key
    if RUNTIME_ENV == "test" or ("pytest" in _sys.modules and RUNTIME_ENV not in ("production", "development")):
        if raw_secret:
            return raw_secret
        return "aegiscore-test-static-key-minimum-32-characters-stable"

    # 3. Development Profile: Use configured secret if present
    if raw_secret:
        return raw_secret

    # Development fallback: Persist a stable key to .dev_secret.key in project root
    # so multi-worker dev processes share the key and tokens survive restarts.
    dev_key_file = _PROJECT_ROOT / ".dev_secret.key"
    if dev_key_file.exists():
        try:
            stored = dev_key_file.read_text(encoding="utf-8").strip()
            if len(stored) >= _MIN_SECRET_LENGTH:
                return stored
        except Exception:
            pass

    generated = _secrets.token_hex(32)
    try:
        dev_key_file.write_text(generated, encoding="utf-8")
        if os.name == 'posix':
            dev_key_file.chmod(0o600)
    except Exception:
        pass

    import warnings
    warnings.warn(
        "DEVELOPMENT WARNING: SECRET_KEY not explicitly set. "
        "A persistent development key has been initialized in .dev_secret.key. "
        "For production, set AEGISCORE_ENV=production and provision SECRET_KEY explicitly."
    )
    return generated

SECRET_KEY = _resolve_secret_key()
ALGORITHM                   = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", 60))

# ──────────────────────────────────────────────────────────────────────────────
# AI Provider Keys (Cloud-First Universal Switchboard)
# ──────────────────────────────────────────────────────────────────────────────
OPENROUTER_API_KEY      = os.environ.get("OPENROUTER_API_KEY", "")
GEMINI_API_KEY          = os.environ.get("GEMINI_API_KEY", "")
ANTHROPIC_API_KEY       = os.environ.get("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY          = os.environ.get("OPENAI_API_KEY", "")
NVIDIA_API_KEY          = os.environ.get("NVIDIA_API_KEY", "")
CLAUDE_API_KEY          = ANTHROPIC_API_KEY          # alias
DEEPSEEK_API_KEY        = os.environ.get("DEEPSEEK_API_KEY", "")
XAI_API_KEY             = os.environ.get("XAI_API_KEY", "")
GROK_API_KEY            = XAI_API_KEY                # alias
VIRUSTOTAL_API_KEY      = os.environ.get("VIRUSTOTAL_API_KEY", "")
HEXSTRIKE_CLOUD_API_KEY = os.environ.get(
    "AEGISCORE_CLOUD_API_KEY",
    os.environ.get("HEXSTRIKE_CLOUD_API_KEY", OPENROUTER_API_KEY))  # alias
OLLAMA_CLOUD_API_KEY    = ""                         # Ollama is local, no key needed
OLLAMA_BASE_URL         = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")

# ──────────────────────────────────────────────────────────────────────────────
# AI Model Configuration
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_AI_MODE       = _env("AEGISCORE_AI_MODE", "HEXSTRIKE_AI_MODE", "cloud")
DISABLE_LOCAL_FALLBACK  = os.environ.get("DISABLE_LOCAL_FALLBACK", "false").lower() == "true"

HEXSTRIKE_PRIMARY_MODEL  = _env(
    "AEGISCORE_PRIMARY_MODEL",
    "HEXSTRIKE_PRIMARY_MODEL",
    "openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition:free"
)
HEXSTRIKE_FALLBACK_MODEL = _env(
    "AEGISCORE_FALLBACK_MODEL",
    "HEXSTRIKE_FALLBACK_MODEL",
    "gemini/gemini-3.8-flash"
)
HEXSTRIKE_FAST_MODEL     = _env("AEGISCORE_FAST_MODEL", "HEXSTRIKE_FAST_MODEL", "")
HEXSTRIKE_LOCAL_MODEL    = _env("AEGISCORE_LOCAL_MODEL", "HEXSTRIKE_LOCAL_MODEL", "ollama/gemma:2b")
HEXSTRIKE_DEFAULT_TARGET = _env("AEGISCORE_DEFAULT_TARGET", "HEXSTRIKE_DEFAULT_TARGET", "")

# Legacy model name aliases (used by older modules)
MODEL_NAME       = HEXSTRIKE_PRIMARY_MODEL
GEMINI_MODEL_NAME = os.environ.get("GEMINI_MODEL_NAME", "gemini-3.8-flash")

# ──────────────────────────────────────────────────────────────────────────────
# NEXUS Engine Settings
# ──────────────────────────────────────────────────────────────────────────────
NEXUS_MAX_ITERATIONS       = int(os.environ.get("NEXUS_MAX_ITERATIONS", 25))
NEXUS_STEP_TIMEOUT         = int(os.environ.get("NEXUS_STEP_TIMEOUT", 120))
# Mission wall-clock budget in seconds. Default 3600 (1 hour) gives the
# planner enough time to finish all pentest phases (recon + enum + exploit +
# validate + report). Set 0 to use per-mission value from the UI.
NEXUS_MISSION_DURATION     = float(os.environ.get("NEXUS_MISSION_DURATION", "3600"))
NEXUS_NO_TIME_LIMIT        = os.environ.get("NEXUS_NO_TIME_LIMIT", "false").lower() in ("true", "1", "yes")
AEGISCORE_STOP_TIME_BUDGET  = os.environ.get("AEGISCORE_STOP_TIME_BUDGET", "false").lower() in ("true", "1", "yes")
AEGISCORE_NO_TIME_LIMIT     = os.environ.get("AEGISCORE_NO_TIME_LIMIT", "false").lower() in ("true", "1", "yes")
# Minimum confirmed findings before the mission may auto-stop.
# Set to 5 (or configured value) to force the agent to keep discovering and validating vulnerabilities.
PENTEST_MIN_CONFIRMED_FINDINGS = int(os.environ.get(
    "PENTEST_MIN_CONFIRMED_FINDINGS", "5"))

# P7: LLM completion limits for the reasoning switchboard. The previous hard
# values (25s / 2048 tokens) starved REASONING models: the token budget was
# consumed by hidden reasoning and the call returned empty content.
# P15: default timeout lowered 120 -> 90 so a single stalled provider attempt
# (with the queue's failover) always stays inside the supervisor keepalive
# window; queue failover handles transient provider load.
AI_COMPLETION_TIMEOUT      = int(os.environ.get("AI_COMPLETION_TIMEOUT", "90"))
AI_COMPLETION_MAX_TOKENS   = int(os.environ.get("AI_COMPLETION_MAX_TOKENS", "8192"))
NEXUS_MEMORY_DIR           = os.environ.get("NEXUS_MEMORY_DIR", str(BASE_DIR / "nexus_memory"))
NEXUS_COMPLEXITY_THRESHOLD = int(os.environ.get("NEXUS_COMPLEXITY_THRESHOLD", 60))
_raw_unrestricted_startup = _env_bool("AEGISCORE_UNRESTRICTED_MODE", "HEXSTRIKE_UNRESTRICTED_MODE", "false")
_deployment_target = (
    os.environ.get("AEGISCORE_DEPLOYMENT")
    or os.environ.get("DEPLOYMENT_MODE")
    or os.environ.get("AEGISCORE_RUNTIME_TARGET")
    or ""
).strip().lower()
_host_deploy_flag = os.environ.get("AEGISCORE_HOST_DEPLOYMENT", "").strip().lower() in ("true", "1", "yes")
if PRODUCTION_MODE or _deployment_target in ("host", "baremetal", "bare-metal", "systemd", "server", "appliance") or _host_deploy_flag:
    if _raw_unrestricted_startup:
        import logging as _logging
        _logging.getLogger("aegiscore.config").critical(
            "Unsafe unrestricted configuration rejected in %s deployment. Enforcing restricted defaults.",
            "production" if PRODUCTION_MODE else "host",
        )
    UNRESTRICTED_MODE_STARTUP = False
else:
    UNRESTRICTED_MODE_STARTUP = _raw_unrestricted_startup
HEXSTRIKE_UNRESTRICTED_MODE = UNRESTRICTED_MODE_STARTUP
# Test-mode flag: disables planner-level blockers (strategy memory, adaptive
# suppression, browser budget, per-tool time cap, preflight). Keeps exec_gate
# validation and audit active. Docker containment is unchanged.
# Set AEGISCORE_DISABLE_BLOCKERS=true in .env for temporary testing only.
AEGISCORE_DISABLE_BLOCKERS = os.environ.get("AEGISCORE_DISABLE_BLOCKERS", "false").lower() == "true"
MCP_BRIDGE_ENABLED = os.environ.get("MCP_BRIDGE_ENABLED", "false").lower() == "true"

# ──────────────────────────────────────────────────────────────────────────────
# Browser Isolation & Sidecar Configuration (USQ-4 Remediation)
# ──────────────────────────────────────────────────────────────────────────────
AEGISCORE_BROWSER_MODE = os.environ.get("AEGISCORE_BROWSER_MODE", "auto").strip().lower()
AEGISCORE_BROWSER_SIDECAR_URL = os.environ.get("AEGISCORE_BROWSER_SIDECAR_URL", "").strip().rstrip("/")
AEGISCORE_BROWSER_SIDECAR_TOKEN = os.environ.get("AEGISCORE_BROWSER_SIDECAR_TOKEN", "").strip()
AEGISCORE_BROWSER_CONNECT_TIMEOUT = float(os.environ.get("AEGISCORE_BROWSER_CONNECT_TIMEOUT", "10.0"))

# ──────────────────────────────────────────────────────────────────────────────
# Enterprise Sovereignty & HITL
# ──────────────────────────────────────────────────────────────────────────────
_raw_hitl = os.environ.get("HITL_APPROVAL_REQUIRED", "true").strip().lower() == "true"
if not _raw_hitl:
    _plan_breakglass = os.environ.get("AEGISCORE_PLAN_HITL_BREAKGLASS", "").strip().lower() in ("true", "1", "yes")
    _dev_sandbox = os.environ.get("AEGISCORE_DEV_SANDBOX", "").strip().lower() in ("true", "1", "yes")
    if PRODUCTION_MODE or not (_plan_breakglass and _dev_sandbox):
        import logging as _logging
        _logging.getLogger("aegiscore.config").warning(
            "HITL_APPROVAL_REQUIRED=false rejected without isolated dev sandbox breakglass. Enforcing HITL_APPROVAL_REQUIRED=True."
        )
        _raw_hitl = True
HITL_APPROVAL_REQUIRED = _raw_hitl
RESTRICTED_ACTIONS     = os.environ.get(
    "RESTRICTED_ACTIONS", "msfconsole,rm,systemctl"
).split(",")

# ──────────────────────────────────────────────────────────────────────────────
# Ghidra (Headless Reverse Engineering)
# ──────────────────────────────────────────────────────────────────────────────
GHIDRA_INSTALL_DIR = os.environ.get("GHIDRA_INSTALL_DIR", "/usr/share/ghidra")

# ──────────────────────────────────────────────────────────────────────────────
# Redis (optional, for future task queuing)
# ──────────────────────────────────────────────────────────────────────────────
REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

# ──────────────────────────────────────────────────────────────────────────────
# CORS
# ──────────────────────────────────────────────────────────────────────────────
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:8005,http://localhost:5173").split(",")
CORS_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
CORS_HEADERS = ["Authorization", "Content-Type"]
# ──────────────────────────────────────────────────────────────────────────────
# P4-C: Validation-first mission efficiency (env-overridable)
# ──────────────────────────────────────────────────────────────────────────────
VALIDATION_CONFIDENCE_THRESHOLD = float(os.environ.get(
    "VALIDATION_CONFIDENCE_THRESHOLD", "0.5"))
MISSION_BUDGET_ALLOCATION = {
    "RECON": float(os.environ.get("MISSION_BUDGET_RECON", "0.25")),
    "ENUMERATION": float(os.environ.get("MISSION_BUDGET_ENUMERATION", "0.25")),
    "VALIDATION": float(os.environ.get("MISSION_BUDGET_VALIDATION", "0.40")),
    "REPORT": float(os.environ.get("MISSION_BUDGET_REPORT", "0.10")),
}
TOOL_MAX_EXECUTION_SECONDS = float(os.environ.get(
    "TOOL_MAX_EXECUTION_SECONDS", "60.0"))
# P15: per-class step budgets. Wordlist scanners cannot finish common lists
# in the default budget against responsive targets; a killed scan produced
# neither evidence nor a verdict. Ceiling stays NEXUS_STEP_TIMEOUT and the
# mission's remaining time (computed at request time, pure arithmetic).
TOOL_TIMEOUT_DEFAULT = float(os.environ.get("TOOL_TIMEOUT_DEFAULT", "120.0"))
TOOL_TIMEOUT_SCANNERS = float(os.environ.get("TOOL_TIMEOUT_SCANNERS", "45.0"))
ESTIMATED_STEP_COST_DEFAULT = float(os.environ.get(
    "ESTIMATED_STEP_COST_DEFAULT", "25.0"))
# P42 F-10: budget-aware plan sizing. The initial plan's estimated
# total cost must not exceed (max_duration * HEADROOM) - REPORT_RESERVE,
# otherwise the planner generates steps that can never run. The
# constants are env-overridable so benchmarks can tune them.
PLAN_BUDGET_HEADROOM = float(os.environ.get(
    "PLAN_BUDGET_HEADROOM", "0.8"))
PLAN_REPORT_RESERVE_SECONDS = float(os.environ.get(
    "PLAN_REPORT_RESERVE_SECONDS", "45"))
MIN_TOOL_EXECUTION_SECONDS = float(os.environ.get(
    "MIN_TOOL_EXECUTION_SECONDS", "2.0"))
MIN_INFERENCE_SECONDS = float(os.environ.get(
    "MIN_INFERENCE_SECONDS", "3.0"))
AEGISCORE_CONTAINER_ISOLATION = os.environ.get(
    "AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
AEGISCORE_RECORD_SECRET = os.environ.get(
    "AEGISCORE_RECORD_SECRET", "").strip()
PLAN_HARD_CAP_STEPS = int(os.environ.get(
    "PLAN_HARD_CAP_STEPS", "60"))
# ──────────────────────────────────────────────────────────────────────────────
# P8: Bounded validation control (per-candidate validation budget)
# ──────────────────────────────────────────────────────────────────────────────
# Maximum deterministic validation attempts any single candidate may receive
# (across all strategies). After this the candidate is either escalated to
# EXPLOITATION (promising + informative) or abandoned with evidence recorded.
VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE = int(os.environ.get(
    "VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE", "4"))
# Maximum uses of the SAME semantic strategy (e.g. directory enumeration)
# per candidate. Distinct strategies are preferred; a saturated strategy is
# skipped so name-variant tools cannot re-run the same action.
VALIDATION_MAX_STRATEGY_REPEATS = int(os.environ.get(
    "VALIDATION_MAX_STRATEGY_REPEATS", "2"))
# NO_SIGNAL results (executed, no net-new evidence, no verdict) that abandon
# the candidate once reached.
VALIDATION_NULL_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_NULL_ABANDON_THRESHOLD", "2"))
# ERROR results (tool failed/denied/timed out) that abandon the candidate.
VALIDATION_ERROR_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_ERROR_ABANDON_THRESHOLD", "2"))
# P15: step-budget kills (TIMEOUT class) that abandon a candidate when no
# informative result was ever produced. Distinct from ERROR: a killed scan
# is a budget fact, not a tool failure.
VALIDATION_TIMEOUT_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_TIMEOUT_ABANDON_THRESHOLD", "2"))
# Hard invariant: the deterministic validation chain may never execute more
# consecutive steps per loop-top than this (belt-and-braces on top of the
# per-candidate budget), so reflection always regains control.
VALIDATION_CHAIN_MAX_STEPS = int(os.environ.get(
    "VALIDATION_CHAIN_MAX_STEPS", "6"))
# Confidence at which a still-unconfirmed candidate with informative results
# escalates from VALIDATION to EXPLOITATION instead of being abandoned.
VALIDATION_EXPLOIT_CONFIDENCE = float(os.environ.get(
    "VALIDATION_EXPLOIT_CONFIDENCE", "0.7"))
# Floor: confidence at or below this abandons the candidate (drops out of
# pending validation and phase derivation).
VALIDATION_ABANDON_CONFIDENCE = float(os.environ.get(
    "VALIDATION_ABANDON_CONFIDENCE", "0.35"))
# Confidence decay applied on NO_SIGNAL results and forced strategy repeats.
VALIDATION_DECAY_NULL = float(os.environ.get("VALIDATION_DECAY_NULL", "0.15"))
VALIDATION_DECAY_REPEAT = float(os.environ.get("VALIDATION_DECAY_REPEAT", "0.10"))
# How many EXPLOITATION-phase regular steps may run before an escalated
# candidate that produced no proof is abandoned (guaranteed termination).
VALIDATION_ESCALATION_LIMIT = int(os.environ.get(
    "VALIDATION_ESCALATION_LIMIT", "2"))
# Weight of (candidate validation time / mission duration) in the effective
# confidence used for candidate ordering (time-aware prioritization).
VALIDATION_TIME_PENALTY = float(os.environ.get(
    "VALIDATION_TIME_PENALTY", "0.25"))
# P9: below this many seconds of remaining mission budget, the validation
# chain refuses long-running scanners (ffuf/sqlmap/nuclei/nikto/dirsearch/...)
# so a discovered high-value surface still receives its cheap local_http_fetch
# check before time runs out.
VALIDATION_TIME_SCARCITY_FLOOR = float(os.environ.get(
    "VALIDATION_TIME_SCARCITY_FLOOR", "120.0"))

# ──────────────────────────────────────────────────────────────────────────────
# Phase 6: deterministic attack-chain engine (bounded reasoning state)
# ──────────────────────────────────────────────────────────────────────────────
# Maximum number of candidate chains retained per mission (highest-scoring).
CHAIN_MAX_CHAINS = int(os.environ.get("CHAIN_MAX_CHAINS", "12"))
# Maximum node count per chain (A -> B -> C -> ... bound).
CHAIN_MAX_LENGTH = int(os.environ.get("CHAIN_MAX_LENGTH", "5"))
# Bounds on the underlying graph (performance: no enormous graphs).
CHAIN_MAX_NODES = int(os.environ.get("CHAIN_MAX_NODES", "40"))
CHAIN_MAX_EDGES = int(os.environ.get("CHAIN_MAX_EDGES", "80"))
# Confidence floor: chains below this are pruned (and never resurrected
# without materially new evidence).
CHAIN_MIN_CONFIDENCE = float(os.environ.get("CHAIN_MIN_CONFIDENCE", "0.05"))
# Objective-relevance floor for pruning (fraction of the max possible bonus).
CHAIN_MIN_RELEVANCE = float(os.environ.get("CHAIN_MIN_RELEVANCE", "0.10"))
# Bounded telemetry cap for attack_chain_events.
CHAIN_EVENTS_CAP = int(os.environ.get("CHAIN_EVENTS_CAP", "120"))
# Maximum ranking bonus a chain can confer on a strategy/candidate (bounded,
# never overrides security/cost/time terms).
CHAIN_BONUS_MAX = float(os.environ.get("CHAIN_BONUS_MAX", "0.40"))

# ──────────────────────────────────────────────────────────────────────────────
# Phase 7: state-aware investigation engine
# ──────────────────────────────────────────────────────────────────────────────
# The deterministic validation chain may fall through to the next actionable
# candidate when the top pending candidate cannot produce a step (e.g. its
# single validation class is exhausted). Bounds how many candidates are tried.
VALIDATION_FALLTHROUGH_CANDIDATES = int(os.environ.get(
    "VALIDATION_FALLTHROUGH_CANDIDATES", "8"))
# While deterministic validation work remains actionable, the mission loop may
# extend past NEXUS_MAX_ITERATIONS up to this multiple (hard termination bound:
# iterations never exceed NEXUS_MAX_ITERATIONS * NEXUS_ITERATION_EXTENSION).
NEXUS_ITERATION_EXTENSION = int(os.environ.get(
    "NEXUS_ITERATION_EXTENSION", "2"))
# Bounded investigation telemetry cap.
INVESTIGATION_EVENTS_CAP = int(os.environ.get("INVESTIGATION_EVENTS_CAP", "240"))
# P16: adaptive suppression — consecutive valueless results (NO_SIGNAL /
# DENIED / ERROR) from the SAME tool against the SAME cell before the
# planner refuses further identical actions on that cell.
# Stage 3 probe identity ensures different parameters/classes are separate cells.
# Raised to 5: pentest missions legitimately probe the same endpoint with
# many different payloads (SQLi variants, auth bypasses, XSS strings).
# Each unique payload IS new evidence even if prior probes returned HTTP 4xx.
# The environment variable still allows per-deployment tuning.
ADAPTIVE_SUPPRESS_THRESHOLD = int(os.environ.get(
    "ADAPTIVE_SUPPRESS_THRESHOLD", "5"))
# P16: strategy-class valueless attempts (errors + nulls, no timeout needed)
# that suppress the class when no net-new evidence arrived since the first.
ADAPTIVE_STRATEGY_VALUELESS_LIMIT = int(os.environ.get(
    "ADAPTIVE_STRATEGY_VALUELESS_LIMIT", "8"))
# Allowed local HTTP fetch ports for lab targets
AEGISCORE_LOCAL_HTTP_PORTS = os.environ.get(
    "AEGISCORE_LOCAL_HTTP_PORTS", "3000,8080,8443,8000,8005,5000,4000,9000,80,443")
# P17: hard bound on the per-mission surface registry. Eviction is
# deterministic: lowest (value_score, first_seen) first, and CONFIRMED /
# IN_PROGRESS surfaces are never evicted.
SURFACE_REGISTRY_CAP = int(os.environ.get("SURFACE_REGISTRY_CAP", "300"))
# Initial reconnaissance is considered complete when the surface registry first
# holds at least this many discovered surfaces; later evidence/candidates count
# as post-recon discovery (the feedback-loop metric).
RECON_COMPLETE_SURFACES = int(os.environ.get("RECON_COMPLETE_SURFACES", "5"))

# ──────────────────────────────────────────────────────────────────────────────
# P41-FINAL: Capability-Admission Enforcement (Rule 1-12)
# ──────────────────────────────────────────────────────────────────────────────
# Margin used by the admission layer to declare a candidate DOMINATED by a
# competitor. The candidate is SUPPRESSED_LOW_VALUE when
#     candidate_score < best_score - ADMISSION_DOMINANCE_MARGIN
# and may be deferred. Kept as a documented constant so planner logic does
# not bury the magic number.
ADMISSION_DOMINANCE_MARGIN = float(os.environ.get(
    "ADMISSION_DOMINANCE_MARGIN", "0.25"))
# Hard ceiling on the validation-priority bonus applied to validation-class
# candidates when an OPEN / VALIDATING hypothesis has
# ``required_validation_evidence`` set. Bounded so a single promotion
# cannot mask a policy / cost concern.
ADMISSION_VALIDATION_PRIORITY_CAP = float(os.environ.get(
    "ADMISSION_VALIDATION_PRIORITY_CAP", "0.30"))
# Number of supporting evidence items at which the validation-priority
# promotion reaches the full cap.
ADMISSION_VALIDATION_PRIORITY_EVIDENCE = int(os.environ.get(
    "ADMISSION_VALIDATION_PRIORITY_EVIDENCE", "2"))
# Hard ceiling on the cooldown ledger size (LRU eviction).
ADMISSION_COOLDOWN_CAP = int(os.environ.get(
    "ADMISSION_COOLDOWN_CAP", "256"))
# Hard ceiling on the deferred-task ledger size (LRU eviction).
ADMISSION_DEFERRED_CAP = int(os.environ.get(
    "ADMISSION_DEFERRED_CAP", "256"))
# Hard ceiling on the representation-feedback ledger size.
ADMISSION_REPR_FEEDBACK_CAP = int(os.environ.get(
    "ADMISSION_REPR_FEEDBACK_CAP", "256"))
# Maximum number of admitted candidates kept on state for audit.
ADMISSION_AUDIT_CAP = int(os.environ.get(
    "ADMISSION_AUDIT_CAP", "200"))
# Maximum number of candidate-vs-candidates comparisons kept on state
# for audit.
ADMISSION_COMPARISON_CAP = int(os.environ.get(
    "ADMISSION_COMPARISON_CAP", "200"))

# ──────────────────────────────────────────────────────────────────────────────
# Runtime State (In-Memory Only)
# ──────────────────────────────────────────────────────────────────────────────
MISSION_HISTORY = [] # Tracks last N commands to prevent loops
