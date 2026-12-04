#!/usr/bin/env python3
"""AegisCore Living Documentation System Tooling (Hardened, Continuous & Automated).

Provides deterministic repository scanning, AST symbol indexing, route & model discovery,
snapshot comparison (diff), reference verification, documentation status reporting,
coverage traceability, change-impact analysis, CI pull-request gating, and safe skill validation.

Usage:
    python3 scripts/living_doc.py scan [--root PATH] [--output PATH] [--full]
    python3 scripts/living_doc.py update [--root PATH] [--output PATH] [--full]
    python3 scripts/living_doc.py diff [--root PATH] [--snapshot PATH]
    python3 scripts/living_doc.py verify [--root PATH] [--docs-dir PATH] [--strict] [--json PATH]
    python3 scripts/living_doc.py status [--root PATH] [--snapshot PATH]
    python3 scripts/living_doc.py coverage [--root PATH] [--json PATH] [--markdown]
    python3 scripts/living_doc.py routes [--root PATH] [--diff-snapshot PATH] [--json PATH]
    python3 scripts/living_doc.py models [--root PATH] [--json PATH]
    python3 scripts/living_doc.py impact [FILES...] [--root PATH] [--json PATH]
    python3 scripts/living_doc.py check-pr [--root PATH] [--strict]
    python3 scripts/living_doc.py verify-skills [--root PATH] [--json PATH]
"""
from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import json
import os
import py_compile
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

# Analyzer Metadata
ANALYZER_NAME = "AegisCore Living Documentation Engine"
ANALYZER_VERSION = "1.1.0"
MANIFEST_SCHEMA_VERSION = "2.0.0"

# Excluded Directories from standard traversal
EXCLUDED_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".manifest"}

# Compound file extensions prioritized over simple suffix
COMPOUND_EXTENSIONS = (
    ".tar.gz", ".tar.bz2", ".tar.xz",
    ".test.jsx", ".test.js", ".test.tsx", ".test.ts",
    ".db-wal", ".db-shm", ".kismet-journal",
    ".before-url-fix", ".kate-swp",
)

# File Extension to Language Mapping
EXT_TO_LANG: Dict[str, str] = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript (React)",
    ".js": "JavaScript",
    ".jsx": "JavaScript (React)",
    ".json": "JSON Data",
    ".yaml": "YAML Data",
    ".yml": "YAML Data",
    ".md": "Markdown",
    ".txt": "Plain Text",
    ".sh": "Shell Script",
    ".bash": "Shell Script",
    ".sql": "SQL Script",
    ".html": "HTML",
    ".css": "CSS",
    ".bin": "Binary Data",
    ".db": "Database (SQLite/Binary)",
    ".sqlite3": "Database (SQLite)",
    ".pcap": "Packet Capture",
    ".gnmap": "Nmap Output",
    ".nmap": "Nmap Output",
    ".xml": "XML Data",
    ".Dockerfile": "Containerfile",
    ".dockerignore": "Config",
    ".gitignore": "Config",
    ".env": "Config / Secrets",
    ".ini": "Config",
    ".cfg": "Config",
    ".toml": "Config",
    ".csv": "CSV Data",
    ".log": "Log File",
}

# Critical Architecture Control Registry
CRITICAL_CONTROLS = {
    "USQ-1": {
        "title": "Subprocess Timeout & Process Group Termination",
        "primary_file": "backend/app/services/subprocess_runner.py",
        "known_tests": ["backend/tests/test_usq1_subprocess_cleanup.py", "backend/tests/test_usq1_remediation_regression.py"],
    },
    "USQ-2": {
        "title": "Unrestricted Configuration Production Guardrails",
        "primary_file": "backend/app/core/unrestricted.py",
        "known_tests": ["backend/tests/test_usq2_production_mode_regression.py", "backend/tests/test_usq2_skill_runner_isolation.py"],
    },
    "USQ-3": {
        "title": "Network Adapter Destination & Scope Enforcement",
        "primary_file": "backend/app/core/exec_gate.py",
        "known_tests": ["backend/tests/test_usq3_docker_failure.py", "backend/tests/test_p4a_network_state_policy.py"],
    },
    "USQ-4": {
        "title": "Chromium Sandbox Root Containment & Sidecar Isolation",
        "primary_file": "backend/app/services/browser_agent.py",
        "known_tests": ["backend/tests/test_usq4_chromium_sandbox.py", "backend/tests/test_usq4_containment_regression.py"],
    },
    "F-P5-01": {
        "title": "Cryptographic Provenance HMAC Signature Verification",
        "primary_file": "backend/app/nexus/validation.py",
        "known_tests": ["backend/tests/test_report_validity.py"],
    },
    "F-P5-02": {
        "title": "Provider Timeout Canonical Stop Reason Normalization",
        "primary_file": "backend/app/nexus/stop_reason.py",
        "known_tests": ["backend/tests/test_mission_report_redaction_and_timing_budget.py"],
    },
    "F-P6-01": {
        "title": "Observer Provider Test Mock Isolation",
        "primary_file": "backend/app/nexus/attack_chain.py",
        "known_tests": ["backend/tests/test_p13_attack_chain.py"],
    },
    "F-P6-02": {
        "title": "Attack Chain DAG In-Memory Pure Traversal & JSON Persistence",
        "primary_file": "backend/app/nexus/attack_chain.py",
        "known_tests": ["backend/tests/test_p13_attack_chain.py"],
    },
    "F-P6-03": {
        "title": "Chain Probe Action Scope Gate Preflight",
        "primary_file": "backend/app/nexus/attack_chain.py",
        "known_tests": ["backend/tests/test_p13_attack_chain.py"],
    },
    "F-P7-01": {
        "title": "Auxiliary FastAPI Kali Tool Router Authentication & Validation",
        "primary_file": "backend/app/api/",
        "known_tests": ["backend/tests/test_auxiliary_routers.py"],
    },
    "F-P7-02": {
        "title": "Frontend UI Event Streaming & Component Verification",
        "primary_file": "cyberai-frontend/src/",
        "known_tests": ["cyberai-frontend/src/__tests__/smokeAllTabs.test.jsx", "cyberai-frontend/src/__tests__/aiChat.test.jsx"],
    },
}

# Authoritative Release Acceptance Constants
ACCEPTANCE_REGISTRY_REL_PATH = "docs/RELEASE_ACCEPTANCE_REGISTRY.json"
EVIDENCE_DIR_REL_PATH = "docs/.manifest/evidence"
VALID_REQUIREMENT_STATUSES = {"NOT_ASSESSED", "OPEN", "PARTIALLY_VERIFIED", "VERIFIED", "ACCEPTED_LIMITATION", "BLOCKED"}
VALID_VERIFICATION_LEVELS = {"static", "unit", "integration", "deployment", "recovery"}
VALID_SEVERITY_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
REQUIRED_WAIVER_FIELDS = {"rationale", "impact", "mitigation", "approver", "review_condition"}


def find_repository_root(start_path: Optional[str] = None) -> Path:
    """Deterministically find repository root by locating .git or docs/.manifest directory."""
    if start_path:
        p = Path(start_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"Path does not exist: {start_path}")
        return p

    current = Path.cwd().resolve()
    for parent in [current] + list(current.parents):
        if (parent / ".git").exists() or (parent / "docs" / ".manifest").exists() or (parent / "backend").exists():
            return parent
    return current


def resolve_safe_path(root_dir: Path, target_path: Optional[str], default_rel: str) -> Path:
    """Resolve target path ensuring it resides within repository root, preventing path traversal."""
    if target_path:
        p = (root_dir / target_path).resolve()
    else:
        p = (root_dir / default_rel).resolve()
    try:
        p.relative_to(root_dir)
    except ValueError:
        raise ValueError(f"Path traversal detected: {p} is outside root {root_dir}")
    return p


def get_file_extension(filename: str) -> str:
    """Extract compound or single file extension deterministically."""
    lower_name = filename.lower()
    for compound in COMPOUND_EXTENSIONS:
        if lower_name.endswith(compound):
            return compound
    return Path(filename).suffix.lower()


def compute_file_fingerprint(file_path: Path, chunk_size: int = 65536) -> Tuple[str, bool, Optional[str]]:
    """Compute SHA-256 hash using streaming chunks to handle files of arbitrary size."""
    h = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(chunk_size):
                h.update(chunk)
        return h.hexdigest(), True, None
    except PermissionError as e:
        return "", False, f"PermissionDenied: {e}"
    except (FileNotFoundError, OSError) as e:
        return "", False, str(e)


def compute_component_fingerprint(comp_path: Path) -> str:
    """Compute deterministic SHA-256 fingerprint for a single file or directory tree."""
    if not comp_path.exists():
        return "MISSING"
    if comp_path.is_file():
        h, ok, _ = compute_file_fingerprint(comp_path)
        return h if ok else "ERROR"
    # Directory: hash sorted file relative paths and their contents
    h = hashlib.sha256()
    for child in sorted(comp_path.rglob("*")):
        if child.is_file() and not any(part in EXCLUDED_DIRS for part in child.parts) and child.name != "RELEASE_ACCEPTANCE_REGISTRY.json":
            rel = child.relative_to(comp_path).as_posix()
            h.update(rel.encode("utf-8"))
            child_hash, ok, _ = compute_file_fingerprint(child)
            if ok:
                h.update(child_hash.encode("utf-8"))
    return h.hexdigest()


def resolve_documentation_link(target: str, doc_path: Path, root_dir: Path) -> Tuple[bool, Path]:
    """Portably resolve a markdown link target to a filesystem path.

    Supports:
    - Relative paths: docs/foo.md, ../bar.py
    - Absolute file:// URLs: file:///home/.../backend/app/main.py
      When checked on another machine or clean checkout, matches suffix against root_dir.
    - Path anchors: #heading, file:///path#L10-L20
    """
    clean_target = target.strip().split("#")[0]
    if not clean_target:
        return True, doc_path

    if clean_target.startswith(("http://", "https://", "mailto:", "conversation://")):
        return True, Path()

    if clean_target.startswith("file://"):
        file_sys_path = unquote(urlparse(clean_target).path)
        p = Path(file_sys_path)
        if p.exists():
            return True, p

        # Portable clean checkout resolution:
        # Check if any path suffix exists relative to root_dir
        parts = p.parts
        for i in range(len(parts)):
            candidate_rel = Path(*parts[i:])
            candidate_abs = root_dir / candidate_rel
            if candidate_abs.exists():
                return True, candidate_abs

        return False, p

    # Standard relative or root-relative path
    path_clean = unquote(clean_target)
    if path_clean.startswith("/"):
        p_abs = Path(path_clean)
        if p_abs.exists():
            return True, p_abs
        for i in range(len(p_abs.parts)):
            candidate = root_dir / Path(*p_abs.parts[i:])
            if candidate.exists():
                return True, candidate
        p = root_dir / path_clean.lstrip("/")
        if p.exists():
            return True, p
        return False, p
    else:
        p = doc_path.parent / path_clean
        if p.exists():
            return True, p
        p_repo = root_dir / path_clean
        if p_repo.exists():
            return True, p_repo
        return False, p


def get_git_status(root_dir: Path) -> Dict[str, Any]:
    """Capture Git HEAD commit, branch, and working tree modification status."""
    git_dir = root_dir / ".git"
    if not git_dir.exists():
        return {
            "head_commit": "NON_GIT_WORKSPACE",
            "branch": "DETACHED_OR_EXTERNAL",
            "working_tree_clean": False,
            "modified_count": 0,
            "untracked_count": 0,
            "deleted_count": 0,
        }

    def _run_git(args: List[str]) -> str:
        try:
            res = subprocess.run(
                ["git"] + args,
                cwd=root_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
            )
            return res.stdout.strip()
        except Exception:
            return ""

    head = _run_git(["rev-parse", "HEAD"]) or "UNKNOWN_HEAD"
    branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"]) or "UNKNOWN_BRANCH"
    status_raw = _run_git(["status", "--porcelain"])

    mod_count = 0
    untracked_count = 0
    del_count = 0

    for line in status_raw.splitlines():
        if not line:
            continue
        status_code = line[:2]
        if "?" in status_code:
            untracked_count += 1
        elif "D" in status_code:
            del_count += 1
        else:
            mod_count += 1

    return {
        "head_commit": head,
        "branch": branch,
        "working_tree_clean": len(status_raw) == 0,
        "modified_count": mod_count,
        "untracked_count": untracked_count,
        "deleted_count": del_count,
    }


def get_git_changed_files(root_dir: Path) -> Optional[Set[str]]:
    """Get list of changed, untracked, and deleted files using NUL-delimited git status."""
    try:
        res = subprocess.run(
            ["git", "status", "--porcelain=v1", "-z", "-uall"],
            cwd=root_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        entries = res.stdout.split(b"\0")
        changed = set()
        for e in entries:
            if not e:
                continue
            decoded = e.decode("utf-8", errors="replace")
            if len(decoded) > 3:
                path_part = decoded[3:].strip()
                changed.add(path_part)
                if " -> " in path_part:
                    old_p, new_p = path_part.split(" -> ", 1)
                    changed.add(old_p.strip())
                    changed.add(new_p.strip())
        return changed
    except Exception:
        return None


def classify_file(rel_path: str) -> str:
    """Classify file into standard AegisCore architectural categories."""
    p = rel_path.replace("\\", "/")
    if p.startswith("docs/"):
        return "System Documentation (docs/)"
    if p.startswith("docs/agent/"):
        return "Agent Living Documentation (docs/agent/)"
    if p.startswith("backend/app/nexus/"):
        return "Backend Nexus (Autonomous ReAct Engine)"
    if p.startswith("backend/app/api/"):
        return "Backend API (FastAPI Routers)"
    if p.startswith("backend/app/core/"):
        return "Backend Core (Security / Gates / Config)"
    if p.startswith("backend/app/services/"):
        return "Backend Services (Execution / Providers / Kali)"
    if p.startswith("backend/app/db/"):
        return "Backend DB (Models / Migrations)"
    if p.startswith("backend/app/skills/"):
        if p.endswith(".py"):
            return "Skills Library (Python Playbooks)"
        return "Skills Library (Doc / Data / Rules)"
    if p.startswith("backend/tests/"):
        return "Backend Tests & Test Fixtures"
    if p.startswith("cyberai-frontend/src/"):
        return "Frontend Code (React/TS/JS)"
    if p.startswith("cyberai-frontend/"):
        return "Frontend Config / Manifests"
    if p.startswith("scripts/"):
        return "Maintenance Scripts (scripts/)"
    if p.startswith(".agents/"):
        return "Agent Skills (.agents/)"
    if p.startswith("reports/"):
        return "Historical Mission Reports (reports/)"
    if p.startswith("benchmark/") or p.startswith("benchmarks/"):
        return "Benchmark Harness"
    if "chroma" in p or p.endswith(".bin"):
        return "Vector DB Embeddings (ChromaDB .bin)"
    if p in ("Dockerfile", "docker-compose.yml", "requirements.txt", ".env.example"):
        return "Root Configuration & Environment"
    if p.endswith(".md"):
        return "Root Documentation (README, Arch)"
    if p.endswith((".sh", ".bash")):
        return "Root Shell Scripts / CLI"
    if p.endswith(".py"):
        return "Root Python Scripts"
    return "Other / Miscellaneous"


def extract_python_ast(file_path: Path, rel_path: str) -> Dict[str, Any]:
    """Parse Python file into structured AST metadata with classes, methods, functions, and nested scopes."""
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(content, filename=str(file_path))
    except Exception as exc:
        return {
            "rel_path": rel_path,
            "classes": [],
            "functions": [],
            "error": str(exc),
        }

    classes: List[Dict[str, Any]] = []
    top_functions: List[Dict[str, Any]] = []

    def _extract_decorators(decs: List[ast.expr]) -> List[str]:
        res = []
        for d in decs:
            try:
                res.append(ast.unparse(d))
            except Exception:
                res.append("unparse_error")
        return res

    def _extract_nested_funcs(parent_node: ast.AST, parent_qualname: str) -> List[Dict[str, Any]]:
        nested = []
        for item in getattr(parent_node, "body", []):
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{parent_qualname}.<locals>.{item.name}"
                nested.append({
                    "name": item.name,
                    "qualified_name": qname,
                    "line_start": item.lineno,
                    "line_end": getattr(item, "end_lineno", item.lineno),
                    "is_async": isinstance(item, ast.AsyncFunctionDef),
                    "decorators": _extract_decorators(item.decorator_list),
                    "nested_functions": _extract_nested_funcs(item, qname),
                })
        return nested

    def _extract_methods(class_node: ast.ClassDef, parent_name: str) -> List[Dict[str, Any]]:
        methods = []
        for item in class_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                methods.append({
                    "name": item.name,
                    "qualified_name": f"{parent_name}.{item.name}",
                    "line_start": item.lineno,
                    "line_end": getattr(item, "end_lineno", item.lineno),
                    "is_async": isinstance(item, ast.AsyncFunctionDef),
                    "decorators": _extract_decorators(item.decorator_list),
                    "nested_functions": _extract_nested_funcs(item, f"{parent_name}.{item.name}"),
                })
        return methods

    def _extract_class(node: ast.ClassDef, parent_qualname: str) -> Dict[str, Any]:
        qualname = f"{parent_qualname}.{node.name}" if parent_qualname else node.name
        bases = []
        for b in node.bases:
            try:
                bases.append(ast.unparse(b))
            except Exception:
                pass
        methods = _extract_methods(node, qualname)
        nested_classes = []
        for item in node.body:
            if isinstance(item, ast.ClassDef):
                nested_classes.append(_extract_class(item, qualname))

        return {
            "name": node.name,
            "qualified_name": qualname,
            "line_start": node.lineno,
            "line_end": getattr(node, "end_lineno", node.lineno),
            "bases": bases,
            "methods": methods,
            "nested_classes": nested_classes,
        }

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            classes.append(_extract_class(node, ""))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_functions.append({
                "name": node.name,
                "qualified_name": node.name,
                "line_start": node.lineno,
                "line_end": getattr(node, "end_lineno", node.lineno),
                "is_async": isinstance(node, ast.AsyncFunctionDef),
                "decorators": _extract_decorators(node.decorator_list),
                "nested_functions": _extract_nested_funcs(node, node.name),
            })

    return {
        "rel_path": rel_path,
        "classes": classes,
        "functions": top_functions,
    }


def extract_fastapi_routes(root_dir: Path) -> Dict[str, Any]:
    """Statically discover FastAPI routes, resolving APIRouter prefixes, mounts, auth, and models."""
    main_py = root_dir / "backend" / "app" / "main.py"
    api_dir = root_dir / "backend" / "app" / "api"

    mounts: Dict[Tuple[str, str], List[str]] = {}
    if main_py.exists():
        try:
            tree_main = ast.parse(main_py.read_text(encoding="utf-8", errors="ignore"))
            vars_map = {"API_PREFIX": "/api/v1"}
            for node in tree_main.body:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                            vars_map[target.id] = str(node.value.value)

            alias_to_mod = {}
            for node in tree_main.body:
                if isinstance(node, ast.ImportFrom) and node.module == "app.api":
                    for n in node.names:
                        alias = n.asname or n.name
                        alias_to_mod[alias] = n.name

            for node in ast.walk(tree_main):
                if isinstance(node, ast.Call):
                    func_str = ""
                    try:
                        func_str = ast.unparse(node.func)
                    except Exception:
                        pass
                    if func_str == "app.include_router":
                        arg_str = ast.unparse(node.args[0]) if node.args else ""
                        prefix = ""
                        for kw in node.keywords:
                            if kw.arg == "prefix":
                                if isinstance(kw.value, ast.Name) and kw.value.id in vars_map:
                                    prefix = vars_map[kw.value.id]
                                elif isinstance(kw.value, ast.Constant):
                                    prefix = str(kw.value.value)
                                else:
                                    prefix = ast.unparse(kw.value)
                        parts = arg_str.split(".")
                        mod_alias = parts[0]
                        actual_mod = alias_to_mod.get(mod_alias, mod_alias)
                        router_var = parts[1] if len(parts) > 1 else "router"
                        key = (actual_mod, router_var)
                        mounts[key] = mounts.get(key, []) + [prefix]
        except Exception:
            pass

    routes = []
    if api_dir.exists():
        for py_file in sorted(api_dir.glob("*.py")):
            if py_file.name == "__init__.py":
                continue
            mod_stem = py_file.stem
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(content, filename=str(py_file))

                router_prefixes: Dict[str, str] = {}
                router_auth_deps: Dict[str, List[str]] = {}

                for node in ast.walk(tree):
                    if isinstance(node, ast.Assign):
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                if isinstance(node.value, ast.Call) and "APIRouter" in ast.unparse(node.value.func):
                                    pref = ""
                                    deps = []
                                    for kw in node.value.keywords:
                                        if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                                            pref = str(kw.value.value)
                                        elif kw.arg == "dependencies":
                                            try:
                                                deps.append(ast.unparse(kw.value))
                                            except Exception:
                                                pass
                                    router_prefixes[t.id] = pref
                                    if deps:
                                        router_auth_deps[t.id] = deps

                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for dec in node.decorator_list:
                            dec_str = ast.unparse(dec)
                            for verb in ("get", "post", "put", "delete", "patch", "websocket"):
                                if f".{verb}(" in dec_str:
                                    r_var = dec_str.split(".")[0].replace("@", "")
                                    path_match = re.search(r'[\'"]([^\'"]+)[\'"]', dec_str)
                                    sub_path = path_match.group(1) if path_match else ""
                                    r_prefix = router_prefixes.get(r_var, "")

                                    main_mounts = mounts.get((mod_stem, r_var), [])
                                    canonical_endpoints = []
                                    if main_mounts:
                                        for m in main_mounts:
                                            full = ("/" + m.strip("/") + "/" + r_prefix.strip("/") + "/" + sub_path.strip("/")).replace("//", "/").rstrip("/")
                                            canonical_endpoints.append(full or "/")
                                    else:
                                        full = ("/" + r_prefix.strip("/") + "/" + sub_path.strip("/")).replace("//", "/").rstrip("/")
                                        canonical_endpoints.append(full or "/")

                                    handler_auth_signals = []
                                    request_models = []
                                    for a in node.args.args:
                                        if a.annotation:
                                            ann_str = ast.unparse(a.annotation)
                                            if any(m in ann_str for m in ("User", "Token", "Auth")):
                                                handler_auth_signals.append(f"{a.arg}: {ann_str}")
                                            elif ann_str not in ("Request", "Response", "Session", "BackgroundTasks", "Depends"):
                                                request_models.append(f"{a.arg}: {ann_str}")

                                    for default in node.args.defaults:
                                        def_str = ast.unparse(default)
                                        if any(k in def_str for k in ("Depends(", "Security(")):
                                            handler_auth_signals.append(def_str)

                                    resp_model = ""
                                    if isinstance(dec, ast.Call):
                                        for kw in dec.keywords:
                                            if kw.arg == "response_model":
                                                resp_model = ast.unparse(kw.value)

                                    router_level_deps = router_auth_deps.get(r_var, [])

                                    routes.append({
                                        "file": py_file.name,
                                        "module": f"app.api.{mod_stem}",
                                        "handler": node.name,
                                        "method": verb.upper(),
                                        "local_path": sub_path,
                                        "router_prefix": r_prefix,
                                        "canonical_endpoints": canonical_endpoints,
                                        "is_async": isinstance(node, ast.AsyncFunctionDef),
                                        "line_start": node.lineno,
                                        "line_end": getattr(node, "end_lineno", node.lineno),
                                        "is_mounted": len(main_mounts) > 0,
                                        "router_auth_dependencies": router_level_deps,
                                        "handler_auth_signals": handler_auth_signals,
                                        "has_authentication_gate": len(router_level_deps) > 0 or len(handler_auth_signals) > 0,
                                        "request_models": request_models,
                                        "response_model": resp_model,
                                    })
            except Exception:
                pass

    return {
        "total_routes": len(routes),
        "routes": routes,
        "statically_discovered": routes,
    }


def extract_database_models(root_dir: Path) -> List[Dict[str, Any]]:
    """Extract SQLAlchemy database models, table names, columns, and migration cross-references."""
    models_file = root_dir / "backend" / "app" / "db" / "models.py"
    if not models_file.exists():
        return []

    mig_dir = root_dir / "backend" / "migrations" / "versions"
    known_migrations = []
    if mig_dir.exists():
        known_migrations = [m.stem for m in sorted(mig_dir.glob("*.py")) if m.name != "__init__.py"]

    models = []
    try:
        content = models_file.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(content, filename=str(models_file))

        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                table_name = None
                columns = []
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        for t in item.targets:
                            if isinstance(t, ast.Name):
                                if t.id == "__tablename__" and isinstance(item.value, ast.Constant):
                                    table_name = str(item.value.value)
                                elif isinstance(item.value, ast.Call) and "Column" in ast.unparse(item.value.func):
                                    col_type = ast.unparse(item.value.args[0]) if item.value.args else "Unknown"
                                    columns.append({"name": t.id, "type": col_type})

                if table_name or columns:
                    models.append({
                        "class_name": node.name,
                        "table_name": table_name or node.name.lower(),
                        "columns": columns,
                        "line_start": node.lineno,
                        "known_migrations": known_migrations,
                    })
    except Exception:
        pass
    return models


def extract_frontend_architecture(root_dir: Path) -> Dict[str, Any]:
    """Scan React frontend architecture for components, tabs, and routes."""
    comp_dir = root_dir / "cyberai-frontend" / "src" / "components"
    components = []
    if comp_dir.exists():
        for comp in sorted(comp_dir.rglob("*.tsx")) + sorted(comp_dir.rglob("*.jsx")):
            if "node_modules" in comp.parts or "__tests__" in comp.parts:
                continue
            components.append({
                "name": comp.stem,
                "rel_path": comp.relative_to(root_dir).as_posix(),
                "extension": comp.suffix,
            })

    active_tabs = []
    app_tsx = root_dir / "cyberai-frontend" / "src" / "App.tsx"
    if app_tsx.exists():
        try:
            app_content = app_tsx.read_text(encoding="utf-8", errors="ignore")
            for match in re.finditer(r"case\s+['\"]([^'\"]+)['\"]\s*:", app_content):
                active_tabs.append({"tab": match.group(1)})
        except Exception:
            pass

    return {
        "total_components": len(components),
        "components": components,
        "active_tabs": active_tabs,
    }


def extract_test_catalog(root_dir: Path) -> Dict[str, Any]:
    """Statically discover test suites, classes, fixtures, imports, and async tests."""
    test_dir = root_dir / "backend" / "tests"
    suites = []
    total_test_funcs = 0
    total_test_classes = 0
    total_fixtures = 0
    total_async = 0

    if test_dir.exists():
        for f in sorted(test_dir.glob("*.py")):
            if not (f.name.startswith("test_") or f.name.endswith("_test.py")):
                continue
            tests = []
            classes = []
            fixtures = []
            imported_modules: List[str] = []
            control_mentions: Set[str] = set()

            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(content, filename=str(f))

                for node in tree.body:
                    if isinstance(node, ast.Import):
                        for n in node.names:
                            imported_modules.append(n.name)
                    elif isinstance(node, ast.ImportFrom):
                        if node.module:
                            imported_modules.append(node.module)

                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        dec_strs = [ast.unparse(d) for d in node.decorator_list]
                        is_fix = any("fixture" in d for d in dec_strs)
                        if is_fix:
                            fixtures.append(node.name)
                            total_fixtures += 1
                        elif node.name.startswith("test_"):
                            is_a = isinstance(node, ast.AsyncFunctionDef)
                            if is_a:
                                total_async += 1
                            tests.append({
                                "name": node.name,
                                "qualified_name": node.name,
                                "line": node.lineno,
                                "is_async": is_a,
                            })
                            total_test_funcs += 1
                    elif isinstance(node, ast.ClassDef):
                        total_test_classes += 1
                        class_methods = []
                        for item in node.body:
                            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                                if item.name.startswith("test_"):
                                    is_a = isinstance(item, ast.AsyncFunctionDef)
                                    if is_a:
                                        total_async += 1
                                    class_methods.append({
                                        "name": item.name,
                                        "qualified_name": f"{node.name}.{item.name}",
                                        "line": item.lineno,
                                        "is_async": is_a,
                                    })
                                    total_test_funcs += 1
                        classes.append({
                            "name": node.name,
                            "methods": class_methods,
                        })

                for ctrl_id in CRITICAL_CONTROLS:
                    if ctrl_id in content:
                        control_mentions.add(ctrl_id)

                suites.append({
                    "file": f.name,
                    "rel_path": f.relative_to(root_dir).as_posix(),
                    "total_tests": len(tests) + sum(len(c["methods"]) for c in classes),
                    "classes": classes,
                    "standalone_tests": tests,
                    "fixtures": fixtures,
                    "imported_modules": sorted(list(set(imported_modules))),
                    "control_mentions": sorted(list(control_mentions)),
                })
            except Exception:
                pass

    return {
        "total_test_files": len(suites),
        "total_tests": total_test_funcs,
        "total_test_classes": total_test_classes,
        "total_fixtures": total_fixtures,
        "total_async_tests": total_async,
        "test_suites": suites,
    }


def build_repository_snapshot(
    root_dir: Path,
    incremental: bool = False,
    base_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build complete, deterministic repository snapshot with support for fast incremental updates."""
    start_time = time.time()
    git_info = get_git_status(root_dir)

    prev_files_map: Dict[str, Dict[str, Any]] = {}
    changed_candidates: Optional[Set[str]] = None

    if incremental and base_snapshot:
        if base_snapshot.get("manifest_schema_version") == MANIFEST_SCHEMA_VERSION:
            prev_files_map = {f["rel_path"]: f for f in base_snapshot.get("files", [])}
            changed_candidates = get_git_changed_files(root_dir)

    all_files_records = []
    py_files_to_parse = []
    scan_errors = []
    lang_stats: Dict[str, Dict[str, int]] = {}
    cat_stats: Dict[str, Dict[str, int]] = {}

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted([d for d in dirnames if d not in EXCLUDED_DIRS])
        for filename in sorted(filenames):
            fp = Path(dirpath) / filename
            try:
                rel = fp.relative_to(root_dir).as_posix()
            except ValueError:
                rel = str(fp)

            size = fp.stat().st_size
            ext = get_file_extension(filename)

            if not ext and fp.name in ("cyberai", "install.sh", "start.sh"):
                lang = "Shell / CLI"
            else:
                lang = EXT_TO_LANG.get(ext, f"Other ({ext})" if ext else "No Extension")

            category = classify_file(rel)

            reused = False
            if changed_candidates is not None and rel in prev_files_map:
                if rel not in changed_candidates:
                    prev_rec = prev_files_map[rel]
                    if prev_rec.get("size_bytes") == size:
                        record = dict(prev_rec)
                        all_files_records.append(record)
                        lines = record.get("line_count", 0)

                        if lang not in lang_stats:
                            lang_stats[lang] = {"count": 0, "lines": 0, "bytes": 0}
                        lang_stats[lang]["count"] += 1
                        lang_stats[lang]["lines"] += lines
                        lang_stats[lang]["bytes"] += size

                        if category not in cat_stats:
                            cat_stats[category] = {"count": 0, "lines": 0, "bytes": 0}
                        cat_stats[category]["count"] += 1
                        cat_stats[category]["lines"] += lines
                        cat_stats[category]["bytes"] += size

                        if ext == ".py":
                            py_files_to_parse.append((fp, rel, prev_rec))
                        reused = True

            if not reused:
                sha256_hash, is_readable, err_msg = compute_file_fingerprint(fp)
                if not is_readable:
                    scan_errors.append({
                        "path": rel,
                        "error_type": "ReadError",
                        "message": err_msg or "Unknown read failure",
                    })

                lines = 0
                is_binary = ext in (
                    ".bin", ".kismet", ".db", ".sqlite3", ".tar.gz", ".zip", ".pyc", ".png", ".ico", ".pdf", ".elf"
                )
                if is_readable and not is_binary:
                    try:
                        with open(fp, "rb") as bf:
                            lines = sum(1 for _ in bf)
                    except Exception as exc:
                        is_binary = True
                        scan_errors.append({
                            "path": rel,
                            "error_type": "BinaryFallback",
                            "message": str(exc),
                        })

                record = {
                    "rel_path": rel,
                    "category": category,
                    "language": lang,
                    "size_bytes": size,
                    "line_count": lines,
                    "is_binary": is_binary,
                    "sha256": sha256_hash,
                }
                all_files_records.append(record)

                if lang not in lang_stats:
                    lang_stats[lang] = {"count": 0, "lines": 0, "bytes": 0}
                lang_stats[lang]["count"] += 1
                lang_stats[lang]["lines"] += lines
                lang_stats[lang]["bytes"] += size

                if category not in cat_stats:
                    cat_stats[category] = {"count": 0, "lines": 0, "bytes": 0}
                cat_stats[category]["count"] += 1
                cat_stats[category]["lines"] += lines
                cat_stats[category]["bytes"] += size

                if ext == ".py":
                    py_files_to_parse.append((fp, rel, None))

    ast_catalog = []
    total_classes = 0
    total_funcs = 0
    total_methods = 0

    for item in py_files_to_parse:
        fp, rel, cached_rec = item
        info = extract_python_ast(fp, rel)
        if "error" in info:
            scan_errors.append({
                "path": rel,
                "error_type": "ASTParseError",
                "message": info["error"],
            })
        ast_catalog.append(info)
        total_classes += len(info["classes"])
        total_funcs += len(info["functions"])
        for c in info["classes"]:
            total_methods += len(c["methods"])

    routes_changed = (
        changed_candidates is None
        or any("backend/app/api" in c or "backend/app/main.py" in c for c in changed_candidates)
    )
    models_changed = (
        changed_candidates is None
        or any("backend/app/db" in c for c in changed_candidates)
    )
    frontend_changed = (
        changed_candidates is None
        or any("cyberai-frontend" in c for c in changed_candidates)
    )
    tests_changed = (
        changed_candidates is None
        or any("backend/tests" in c for c in changed_candidates)
    )

    if base_snapshot and not routes_changed:
        routes = base_snapshot.get("routes", {"total_routes": 0, "routes": []})
    else:
        routes = extract_fastapi_routes(root_dir)

    if base_snapshot and not models_changed:
        models = base_snapshot.get("database_models", [])
    else:
        models = extract_database_models(root_dir)

    if base_snapshot and not frontend_changed:
        frontend_arch = base_snapshot.get("frontend_architecture", {"total_components": 0, "components": []})
    else:
        frontend_arch = extract_frontend_architecture(root_dir)

    if base_snapshot and not tests_changed:
        test_catalog = base_snapshot.get("test_catalog", {"total_test_files": 0, "total_tests": 0})
    else:
        test_catalog = extract_test_catalog(root_dir)

    elapsed = round(time.time() - start_time, 2)
    all_files_records.sort(key=lambda r: r["rel_path"])

    return {
        "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
        "analyzer_name": ANALYZER_NAME,
        "analyzer_version": ANALYZER_VERSION,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "repository_root": str(root_dir),
        "git_provenance": git_info,
        "scan_exclusions": sorted(list(EXCLUDED_DIRS)),
        "semantic_understanding_notice": (
            "NOTICE: Structural indexing, file cataloging, and AST extraction provide architectural "
            "navigation and static inventory. They do not constitute semantic understanding, complete "
            "call-graph verification, or proof of runtime application security."
        ),
        "summary": {
            "total_files": len(all_files_records),
            "total_lines": sum(r["line_count"] for r in all_files_records),
            "total_bytes": sum(r["size_bytes"] for r in all_files_records),
            "python_modules_parsed": len(ast_catalog),
            "classes_discovered": total_classes,
            "functions_discovered": total_funcs,
            "methods_discovered": total_methods,
            "total_callables": total_funcs + total_methods,
            "routes_discovered": routes["total_routes"],
            "database_models": len(models),
            "frontend_components": frontend_arch["total_components"],
            "test_suites": test_catalog["total_test_files"],
            "total_tests": test_catalog["total_tests"],
            "scan_errors_count": len(scan_errors),
        },
        "scan_errors": scan_errors,
        "language_breakdown": dict(sorted(lang_stats.items())),
        "category_breakdown": dict(sorted(cat_stats.items())),
        "routes": routes,
        "database_models": models,
        "frontend_architecture": frontend_arch,
        "test_catalog": test_catalog,
        "files": all_files_records,
    }


def atomic_save_snapshot(snapshot: Dict[str, Any], out_file: Path) -> None:
    """Save snapshot atomically using temporary file to prevent partial write corruption."""
    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_file = out_file.with_name(f"{out_file.name}.tmp.{os.getpid()}")
    try:
        with open(tmp_file, "w", encoding="utf-8") as f:
            json.dump(snapshot, f, indent=2)
        tmp_file.replace(out_file)
    except Exception:
        if tmp_file.exists():
            tmp_file.unlink()
        raise


def cmd_scan(args: argparse.Namespace) -> None:
    """Execute scan and save snapshot (full or incremental)."""
    root_dir = find_repository_root(args.root)
    out_file = resolve_safe_path(root_dir, args.output, "docs/.manifest/repository_snapshot.json")

    base_snapshot = None
    use_incremental = getattr(args, "incremental", False) and not getattr(args, "full", False)
    if use_incremental and out_file.exists():
        try:
            with open(out_file, "r", encoding="utf-8") as f:
                base_snapshot = json.load(f)
        except Exception:
            base_snapshot = None

    mode_label = "incremental" if (use_incremental and base_snapshot) else "full"
    print(f"[*] Starting {mode_label} repository scan at: {root_dir}")
    snapshot = build_repository_snapshot(root_dir, incremental=use_incremental, base_snapshot=base_snapshot)

    atomic_save_snapshot(snapshot, out_file)

    print(f"[+] Snapshot saved to: {out_file}")
    print(f"    Mode: {mode_label.upper()}")
    print(f"    Elapsed: {snapshot['elapsed_seconds']}s")
    print(f"    Total files: {snapshot['summary']['total_files']}")
    print(f"    Total lines: {snapshot['summary']['total_lines']:,}")
    print(f"    Python callables: {snapshot['summary']['total_callables']}")
    print(f"    FastAPI routes: {snapshot['summary']['routes_discovered']}")
    print(f"    Database models: {snapshot['summary']['database_models']}")
    print(f"    Tests discovered: {snapshot['summary']['total_tests']} across {snapshot['summary']['test_suites']} suites")
    print(f"    Scan errors: {snapshot['summary']['scan_errors_count']}")


def cmd_diff(args: argparse.Namespace) -> None:
    """Compare current repository against saved snapshot with rename and metadata detection."""
    root_dir = find_repository_root(args.root)
    snap_file = resolve_safe_path(root_dir, args.snapshot, "docs/.manifest/repository_snapshot.json")

    if not snap_file.exists():
        print(f"[!] No snapshot found at {snap_file}. Run 'scan' first.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Loading snapshot: {snap_file}")
    with open(snap_file, "r", encoding="utf-8") as f:
        old_snap = json.load(f)

    old_files_map = {f["rel_path"]: f for f in old_snap.get("files", [])}

    print(f"[*] Scanning current working tree...")
    current_snap = build_repository_snapshot(root_dir)
    cur_files_map = {f["rel_path"]: f for f in current_snap.get("files", [])}

    added_raw = set(cur_files_map.keys()) - set(old_files_map.keys())
    deleted_raw = set(old_files_map.keys()) - set(cur_files_map.keys())
    common = set(cur_files_map.keys()) & set(old_files_map.keys())

    renamed = []
    truly_added = set(added_raw)
    truly_deleted = set(deleted_raw)

    deleted_hashes = {old_files_map[p]["sha256"]: p for p in deleted_raw if old_files_map[p].get("sha256")}
    for add_p in sorted(added_raw):
        add_hash = cur_files_map[add_p].get("sha256")
        if add_hash and add_hash in deleted_hashes:
            old_p = deleted_hashes[add_hash]
            renamed.append((old_p, add_p))
            truly_added.discard(add_p)
            truly_deleted.discard(old_p)

    content_modified = []
    metadata_modified = []

    for p in sorted(common):
        old_f = old_files_map[p]
        cur_f = cur_files_map[p]

        if old_f.get("sha256") != cur_f.get("sha256"):
            content_modified.append(p)
        elif old_f.get("size_bytes") != cur_f.get("size_bytes") or old_f.get("line_count") != cur_f.get("line_count"):
            metadata_modified.append(p)

    print("\n" + "=" * 60)
    print("SNAPSHOT DIFFERENCE REPORT")
    print("=" * 60)
    print(f"Base Snapshot Timestamp: {old_snap.get('timestamp')}")
    print(f"Current Timestamp:       {current_snap.get('timestamp')}")
    print(f"Files Added:             {len(truly_added)}")
    print(f"Files Deleted:           {len(truly_deleted)}")
    print(f"Files Renamed:           {len(renamed)}")
    print(f"Content Modified:        {len(content_modified)}")
    print(f"Metadata Only Modified:  {len(metadata_modified)}")

    if truly_added:
        print("\nAdded Files (sample 10):")
        for p in sorted(truly_added)[:10]:
            print(f"  + {p}")
    if truly_deleted:
        print("\nDeleted Files (sample 10):")
        for p in sorted(truly_deleted)[:10]:
            print(f"  - {p}")
    if renamed:
        print("\nRenamed Files:")
        for old_p, new_p in renamed:
            print(f"  -> {old_p} => {new_p}")
    if content_modified:
        print("\nContent Modified Files (sample 10):")
        for p in content_modified[:10]:
            print(f"  * {p}")


def cmd_verify(args: argparse.Namespace) -> None:
    """Verify documentation links, source references, line references, and symbol accuracy."""
    root_dir = find_repository_root(args.root)
    docs_dir = resolve_safe_path(root_dir, args.docs_dir, "docs")
    snap_file = resolve_safe_path(root_dir, None, "docs/.manifest/repository_snapshot.json")

    snapshot_files: Dict[str, str] = {}
    if snap_file.exists():
        try:
            with open(snap_file, "r", encoding="utf-8") as f:
                snap = json.load(f)
                snapshot_files = {f["rel_path"]: f.get("sha256", "") for f in snap.get("files", [])}
        except Exception:
            pass

    print(f"[*] Verifying documentation references in: {docs_dir}")
    doc_files = list(docs_dir.rglob("*.md")) + list(root_dir.glob("*.md"))
    print(f"[*] Inspecting {len(doc_files)} markdown documents recursively...")

    link_pattern = re.compile(r"\[([^\]]+)\]\(((?:[^()]+|\([^()]*\))*)\)")
    backtick_pattern = re.compile(r"`([^`]+)`")

    valid_local_links = 0
    broken_links = []
    valid_source_refs = 0
    valid_line_refs = 0
    line_drift_warnings = []
    pattern_refs = []
    broken_source_refs = []
    stale_source_refs = []
    historical_refs = []

    code_noise = {
        "true", "false", "null", "none", "string", "int", "float", "dict", "list",
        "npm run dev", "pytest", "python run.py", "git status", "alembic upgrade head",
        "docker compose", "pip install", "bash", "sh", "admin", "analyst",
    }

    file_line_cache: Dict[str, int] = {}

    for doc in doc_files:
        content = doc.read_text(encoding="utf-8", errors="ignore")

        for label, target in link_pattern.findall(content):
            ok, target_path = resolve_documentation_link(target.strip(), doc, root_dir)
            if ok:
                valid_local_links += 1
            else:
                broken_links.append({
                    "doc": doc.relative_to(root_dir).as_posix(),
                    "link_target": target,
                    "resolved_path": str(target_path),
                })

        for candidate in backtick_pattern.findall(content):
            cand_clean = candidate.strip()
            if not cand_clean or cand_clean.lower() in code_noise or "\n" in cand_clean:
                continue
            if cand_clean.startswith(("http://", "https://", "/", "--", "-")):
                continue

            if any(char in cand_clean for char in ("*", "?", "[", "]")):
                pattern_refs.append({
                    "doc": doc.relative_to(root_dir).as_posix(),
                    "pattern": cand_clean,
                })
                continue

            line_start = None
            line_end = None
            fpath = cand_clean
            if "#L" in cand_clean:
                parts = cand_clean.split("#L")
                fpath = parts[0]
                line_part = parts[1]
                if "-" in line_part:
                    try:
                        line_start, line_end = map(int, line_part.replace("L", "").split("-"))
                    except ValueError:
                        pass
                else:
                    try:
                        line_start = int(line_part)
                    except ValueError:
                        pass
            elif ":" in cand_clean and not cand_clean.startswith("http"):
                parts = cand_clean.split(":")
                if len(parts) == 2 and parts[1].isdigit():
                    fpath = parts[0]
                    line_start = int(parts[1])

            if fpath.startswith(("backend/", "scripts/", "cyberai-frontend/")) or fpath.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".yaml", ".sh")):
                target_file = root_dir / fpath
                if target_file.exists() and (target_file.is_file() or target_file.is_dir()):
                    valid_source_refs += 1
                    if target_file.is_file() and line_start is not None:
                        if fpath not in file_line_cache:
                            try:
                                with open(target_file, "rb") as count_f:
                                    file_line_cache[fpath] = sum(1 for _ in count_f)
                            except Exception:
                                file_line_cache[fpath] = 0

                        max_lines = file_line_cache[fpath]
                        if line_start > max_lines or (line_end and line_end > max_lines):
                            line_drift_warnings.append({
                                "doc": doc.relative_to(root_dir).as_posix(),
                                "file": fpath,
                                "referenced_line": line_start,
                                "file_max_lines": max_lines,
                            })
                        else:
                            valid_line_refs += 1

                    if snapshot_files and fpath in snapshot_files:
                        curr_hash, _, _ = compute_file_fingerprint(target_file)
                        if curr_hash != snapshot_files[fpath]:
                            stale_source_refs.append({
                                "doc": doc.relative_to(root_dir).as_posix(),
                                "source": fpath,
                                "status": "ModifiedOnDiskSinceSnapshot",
                            })
                else:
                    is_historical = (
                        "DEPRECATED" in cand_clean
                        or "opencode_agent.py" in cand_clean
                        or "REMEDIATION" in doc.name
                        or "P1_" in doc.name
                        or "P2_" in doc.name
                        or "V51_" in doc.name
                        or "SKILLS_INVENTORY" in doc.name
                    )
                    if is_historical:
                        historical_refs.append({
                            "doc": doc.relative_to(root_dir).as_posix(),
                            "reference": cand_clean,
                        })
                    else:
                        broken_source_refs.append({
                            "doc": doc.relative_to(root_dir).as_posix(),
                            "reference": cand_clean,
                        })

    print("\n" + "=" * 60)
    print("DOCUMENTATION REFERENCE VERIFICATION REPORT")
    print("=" * 60)
    print(f"Documents Inspected:              {len(doc_files)}")
    print(f"Valid Local Markdown Links:       {valid_local_links}")
    print(f"Broken Local Markdown Links:      {len(broken_links)}")
    print(f"Valid Source File References:     {valid_source_refs}")
    print(f"  - with Verified Line Numbers:   {valid_line_refs}")
    print(f"Line Number Drift Warnings:       {len(line_drift_warnings)}")
    print(f"Pattern / Glob References:        {len(pattern_refs)}")
    print(f"Broken Active Source References:  {len(broken_source_refs)}")
    print(f"Historical / Stale Discrepancies: {len(historical_refs)}")
    print(f"Modified Files Since Snapshot:    {len(stale_source_refs)}")

    if broken_links:
        print("\n[!] Broken Local Links:")
        for bl in broken_links[:10]:
            print(f"  In {bl['doc']}: {bl['link_target']}")

    if broken_source_refs:
        print("\n[!] Broken Active Source File References:")
        for br in broken_source_refs[:10]:
            print(f"  In {br['doc']}: `{br['reference']}`")

    if historical_refs:
        print("\n[*] Historical / Remediation References (Preserved Context):")
        for hr in historical_refs[:10]:
            print(f"  In {hr['doc']}: `{hr['reference']}`")

    if args.json:
        report_data = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "documents_inspected": len(doc_files),
            "valid_local_links": valid_local_links,
            "broken_links": broken_links,
            "valid_source_refs": valid_source_refs,
            "broken_source_refs": broken_source_refs,
            "line_drift_warnings": line_drift_warnings,
            "historical_references": historical_refs,
        }
        with open(args.json, "w", encoding="utf-8") as jf:
            json.dump(report_data, jf, indent=2)
        print(f"\n[+] Detailed verification report saved to: {args.json}")

    hard_failures = len(broken_links) + len(broken_source_refs)
    if args.strict and hard_failures > 0:
        print(f"\n[!] Verification FAILED ({hard_failures} hard failures detected).")
        sys.exit(1)
    else:
        print("\n[+] Verification PASSED.")


def cmd_status(args: argparse.Namespace) -> None:
    """Display real-time documentation and codebase health status."""
    root_dir = find_repository_root(args.root)
    snap_file = resolve_safe_path(root_dir, args.snapshot, "docs/.manifest/repository_snapshot.json")

    print("=" * 70)
    print("AEGISCORE LIVING DOCUMENTATION & CODEBASE HEALTH STATUS")
    print("=" * 70)

    git_info = get_git_status(root_dir)
    print(f"Repository Root:   {root_dir}")
    print(f"Git HEAD Commit:   {git_info['head_commit']}")
    print(f"Active Branch:     {git_info['branch']}")
    print(f"Working Tree:      {'CLEAN' if git_info['working_tree_clean'] else 'DIRTY'}")
    print(f"Status Breakdown:  {git_info['deleted_count']} deleted, {git_info['modified_count']} modified, {git_info['untracked_count']} untracked")

    if snap_file.exists():
        with open(snap_file, "r", encoding="utf-8") as f:
            snap = json.load(f)
        sumry = snap.get("summary", {})
        print("\nLast Indexed Snapshot:")
        print(f"  Snapshot Date:   {snap.get('timestamp')}")
        print(f"  Total Files:     {sumry.get('total_files')}")
        print(f"  Total Lines:     {sumry.get('total_lines'):,}")
        print(f"  Python Modules:  {sumry.get('python_modules_parsed')}")
        print(f"  Callables:       {sumry.get('total_callables')} ({sumry.get('functions_discovered')} funcs, {sumry.get('methods_discovered')} methods in {sumry.get('classes_discovered')} classes)")
        print(f"  FastAPI Routes:  {sumry.get('routes_discovered')}")
        print(f"  Database Models: {sumry.get('database_models')}")
        print(f"  React Comps:     {sumry.get('frontend_components')}")
        print(f"  Backend Tests:   {sumry.get('total_tests')} across {sumry.get('test_suites')} test files")
        print(f"  Scan Errors:     {sumry.get('scan_errors_count')}")
    else:
        print("\n[!] No snapshot index found at docs/.manifest/repository_snapshot.json. Run 'scan' first.")


def cmd_coverage(args: argparse.Namespace) -> None:
    """Generate deterministic test coverage mapping connecting critical symbols and controls to test suites."""
    root_dir = find_repository_root(args.root)
    test_catalog = extract_test_catalog(root_dir)

    print("=" * 70)
    print("AEGISCORE ARCHITECTURAL CONTROL & TEST COVERAGE TRACEABILITY")
    print("=" * 70)

    suites = test_catalog.get("test_suites", [])
    control_coverage = {}

    for ctrl_id, ctrl_info in sorted(CRITICAL_CONTROLS.items()):
        verified_suites = []
        inferred_suites = []

        for known in ctrl_info["known_tests"]:
            p = root_dir / known
            if p.exists():
                verified_suites.append(p.name)

        for s in suites:
            if ctrl_id in s["control_mentions"] and s["file"] not in verified_suites:
                inferred_suites.append(s["file"])

        control_coverage[ctrl_id] = {
            "title": ctrl_info["title"],
            "primary_file": ctrl_info["primary_file"],
            "verified_suites": verified_suites,
            "inferred_suites": inferred_suites,
            "coverage_level": "TEST_VERIFIED" if verified_suites else ("INFERRED_ONLY" if inferred_suites else "UNMAPPED"),
        }

    print(f"{'Control ID':<10} | {'Title':<45} | {'Coverage Level':<15} | {'Covering Test Suites'}")
    print("-" * 100)
    for cid, data in sorted(control_coverage.items()):
        suites_str = ", ".join(data["verified_suites"] + data["inferred_suites"]) or "NONE"
        print(f"{cid:<10} | {data['title'][:45]:<45} | {data['coverage_level']:<15} | {suites_str}")

    verified_count = sum(1 for d in control_coverage.values() if d["coverage_level"] == "TEST_VERIFIED")
    print("-" * 100)
    print(f"Total Controls Tracked: {len(control_coverage)}")
    print(f"Directly Test-Verified: {verified_count} ({(verified_count/len(control_coverage))*100:.1f}%)")
    print(f"Total Test Suites Scanned: {test_catalog['total_test_files']} ({test_catalog['total_tests']} tests)")

    if args.json:
        out_p = resolve_safe_path(root_dir, args.json, "docs/.manifest/coverage_traceability.json")
        with open(out_p, "w", encoding="utf-8") as jf:
            json.dump({
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "summary": {
                    "total_controls": len(control_coverage),
                    "verified_controls": verified_count,
                    "total_tests": test_catalog["total_tests"],
                    "total_test_suites": test_catalog["total_test_files"],
                },
                "controls": control_coverage,
            }, jf, indent=2)
        print(f"\n[+] Coverage traceability data saved to: {out_p}")


def cmd_routes(args: argparse.Namespace) -> None:
    """Print FastAPI route inventory and detect changes against snapshot."""
    root_dir = find_repository_root(args.root)
    routes_data = extract_fastapi_routes(root_dir)
    routes = routes_data.get("routes", [])

    print("=" * 70)
    print(f"AEGISCORE FASTAPI ROUTE INVENTORY ({len(routes)} Discovered Routes)")
    print("=" * 70)

    auth_count = sum(1 for r in routes if r.get("has_authentication_gate"))
    print(f"Protected Endpoints (with auth gate): {auth_count} / {len(routes)} ({(auth_count/len(routes))*100:.1f}%)")
    print(f"Public / Unauthenticated Endpoints:  {len(routes) - auth_count} / {len(routes)}")

    if args.diff_snapshot:
        snap_path = resolve_safe_path(root_dir, args.diff_snapshot, "docs/.manifest/repository_snapshot.json")
        if snap_path.exists():
            with open(snap_path, "r", encoding="utf-8") as sf:
                old_snap = json.load(sf)
            old_routes = old_snap.get("routes", {}).get("routes", [])
            old_set = {(r["method"], r.get("canonical_endpoints", [""])[0]) for r in old_routes if r.get("canonical_endpoints")}
            new_set = {(r["method"], r.get("canonical_endpoints", [""])[0]) for r in routes if r.get("canonical_endpoints")}

            added = new_set - old_set
            removed = old_set - new_set
            print(f"\nRoute Differences vs Snapshot:")
            print(f"  + Added:   {len(added)}")
            print(f"  - Removed: {len(removed)}")
            for m, p in sorted(added)[:10]:
                print(f"    + {m} {p}")
            for m, p in sorted(removed)[:10]:
                print(f"    - {m} {p}")

    if args.json:
        out_p = resolve_safe_path(root_dir, args.json, "docs/.manifest/routes_inventory.json")
        with open(out_p, "w", encoding="utf-8") as jf:
            json.dump(routes_data, jf, indent=2)
        print(f"\n[+] Route inventory saved to: {out_p}")


def cmd_models(args: argparse.Namespace) -> None:
    """Print database models and schema inventory."""
    root_dir = find_repository_root(args.root)
    models = extract_database_models(root_dir)

    print("=" * 70)
    print(f"AEGISCORE DATABASE MODEL INVENTORY ({len(models)} Discovered Models)")
    print("=" * 70)
    for m in models:
        cols_str = ", ".join(c["name"] for c in m["columns"][:6])
        if len(m["columns"]) > 6:
            cols_str += f" (+{len(m['columns']) - 6} more)"
        print(f"  * {m['class_name']:<20} [Table: {m['table_name']:<18}] -> Columns: {cols_str}")

    if args.json:
        out_p = resolve_safe_path(root_dir, args.json, "docs/.manifest/models_inventory.json")
        with open(out_p, "w", encoding="utf-8") as jf:
            json.dump(models, jf, indent=2)
        print(f"\n[+] Database model inventory saved to: {out_p}")


def cmd_impact(args: argparse.Namespace) -> None:
    """Analyze change impact and blast radius for modified or specified files."""
    root_dir = find_repository_root(args.root)
    target_files = args.files

    if not target_files:
        changed = get_git_changed_files(root_dir) or set()
        target_files = [f for f in sorted(changed) if f.startswith("backend/app/")]
        if not target_files:
            print("[*] No modified source files detected in backend/app/.")
            return

    test_cat = extract_test_catalog(root_dir)
    suites = test_cat.get("test_suites", [])

    print("=" * 70)
    print(f"CHANGE IMPACT & BLAST RADIUS REPORT ({len(target_files)} Target Files)")
    print("=" * 70)

    recommended_tests: Set[str] = set()
    impact_records = []

    for tf in target_files:
        stem = Path(tf).stem
        covering = []
        for s in suites:
            if any(stem in imp for imp in s["imported_modules"]):
                covering.append(s["file"])
                recommended_tests.add(s["rel_path"])

        associated_controls = []
        for cid, cinfo in CRITICAL_CONTROLS.items():
            if cinfo["primary_file"] in tf:
                associated_controls.append(cid)
                for kt in cinfo["known_tests"]:
                    recommended_tests.add(kt)

        impact_records.append({
            "file": tf,
            "covering_test_suites": covering,
            "associated_controls": associated_controls,
        })

        ctrl_tag = f" [Controls: {', '.join(associated_controls)}]" if associated_controls else ""
        print(f"\nFile: {tf}{ctrl_tag}")
        if covering:
            print(f"  Dependent Test Suites ({len(covering)}): {', '.join(covering[:8])}")
        else:
            print(f"  [!] No direct static unit test suites importing this module found.")

    print("\n" + "=" * 70)
    print("RECOMMENDED PYTEST COMMAND:")
    print("=" * 70)
    if recommended_tests:
        tests_list = " \\\n  ".join(sorted(list(recommended_tests))[:10])
        print(f"cd backend && python3 -m pytest \\\n  {tests_list}")
    else:
        print("cd backend && python3 -m pytest backend/tests/test_living_doc.py")
    print("\nNOTE: Static import tracing does not capture dynamic imports, DI, or reflection.")


def load_acceptance_registry(root_dir: Path, custom_path: Optional[str] = None) -> Dict[str, Any]:
    """Load and return the authoritative acceptance registry."""
    path = resolve_safe_path(root_dir, custom_path, ACCEPTANCE_REGISTRY_REL_PATH)
    if not path.exists():
        raise FileNotFoundError(f"Acceptance registry file not found at: {path}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def validate_requirement_evidence(
    root_dir: Path,
    req: Dict[str, Any],
    strict: bool = False,
) -> Tuple[List[str], List[str]]:
    """Validate evidence artifact for a single requirement.

    Returns (failures, warnings).
    """
    failures: List[str] = []
    warnings: List[str] = []
    req_id = req.get("id", "UNKNOWN")
    status = req.get("status")
    level = req.get("verification_level")
    blocking = req.get("release_blocking", {})
    is_blocking = blocking.get("single_node", False) or blocking.get("clustered", False)

    # Only VERIFIED requirements require passing test/command evidence
    if status != "VERIFIED":
        return failures, warnings

    ev_rel = req.get("evidence_artifact")
    if not ev_rel:
        failures.append(f"[{req_id}] Status is VERIFIED but 'evidence_artifact' is not specified.")
        return failures, warnings

    ev_path = root_dir / ev_rel
    if not ev_path.exists():
        failures.append(f"[{req_id}] Required evidence artifact not found at: {ev_rel}")
        return failures, warnings

    try:
        with open(ev_path, "r", encoding="utf-8") as ef:
            ev_data = json.load(ef)
    except Exception as e:
        failures.append(f"[{req_id}] Failed parsing evidence artifact {ev_rel}: {e}")
        return failures, warnings

    # 1. Status and exit_code correctness: both PASSED and exit_code==0 are mandatory
    ev_status = ev_data.get("status")
    ev_exit = ev_data.get("exit_code")
    if ev_status != "PASSED" or ev_exit != 0 or ev_exit is None:
        failures.append(
            f"[{req_id}] Evidence artifact {ev_rel} records invalid status '{ev_status}' "
            f"(exit_code: {ev_exit}). Both status=='PASSED' and exit_code==0 are required."
        )

    # 2. Requirement metadata matching
    if ev_data.get("requirement_id") != req_id:
        failures.append(
            f"[{req_id}] Evidence requirement_id '{ev_data.get('requirement_id')}' does not match '{req_id}'."
        )
    if ev_data.get("verification_command") != req.get("verification_command"):
        failures.append(
            f"[{req_id}] Evidence verification_command '{ev_data.get('verification_command')}' "
            f"does not match requirement verification_command '{req.get('verification_command')}'."
        )
    if ev_data.get("verification_level") != level:
        failures.append(
            f"[{req_id}] Evidence verification_level '{ev_data.get('verification_level')}' "
            f"does not match requirement verification_level '{level}'."
        )

    # 3. Behavioral verification requirements (unit, integration, recovery, deployment)
    if level in ("unit", "integration", "recovery", "deployment"):
        test_count = ev_data.get("test_count", 0)
        assertions_verified = ev_data.get("assertions_verified", False)
        if (test_count is None or test_count <= 0) and not assertions_verified:
            failures.append(
                f"[{req_id}] Behavioral verification level '{level}' requires non-empty assertions or "
                f"test_count > 0, but evidence records test_count={test_count}, assertions_verified={assertions_verified}."
            )

    # 4. Unhandled environment failures or skipped execution in output
    combined_out = (
        str(ev_data.get("output_summary", "")) + " " + str(ev_data.get("output", ""))
    ).lower()
    env_failure_indicators = [
        "connection refused",
        "service unavailable",
        "could not connect to server",
        "connectionreseterror",
        "connection closed",
        "0 passed, 0 failed",
        "command not found",
        "fatal error: runtime: out of memory",
    ]
    for indicator in env_failure_indicators:
        if indicator in combined_out:
            failures.append(
                f"[{req_id}] Evidence records an unhandled environment failure or skipped execution: "
                f"'{indicator}' detected in output."
            )
            break

    # 5. Stale evidence checks (timestamps, component fingerprints, source revisions)
    ev_mtime = ev_path.stat().st_mtime
    source_fps = ev_data.get("source_fingerprints", {})
    affected = req.get("affected_components", [])

    for comp in affected:
        comp_p = root_dir / comp
        if not comp_p.exists():
            failures.append(f"[{req_id}] Affected component '{comp}' does not exist on disk.")
            continue

        # Check fingerprint hash first so identical clean checkouts are not
        # falsely rejected by filesystem extraction mtime ordering.
        fp_verified = False
        if source_fps and comp in source_fps:
            current_fp = compute_component_fingerprint(comp_p)
            if current_fp != source_fps[comp]:
                msg = (
                    f"[{req_id}] Component {comp} fingerprint mismatch "
                    f"(recorded: {source_fps[comp][:8]}, current: {current_fp[:8]})."
                )
                if strict and is_blocking:
                    failures.append(msg)
                else:
                    warnings.append(msg)
            else:
                fp_verified = True

        # Check timestamp when content hash was not verified as unchanged
        if not fp_verified and comp_p.stat().st_mtime > ev_mtime:
            msg = f"[{req_id}] Evidence {ev_rel} is older than modified component {comp}."
            if strict and is_blocking:
                failures.append(msg)
            else:
                warnings.append(msg)

    return failures, warnings


def validate_acceptance_registry(
    root_dir: Path,
    registry_data: Optional[Dict[str, Any]] = None,
    custom_path: Optional[str] = None,
    check_evidence: bool = True,
    strict_evidence: bool = False,
) -> Tuple[List[str], List[str]]:
    """Validate the release acceptance registry against schema, evidence, and consistency rules.

    Returns (failures, warnings).
    """
    failures: List[str] = []
    warnings: List[str] = []

    if registry_data is None:
        try:
            registry_data = load_acceptance_registry(root_dir, custom_path)
        except Exception as e:
            return [f"Failed to load acceptance registry: {e}"], []

    # 1. Schema Check
    if not registry_data.get("registry_schema_version"):
        failures.append("Registry missing 'registry_schema_version'.")
    if "requirements" not in registry_data or not isinstance(registry_data["requirements"], list):
        return ["Registry missing 'requirements' array."], warnings

    reqs = registry_data["requirements"]
    seen_ids: Set[str] = set()

    # Load matrix for cross-validation if available
    matrix_path = root_dir / "docs" / "agent" / "PHASE_9_MASTER_STATUS_MATRIX.md"
    matrix_text = matrix_path.read_text(encoding="utf-8", errors="ignore") if matrix_path.exists() else ""

    for req in reqs:
        req_id = req.get("id")
        if not req_id:
            failures.append("Requirement entry missing 'id'.")
            continue
        if req_id in seen_ids:
            failures.append(f"Duplicate requirement ID: {req_id}")
        seen_ids.add(req_id)

        title = req.get("title", "")
        status = req.get("status")
        level = req.get("verification_level")
        sev = req.get("severity")
        blocking = req.get("release_blocking", {})

        if status not in VALID_REQUIREMENT_STATUSES:
            failures.append(f"[{req_id}] Invalid status '{status}'. Must be one of {sorted(VALID_REQUIREMENT_STATUSES)}")
        if level not in VALID_VERIFICATION_LEVELS:
            failures.append(f"[{req_id}] Invalid verification_level '{level}'. Must be one of {sorted(VALID_VERIFICATION_LEVELS)}")
        if sev not in VALID_SEVERITY_LEVELS:
            failures.append(f"[{req_id}] Invalid severity '{sev}'. Must be one of {sorted(VALID_SEVERITY_LEVELS)}")

        if not isinstance(blocking, dict) or "single_node" not in blocking or "clustered" not in blocking:
            failures.append(f"[{req_id}] 'release_blocking' must be an object with boolean keys 'single_node' and 'clustered'.")

        # Invariant: CRITICAL severity safety controls cannot be waived
        if sev == "CRITICAL" and status == "ACCEPTED_LIMITATION":
            failures.append(f"[{req_id}] Mandatory safety invariant of CRITICAL severity cannot have status ACCEPTED_LIMITATION.")

        # Invariant: ACCEPTED_LIMITATION must provide full waiver details
        if status == "ACCEPTED_LIMITATION":
            waiver = req.get("waiver")
            if not isinstance(waiver, dict):
                failures.append(f"[{req_id}] Status is ACCEPTED_LIMITATION but 'waiver' object is missing or null.")
            else:
                for field in REQUIRED_WAIVER_FIELDS:
                    val = waiver.get(field)
                    if not val or not str(val).strip():
                        failures.append(f"[{req_id}] ACCEPTED_LIMITATION waiver missing required field '{field}'.")

        # Invariant: VERIFIED requires passing evidence and non-null timestamp
        if status == "VERIFIED":
            if req.get("last_result") != "PASSED":
                failures.append(f"[{req_id}] Status is VERIFIED but 'last_result' is '{req.get('last_result')}' (must be 'PASSED').")
            if not req.get("last_verified_at"):
                failures.append(f"[{req_id}] Status is VERIFIED but 'last_verified_at' timestamp is missing.")

            if check_evidence:
                ev_fails, ev_warns = validate_requirement_evidence(root_dir, req, strict=strict_evidence)
                failures.extend(ev_fails)
                warnings.extend(ev_warns)

        # Invariant: OPEN/BLOCKED must not claim PASSED
        if status in ("OPEN", "BLOCKED") and req.get("last_result") == "PASSED":
            failures.append(f"[{req_id}] Status is '{status}' but 'last_result' is claimed as 'PASSED'.")

        # Invariant: Cross-validation against master status matrix
        for finding in req.get("linked_findings", []):
            if finding and finding in matrix_text:
                for line in matrix_text.splitlines():
                    if f"| **{finding}**" in line:
                        if status == "VERIFIED" and ("DOCUMENTED BUT NOT IMPLEMENTED" in line or "DOCUMENTED TECHNICAL DEBT" in line):
                            failures.append(f"[{req_id}] Contradiction: finding {finding} is VERIFIED in registry but marked open/unimplemented in matrix.")
                        elif status == "BLOCKED" and "IMPLEMENTED & VERIFIED" in line:
                            failures.append(f"[{req_id}] Contradiction: finding {finding} is BLOCKED in registry but marked 'IMPLEMENTED & VERIFIED' in matrix.")

    return failures, warnings


def evaluate_release_readiness(
    root_dir: Path,
    registry_data: Optional[Dict[str, Any]] = None,
    custom_path: Optional[str] = None,
    target_profile: str = "single_node",
    check_evidence: bool = True,
    strict: bool = False,
) -> Dict[str, Any]:
    """Evaluate whether the repository meets release acceptance criteria for target_profile."""
    if registry_data is None:
        registry_data = load_acceptance_registry(root_dir, custom_path)

    target_profile_norm = target_profile.replace("-", "_")
    target_meta = registry_data.get("target_profiles", {}).get(target_profile_norm, {})
    target_name = target_meta.get("name", target_profile)

    reqs = registry_data.get("requirements", [])
    total_applicable = 0
    verified_count = 0
    accepted_limitations: List[Dict[str, Any]] = []
    open_blockers: List[Dict[str, Any]] = []
    evaluated_reqs: List[Dict[str, Any]] = []

    for req in reqs:
        blocking_map = req.get("release_blocking", {})
        is_blocking = blocking_map.get(target_profile_norm, False)
        status = req.get("status")

        # Evidence validation: do not trust claimed VERIFIED status without evidence check
        ev_failures: List[str] = []
        if check_evidence and status == "VERIFIED":
            ev_failures, _ = validate_requirement_evidence(root_dir, req, strict=strict)
            if ev_failures:
                status = "UNVERIFIED_EVIDENCE"

        evaluated_entry = {
            "id": req["id"],
            "title": req["title"],
            "severity": req["severity"],
            "status": status,
            "is_blocking": is_blocking,
            "verification_level": req.get("verification_level"),
            "evidence_artifact": req.get("evidence_artifact"),
        }
        if ev_failures:
            evaluated_entry["evidence_errors"] = ev_failures
        evaluated_reqs.append(evaluated_entry)

        if status == "VERIFIED":
            verified_count += 1
        elif status == "ACCEPTED_LIMITATION":
            waiver = req.get("waiver")
            waiver_valid = isinstance(waiver, dict) and all(
                waiver.get(f) and str(waiver.get(f)).strip() for f in REQUIRED_WAIVER_FIELDS
            )
            if req.get("severity") == "CRITICAL" or not waiver_valid:
                if is_blocking:
                    open_blockers.append({
                        "id": req["id"],
                        "title": req["title"],
                        "severity": req["severity"],
                        "status": "INVALID_WAIVER",
                        "reason": "CRITICAL safety requirements cannot be waived" if req.get("severity") == "CRITICAL" else "Incomplete waiver fields in ACCEPTED_LIMITATION"
                    })
            else:
                accepted_limitations.append({
                    "id": req["id"],
                    "title": req["title"],
                    "waiver": req.get("waiver")
                })

        if is_blocking:
            total_applicable += 1
            if status in ("OPEN", "BLOCKED", "PARTIALLY_VERIFIED", "NOT_ASSESSED"):
                open_blockers.append({
                    "id": req["id"],
                    "title": req["title"],
                    "severity": req["severity"],
                    "status": status,
                    "reason": f"Requirement is {status} while marked release-blocking for {target_profile_norm}."
                })
            elif status == "UNVERIFIED_EVIDENCE":
                open_blockers.append({
                    "id": req["id"],
                    "title": req["title"],
                    "severity": req["severity"],
                    "status": status,
                    "reason": f"Verification evidence invalid or missing: {'; '.join(ev_failures)}"
                })

    decision = "GO" if len(open_blockers) == 0 else "NO-GO"

    return {
        "target_profile": target_profile_norm,
        "target_name": target_name,
        "release_decision": decision,
        "total_requirements": len(reqs),
        "total_blocking_for_target": total_applicable,
        "verified_count": verified_count,
        "accepted_limitations_count": len(accepted_limitations),
        "open_blockers_count": len(open_blockers),
        "open_blockers": open_blockers,
        "accepted_limitations": accepted_limitations,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "evaluated_requirements": evaluated_reqs
    }


def cmd_registry(args: argparse.Namespace) -> None:
    """Validate acceptance registry schema, evidence artifacts, and consistency."""
    root_dir = find_repository_root(args.root)
    print("=" * 70)
    print("AEGISCORE RELEASE ACCEPTANCE REGISTRY VALIDATION")
    print("=" * 70)

    failures, warnings = validate_acceptance_registry(
        root_dir,
        custom_path=args.registry,
        check_evidence=not getattr(args, "no_evidence", False),
        strict_evidence=args.strict,
    )

    reg_data = load_acceptance_registry(root_dir, args.registry)
    reqs = reg_data.get("requirements", [])
    print(f"Total Requirements Registered: {len(reqs)}")

    status_counts: Dict[str, int] = {}
    for r in reqs:
        status_counts[r["status"]] = status_counts.get(r["status"], 0) + 1
    for st, count in sorted(status_counts.items()):
        print(f"  - {st:<22}: {count}")

    if warnings:
        print(f"\n[!] Warnings ({len(warnings)}):")
        for w in warnings:
            print(f"  * {w}")

    if failures:
        print(f"\n[!] VALIDATION FAILED ({len(failures)} hard violations detected):")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print(f"\n[+] ACCEPTANCE REGISTRY VALIDATED: All {len(reqs)} requirements and evidence artifacts verified.")
        sys.exit(0)


def cmd_evaluate_release(args: argparse.Namespace) -> None:
    """Evaluate repository release readiness against acceptance registry."""
    root_dir = find_repository_root(args.root)
    reg_data = load_acceptance_registry(root_dir, args.registry)

    targets = ["single_node", "clustered"] if args.target == "all" else [args.target.replace("-", "_")]
    overall_exit = 0

    print("=" * 70)
    print("AEGISCORE RELEASE READINESS EVALUATION")
    print("=" * 70)

    results = {}
    for target in targets:
        ev = evaluate_release_readiness(
            root_dir,
            reg_data,
            target_profile=target,
            check_evidence=True,
            strict=getattr(args, "strict", False)
        )
        results[target] = ev
        print(f"\nDeployment Profile: {ev['target_name']} ({ev['target_profile']})")
        print(f"Release Decision:   {ev['release_decision']}")
        print(f"Blocking Requirements: {ev['total_blocking_for_target']}")
        print(f"Verified Controls:     {ev['verified_count']}")
        print(f"Accepted Limitations:  {ev['accepted_limitations_count']}")
        print(f"Open Blockers:         {ev['open_blockers_count']}")

        if ev["open_blockers"]:
            print("  Open Blockers:")
            for b in ev["open_blockers"]:
                print(f"    * [{b['id']}] ({b['status']}): {b['title']} - {b['reason']}")
            if target == args.target.replace("-", "_") or args.target == "all":
                overall_exit = 1

        if ev["accepted_limitations"] and target == "single_node":
            print("  Accepted Limitations (Approved Waivers):")
            for a in ev["accepted_limitations"][:3]:
                print(f"    * [{a['id']}]: {a['title']}")

    if getattr(args, "json", None):
        out_file = resolve_safe_path(root_dir, args.json, "docs/.manifest/release_evaluation_report.json")
        with open(out_file, "w", encoding="utf-8") as jf:
            json.dump(results, jf, indent=2)
        print(f"\n[+] Detailed evaluation report saved to: {out_file}")

    print("\n" + "=" * 70)
    target_norm = args.target.replace("-", "_")
    target_decision = results.get(target_norm, {}).get("release_decision", "NO-GO") if args.target != "all" else ("GO" if overall_exit == 0 else "NO-GO")
    if target_decision == "GO":
        print(f"[+] RELEASE DECISION FOR '{args.target}': GO (Criteria Satisfied)")
        sys.exit(0)
    else:
        print(f"[!] RELEASE DECISION FOR '{args.target}': NO-GO (Blockers Detected)")
        sys.exit(1)


def cmd_release_gate(args: argparse.Namespace) -> None:
    """Execute complete release gate pipeline and determine release eligibility."""
    root_dir = find_repository_root(args.root)
    target = args.target.replace("-", "_")

    print("=" * 70)
    print(f"AEGISCORE INTEGRATED RELEASE GATE (Target: {target})")
    print("=" * 70)

    # 1. Manifest Snapshot Check
    snap_file = resolve_safe_path(root_dir, None, "docs/.manifest/repository_snapshot.json")
    if not snap_file.exists():
        print("[!] Gate 1 Failed: Manifest missing at docs/.manifest/repository_snapshot.json", file=sys.stderr)
        sys.exit(1)
    print("[+] Gate 1: Manifest snapshot present and loaded.")

    # 2. Link & Documentation Integrity
    docs_dir = root_dir / "docs"
    doc_files = list(docs_dir.rglob("*.md")) + list(root_dir.glob("*.md"))
    link_pattern = re.compile(r"\[([^\]]+)\]\(((?:[^()]+|\([^()]*\))*)\)")
    broken_links = 0
    for doc in doc_files:
        content = doc.read_text(encoding="utf-8", errors="ignore")
        for _, trg in link_pattern.findall(content):
            ok, _ = resolve_documentation_link(trg, doc, root_dir)
            if not ok:
                broken_links += 1
    if broken_links > 0:
        print(f"[!] Gate 2 Failed: Detected {broken_links} broken documentation links.", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Gate 2: Documentation link integrity verified (0 broken links across {len(doc_files)} docs).")

    # 3. Acceptance Registry Verification
    reg_failures, reg_warnings = validate_acceptance_registry(root_dir, check_evidence=True, strict_evidence=args.strict)
    if reg_failures:
        print(f"[!] Gate 3 Failed: Acceptance registry contains {len(reg_failures)} violations:", file=sys.stderr)
        for f in reg_failures:
            print(f"    - {f}", file=sys.stderr)
        sys.exit(1)
    print("[+] Gate 3: Acceptance registry and evidence artifacts verified.")

    # 4. Release Evaluation
    eval_result = evaluate_release_readiness(root_dir, target_profile=target, check_evidence=True, strict=args.strict)
    if eval_result["release_decision"] != "GO":
        print(f"[!] Gate 4 Failed: Release evaluation returned NO-GO for target '{target}'.", file=sys.stderr)
        for b in eval_result["open_blockers"]:
            print(f"    * [{b['id']}] {b['title']}: {b['reason']}", file=sys.stderr)
        sys.exit(1)
    print(f"[+] Gate 4: Release criteria satisfied for '{target}' (Decision: GO).")

    print("\n" + "=" * 70)
    print(f"[+] ALL RELEASE GATES PASSED: AegisCore candidate is RELEASE-READY for '{target}'.")
    print("=" * 70)
    sys.exit(0)


def cmd_check_pr(args: argparse.Namespace) -> None:
    """Continuous Integration verification gate for pull requests and commits."""
    root_dir = find_repository_root(args.root)
    snap_file = resolve_safe_path(root_dir, None, "docs/.manifest/repository_snapshot.json")

    print("=" * 70)
    print("AEGISCORE CI DOCUMENTATION & COVERAGE GATE (check-pr)")
    print("=" * 70)

    failures = []

    if not snap_file.exists():
        failures.append("Manifest file missing at docs/.manifest/repository_snapshot.json. Run 'python3 scripts/living_doc.py scan'.")
    else:
        try:
            with open(snap_file, "r", encoding="utf-8") as sf:
                snap = json.load(sf)
            if snap.get("manifest_schema_version") != MANIFEST_SCHEMA_VERSION:
                failures.append(f"Manifest schema version mismatch: {snap.get('manifest_schema_version')} != {MANIFEST_SCHEMA_VERSION}")
            if snap.get("summary", {}).get("scan_errors_count", 0) > 0:
                failures.append(f"Manifest records {snap['summary']['scan_errors_count']} unhandled scan errors.")
        except Exception as e:
            failures.append(f"Manifest JSON corrupt or unreadable: {e}")

    docs_dir = root_dir / "docs"
    doc_files = list(docs_dir.rglob("*.md")) + list(root_dir.glob("*.md"))
    link_pattern = re.compile(r"\[([^\]]+)\]\(((?:[^()]+|\([^()]*\))*)\)")
    broken_links = 0

    for doc in doc_files:
        content = doc.read_text(encoding="utf-8", errors="ignore")
        for label, target in link_pattern.findall(content):
            ok, _ = resolve_documentation_link(target, doc, root_dir)
            if not ok:
                broken_links += 1

    if broken_links > 0:
        failures.append(f"Detected {broken_links} broken documentation links. Run 'python3 scripts/living_doc.py verify --strict'.")

    # Check Python syntax across backend/app
    backend_app = root_dir / "backend" / "app"
    if backend_app.exists():
        for py_file in backend_app.rglob("*.py"):
            try:
                ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"), filename=str(py_file))
            except SyntaxError as se:
                failures.append(f"Python syntax error in {py_file.relative_to(root_dir)}: {se}")

    # Check FastAPI route authentication barriers
    routes_data = extract_fastapi_routes(root_dir)
    routes = routes_data.get("routes", [])
    known_public_routes = {
        ("GET", "/health"),
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/benchmark/manifest"),
        ("POST", "/api/v1/benchmark/import"),
        ("POST", "/api/v1/benchmark/compare"),
        ("GET", "/api/v1/benchmark/history"),
        ("WEBSOCKET", "/ws/nexus"),
        ("GET", "/api/v1/threat/cve-feed"),
        ("WEBSOCKET", "//ws/{client_id}"),
    }
    unprotected = []
    for r in routes:
        if not r.get("has_authentication_gate"):
            for ep in r.get("canonical_endpoints", []):
                if (r["method"], ep) not in known_public_routes:
                    unprotected.append(f"{r['method']} {ep} ({r['file']}:{r['handler']})")
    if unprotected:
        failures.append(f"Detected {len(unprotected)} unprotected API routes without authentication gate: {', '.join(unprotected[:5])}")

    test_cat = extract_test_catalog(root_dir)
    suites = {s["file"] for s in test_cat.get("test_suites", [])}
    for cid in ("USQ-1", "USQ-2", "F-P5-01", "F-P6-01"):
        known = [Path(k).name for k in CRITICAL_CONTROLS[cid]["known_tests"]]
        if not any(k in suites for k in known):
            failures.append(f"Critical control {cid} has no active test suites registered in backend/tests/.")

    # Acceptance Registry Consistency Check
    reg_file = root_dir / ACCEPTANCE_REGISTRY_REL_PATH
    if reg_file.exists():
        reg_failures, _ = validate_acceptance_registry(root_dir, check_evidence=True, strict_evidence=getattr(args, "strict", False))
        if reg_failures:
            failures.extend([f"Acceptance Registry: {rf}" for rf in reg_failures])

    print("\nGate Verification Results:")
    if failures:
        print(f"[!] CI GATE FAILED ({len(failures)} violations detected):")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("[+] ALL CHECKS PASSED: Manifest, documentation links, routes, and critical controls verified.")
        sys.exit(0)


def cmd_verify_skills(args: argparse.Namespace) -> None:
    """Statically compile and validate all 1,039 skill playbooks without executing them."""
    root_dir = find_repository_root(args.root)
    skills_dir = root_dir / "backend" / "app" / "skills"

    if not skills_dir.exists():
        print(f"[!] Skills directory not found at: {skills_dir}", file=sys.stderr)
        sys.exit(1)

    py_scripts = sorted(skills_dir.glob("**/*.py"))
    print(f"[*] Discovering and statically compiling {len(py_scripts)} skill playbooks in {skills_dir}...")

    compiled = 0
    errors = []

    for p in py_scripts:
        try:
            py_compile.compile(str(p), doraise=True)
            compiled += 1
        except py_compile.PyCompileError as exc:
            errors.append({
                "rel_path": p.relative_to(root_dir).as_posix(),
                "error": str(exc).strip(),
                "line": exc.lineno if hasattr(exc, "lineno") else 0,
            })

    print("\n" + "=" * 60)
    print("SKILL PLAYBOOK STATIC VALIDATION REPORT")
    print("=" * 60)
    print(f"Total Discovered Playbooks: {len(py_scripts)}")
    print(f"Successfully Compiled:     {compiled} ({(compiled/len(py_scripts))*100:.1f}%)")
    print(f"Syntax / Compile Errors:   {len(errors)}")

    if errors:
        print("\nCompilation Errors Detected:")
        for err in errors:
            print(f"  * {err['rel_path']}: {err['error']}")

    out_file = resolve_safe_path(root_dir, args.json, "docs/.manifest/skill_verification_status.json")
    with open(out_file, "w", encoding="utf-8") as jf:
        json.dump({
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_scripts": len(py_scripts),
            "compiled_count": compiled,
            "error_count": len(errors),
            "errors": errors,
        }, jf, indent=2)
    print(f"\n[+] Skill verification report saved to: {out_file}")


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisCore Living Documentation & Continuous Verification Tool")
    parser.add_argument("--root", help="Explicit repository root path")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_p = subparsers.add_parser("scan", help="Scan repository and generate structural snapshot")
    scan_p.add_argument("--output", help="Output path for snapshot JSON")
    scan_p.add_argument("--full", action="store_true", help="Force full scan even if incremental is possible")
    scan_p.add_argument("--incremental", action="store_true", default=False, help="Run fast incremental update")

    update_p = subparsers.add_parser("update", help="Update canonical snapshot index")
    update_p.add_argument("--output", help="Output path for snapshot JSON")
    update_p.add_argument("--full", action="store_true", help="Force full scan")
    update_p.add_argument("--incremental", action="store_true", default=True, help="Run fast incremental update (default)")

    diff_p = subparsers.add_parser("diff", help="Diff current working tree against snapshot")
    diff_p.add_argument("--snapshot", help="Snapshot JSON file path")

    verify_p = subparsers.add_parser("verify", help="Verify doc links, source paths, and references")
    verify_p.add_argument("--docs-dir", help="Docs directory path")
    verify_p.add_argument("--strict", action="store_true", help="Fail with nonzero exit code on any unverified active source reference")
    verify_p.add_argument("--json", help="Save machine-readable verification report to JSON file")

    status_p = subparsers.add_parser("status", help="Print health and documentation status")
    status_p.add_argument("--snapshot", help="Snapshot JSON file path")

    coverage_p = subparsers.add_parser("coverage", help="Trace architectural controls and test suite coverage")
    coverage_p.add_argument("--json", help="Output path for coverage JSON")
    coverage_p.add_argument("--markdown", action="store_true", help="Output coverage in Markdown format")

    routes_p = subparsers.add_parser("routes", help="List FastAPI route inventory, auth dependencies, and schemas")
    routes_p.add_argument("--json", help="Output path for route inventory JSON")
    routes_p.add_argument("--diff-snapshot", help="Compare route inventory against previous snapshot")

    models_p = subparsers.add_parser("models", help="List database models and schema inventory")
    models_p.add_argument("--json", help="Output path for models inventory JSON")

    impact_p = subparsers.add_parser("impact", help="Analyze blast radius and recommended tests for modified files")
    impact_p.add_argument("files", nargs="*", help="Files to analyze (defaults to git modified files)")
    impact_p.add_argument("--json", help="Output path for impact analysis JSON")

    check_pr_p = subparsers.add_parser("check-pr", help="CI verification gate for pull requests")
    check_pr_p.add_argument("--strict", action="store_true", default=True, help="Enforce strict zero-failure policy")

    verify_skills_p = subparsers.add_parser("verify-skills", help="Statically compile and validate skill playbooks")
    verify_skills_p.add_argument("--json", help="Output path for skill verification JSON")

    registry_p = subparsers.add_parser("registry", help="Validate acceptance registry integrity, evidence artifacts, and consistency")
    registry_p.add_argument("--registry", help="Custom path to acceptance registry JSON")
    registry_p.add_argument("--strict", action="store_true", help="Fail on warnings or stale evidence")
    registry_p.add_argument("--no-evidence", action="store_true", help="Skip checking evidence artifacts on disk")

    eval_p = subparsers.add_parser("evaluate-release", help="Evaluate release candidate readiness from acceptance registry")
    eval_p.add_argument("--registry", help="Custom path to acceptance registry JSON")
    eval_p.add_argument("--target", default="single-node", choices=["single-node", "clustered", "all"], help="Target deployment profile")
    eval_p.add_argument("--json", help="Output path for evaluation JSON report")
    eval_p.add_argument("--strict", action="store_true", help="Fail on warnings or stale evidence")

    gate_p = subparsers.add_parser("release-gate", help="Execute complete release gate pipeline")
    gate_p.add_argument("--target", default="single-node", choices=["single-node", "clustered"], help="Target deployment profile")
    gate_p.add_argument("--strict", action="store_true", default=True, help="Enforce strict zero-failure release policy")
    gate_p.add_argument("--json", help="Output path for release gate JSON report")

    args = parser.parse_args()

    try:
        if args.command in ("scan", "update"):
            cmd_scan(args)
        elif args.command == "diff":
            cmd_diff(args)
        elif args.command == "verify":
            cmd_verify(args)
        elif args.command == "status":
            cmd_status(args)
        elif args.command == "coverage":
            cmd_coverage(args)
        elif args.command == "routes":
            cmd_routes(args)
        elif args.command == "models":
            cmd_models(args)
        elif args.command == "impact":
            cmd_impact(args)
        elif args.command == "check-pr":
            cmd_check_pr(args)
        elif args.command == "verify-skills":
            cmd_verify_skills(args)
        elif args.command == "registry":
            cmd_registry(args)
        elif args.command == "evaluate-release":
            cmd_evaluate_release(args)
        elif args.command == "release-gate":
            cmd_release_gate(args)
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
