"""Section 3 — Response / Asset Representation Validation.

The legacy pipeline trusted the URL — a request to
``/api-docs/swagger.json`` produced HTML, but the agent reasoned as
though it had the JSON spec. This module makes that IMPOSSIBLE.

Every fetched asset is now characterized by:

  * URL
  * HTTP status
  * content-type
  * content-length
  * response hash (when available)
  * detected representation
  * expected representation (when known)
  * asset type (via :mod:`asset_graph`)
  * parser result (success/failure)
  * parser output (when applicable)

The validator exposes a single function :func:`validate_response` that
returns a :class:`RepresentationResult`. Downstream code is forbidden
from assuming an asset has a specific representation until this function
has classified it.

Generic and reusable for: JSON, XML, HTML, JavaScript, CSS, images,
OpenAPI/Swagger, GraphQL, WebSocket handshake responses, downloadable
files. The classifier is content-driven — extension hints are ONLY used
as priors, never as evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ─── Representation types ────────────────────────────────────────────────────

class Representation(str, Enum):
    """Canonical representation classes the validator emits."""

    JSON = "json"
    XML = "xml"
    HTML = "html"
    JAVASCRIPT = "javascript"
    CSS = "css"
    IMAGE = "image"
    BINARY = "binary"
    TEXT = "text"
    OPENAPI = "openapi"            # JSON/YAML API spec
    GRAPHQL = "graphql"
    WEBSOCKET_HANDSHAKE = "websocket_handshake"
    ZIP_ARCHIVE = "zip_archive"
    PDF = "pdf"
    UNKNOWN = "unknown"


# ─── Expected-representation rules (URL/path priors only) ─────────────────────

@dataclass(frozen=True)
class RepresentationRule:
    """A path/extension prior that drives the *expected* representation.

    The rule NEVER enforces a representation — the validator still has to
    confirm with the actual response. URL-naming alone cannot constitute
    proof (the requirement that URL naming alone is never sufficient).
    """

    pattern: re.Pattern
    expected: Representation
    description: str


_REPRESENTATION_RULES: List[RepresentationRule] = [
    RepresentationRule(re.compile(r"\.swagger(?:\.json)?$", re.I),
                       Representation.OPENAPI, "swagger spec URL"),
    RepresentationRule(re.compile(r"/openapi(?:\.[a-z]+)?(?:/.*)?$", re.I),
                       Representation.OPENAPI, "openapi spec URL"),
    RepresentationRule(re.compile(r"/api[-_]?docs?(?:/.*)?$", re.I),
                       Representation.OPENAPI, "api-docs URL"),
    RepresentationRule(re.compile(r"\.json(?:\?|$|#|/)"),
                       Representation.JSON, ".json URL"),
    RepresentationRule(re.compile(r"\.ya?ml(?:$|\?|#|/)"),
                       Representation.JSON, ".yaml/.yml URL (JSON-or-YAML spec)"),
    RepresentationRule(re.compile(r"\.xml(?:$|\?|#|/)"),
                       Representation.XML, ".xml URL"),
    RepresentationRule(re.compile(r"\.js(?:$|\?|#|/)"),
                       Representation.JAVASCRIPT, ".js URL"),
    RepresentationRule(re.compile(r"\.css(?:$|\?|#|/)"),
                       Representation.CSS, ".css URL"),
    RepresentationRule(re.compile(r"\.png|\.jpg|\.jpeg|\.gif|\.svg|\.webp|\.ico", re.I),
                       Representation.IMAGE, "image URL"),
    RepresentationRule(re.compile(r"\.zip|\.tar\.gz|\.tgz|\.7z|\.gz$", re.I),
                       Representation.ZIP_ARCHIVE, "archive URL"),
    RepresentationRule(re.compile(r"\.pdf$", re.I),
                       Representation.PDF, "PDF URL"),
    RepresentationRule(re.compile(r"^/?graphql/?$|/graphql/?$", re.I),
                       Representation.GRAPHQL, "graphql endpoint"),
    RepresentationRule(re.compile(r"/socket\.io/?|/ws/?$|/wss/?$", re.I),
                       Representation.WEBSOCKET_HANDSHAKE, "websocket handshake"),
]


NON_APP_DOC_PREFIXES = (
    "/companion-guide",
    "/docs/",
    "/documentation/",
    "/guide/",
    "/wiki/",
    "/help/",
    "/manual/",
    "/github.com",
    "/gitlab.com",
)


def is_doc_path(path: str) -> bool:
    if not path:
        return False
    from app.nexus.surface_tracker import is_doc_path as _tracker_is_doc_path
    if _tracker_is_doc_path(path):
        return True
    low = (path or "").lower().strip()
    return any(
        low.startswith(pre)
        or f"/{pre.lstrip('/')}" in low
        or f"{pre.lstrip('/')}/" in low
        for pre in NON_APP_DOC_PREFIXES
    )


def expected_representation_for_url(url: str) -> Tuple[Optional[Representation], str]:
    """Return the URL-derived prior (never authoritative).

    Returns ``(None, "")`` when no rule matches.
    """
    if not url:
        return (None, "")
    if is_doc_path(url):
        return (Representation.TEXT, "documentation URL")
    for rule in _REPRESENTATION_RULES:
        if rule.pattern.search(url):
            return (rule.expected, rule.description)
    return (None, "")


# ─── Content-based representation classifier ─────────────────────────────────

_CONTENT_TYPE_MAP: Dict[str, Representation] = {
    "application/json": Representation.JSON,
    "application/x-json": Representation.JSON,
    "application/ld+json": Representation.JSON,
    "application/hal+json": Representation.JSON,
    "application/problem+json": Representation.JSON,
    "application/javascript": Representation.JAVASCRIPT,
    "application/x-javascript": Representation.JAVASCRIPT,
    "application/ecmascript": Representation.JAVASCRIPT,
    "application/xml": Representation.XML,
    "text/xml": Representation.XML,
    "application/x-yaml": Representation.JSON,           # YAML is a text spec — same identity
    "text/yaml": Representation.JSON,
    "application/yaml": Representation.JSON,
    "text/html": Representation.HTML,
    "application/xhtml+xml": Representation.HTML,
    "text/css": Representation.CSS,
    "text/plain": Representation.TEXT,
    "image/png": Representation.IMAGE,
    "image/jpeg": Representation.IMAGE,
    "image/gif": Representation.IMAGE,
    "image/svg+xml": Representation.IMAGE,
    "image/webp": Representation.IMAGE,
    "image/x-icon": Representation.IMAGE,
    "image/vnd.microsoft.icon": Representation.IMAGE,
    "application/zip": Representation.ZIP_ARCHIVE,
    "application/x-zip-compressed": Representation.ZIP_ARCHIVE,
    "application/x-gzip": Representation.ZIP_ARCHIVE,
    "application/gzip": Representation.ZIP_ARCHIVE,
    "application/pdf": Representation.PDF,
    "application/graphql": Representation.GRAPHQL,
    "application/graphql-response": Representation.GRAPHQL,
}


# Heuristic body sniffers (use ONLY when content-type is missing or
# too generic — e.g. ``text/plain`` or ``application/octet-stream``).
_HTML_HINT_RE = re.compile(
    r"<\s*(?:!doctype\s+html|html|head|body|script|meta|link|title)\b",
    re.I,
)
_XML_HINT_RE = re.compile(r"^\s*<\?xml\b", re.I)
_JS_HINT_RE = re.compile(
    r"^\s*(?:function\s|var\s|const\s|let\s|import\s|export\s|"
    r"\(?function\s*\(|"
    r"document\.|window\.|self\.|"
    r"[\w$]+\s*=\s*\{)",
    re.I,
)
_OPENAPI_OPENAPI_HINT_RE = re.compile(r'"openapi"\s*:\s*"', re.I)
_OPENAPI_SWAGGER_HINT_RE = re.compile(r'"swagger"\s*:\s*"', re.I)
_GRAPHQL_HINT_RE = re.compile(
    r"^\s*(?:query|mutation|subscription|\{[\s\S]*?\b(?:__schema|__type)\b)",
    re.I,
)
_CSS_HINT_RE = re.compile(r"^\s*(?:[.#@]?\w[\w\-]*\s*\{|@media|@import|@font-face)", re.I)
_JSON_HINT_RE = re.compile(r"^\s*[\[{]", re.M)


def _sniff_representation(body: str) -> Representation:
    if not body:
        return Representation.UNKNOWN
    head = body[:4096].lstrip()
    if _XML_HINT_RE.search(head):
        return Representation.XML
    if _HTML_HINT_RE.search(head):
        return Representation.HTML
    if _OPENAPI_OPENAPI_HINT_RE.search(head) or _OPENAPI_SWAGGER_HINT_RE.search(head):
        return Representation.OPENAPI
    if _GRAPHQL_HINT_RE.search(head):
        return Representation.GRAPHQL
    if _CSS_HINT_RE.search(head):
        return Representation.CSS
    if _JS_HINT_RE.search(head):
        return Representation.JAVASCRIPT
    if _JSON_HINT_RE.search(head):
        return Representation.JSON
    return Representation.TEXT


def _content_type_matches(actual: str, expected: str) -> bool:
    """Loose matching for content-type labels."""
    if not actual or not expected:
        return True
    a = actual.split(";", 1)[0].strip().lower()
    e = expected.split(";", 1)[0].strip().lower()
    if not a or not e:
        return True
    if e == "*" or a == "*":
        return True
    if "/" in e:
        major, _, sub = e.partition("/")
        am, _, asum = a.partition("/")
        if sub == "*":
            return am == major
        return a == e
    return a == e


# ─── Result types ────────────────────────────────────────────────────────────

class RepresentationMismatchReason(str, Enum):
    NONE = "none"
    CONTENT_TYPE_MISMATCH = "content_type_mismatch"
    FORMAT_PARSE_FAILED = "format_parse_failed"
    EMPTY_BODY = "empty_body"
    UNEXPECTED_BINARY = "unexpected_binary"
    UNKNOWN = "unknown"


@dataclass
class RepresentationResult:
    """The classification of a single response.

    Downstream code MUST consult ``mismatch`` before promoting any
    asset-specific fact (e.g. ``API_SPEC discovered``) to mission state.
    """

    url: str = ""
    http_status: Optional[int] = None
    content_type: str = ""
    content_length: Optional[int] = None
    response_hash: str = ""
    detected_representation: Representation = Representation.UNKNOWN
    expected_representation: Optional[Representation] = None
    expected_reason: str = ""
    mismatch: RepresentationMismatchReason = RepresentationMismatchReason.NONE
    parser_success: bool = False
    parser_output: Any = None
    parser_error: str = ""
    notes: List[str] = field(default_factory=list)
    is_target_response: bool = False           # True iff the target actually replied

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "http_status": self.http_status,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "response_hash": self.response_hash,
            "detected_representation": self.detected_representation.value,
            "expected_representation": (
                self.expected_representation.value if self.expected_representation else None
            ),
            "expected_reason": self.expected_reason,
            "mismatch": self.mismatch.value,
            "parser_success": self.parser_success,
            "parser_output_summary": _summarize(self.parser_output),
            "parser_error": self.parser_error,
            "notes": list(self.notes),
            "is_target_response": self.is_target_response,
        }


def _summarize(obj: Any) -> str:
    """Render an arbitrary parser result as a short string for diagnostics."""
    if obj is None:
        return ""
    try:
        if isinstance(obj, (dict, list)):
            return f"{type(obj).__name__}(len={len(obj)})"
        s = str(obj)
        if len(s) > 200:
            return s[:200] + "..."
        return s
    except Exception:
        return ""


# ─── The validator ───────────────────────────────────────────────────────────

_JSON_OPENERS = ("{", "[")
_XML_PROLOG_RE = re.compile(r"^\s*<\?xml", re.I)


def validate_response(*, url: str, http_status: Optional[int],
                      content_type: str, body: Any,
                      expected_representation: Optional[Representation] = None,
                      expected_reason: str = "") -> RepresentationResult:
    """Classify one response and return the validator's verdict.

    ``body`` may be ``str`` (preferred for text responses) or ``bytes``.
    ``content_type`` is the canonical header value (raw or parsed).
    """
    result = RepresentationResult(
        url=url or "",
        http_status=int(http_status) if http_status is not None else None,
        content_type=str(content_type or ""),
    )
    if isinstance(body, (bytes, bytearray)):
        try:
            text = body.decode("utf-8", errors="replace")
        except Exception:
            text = ""
        result.content_length = len(body)
        if not result.content_type and body:
            head = bytes(body[:8])
            result.content_type = _octet_hint(head)
    elif isinstance(body, str):
        text = body
        result.content_length = len(body)
    else:
        text = str(body or "")
        result.content_length = len(text)
    if text:
        result.response_hash = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:24]

    # 1. Prior — URL-only hint.
    if expected_representation is None:
        expected_representation, hint_reason = expected_representation_for_url(url)
        if expected_representation is not None:
            expected_reason = expected_reason or hint_reason
    result.expected_representation = expected_representation
    result.expected_reason = expected_reason

    # 2. Detect content-type family.
    ct_low = (result.content_type or "").split(";", 1)[0].strip().lower()
    if ct_low in _CONTENT_TYPE_MAP:
        detected = _CONTENT_TYPE_MAP[ct_low]
    else:
        detected = _sniff_representation(text)

    # Upgrade JSON -> OPENAPI when the body carries the OpenAPI/Swagger
    # schema key. The detected family stays in lock-step with the
    # expected representation so the content-type check below does not
    # spuriously flag a JSON OpenAPI document as a mismatch.
    if detected == Representation.JSON:
        head = text[:4096]
        if _OPENAPI_OPENAPI_HINT_RE.search(head) or _OPENAPI_SWAGGER_HINT_RE.search(head):
            detected = Representation.OPENAPI

    # Empty body — surface that explicitly (matches human intuition).
    if not text.strip():
        result.detected_representation = Representation.UNKNOWN
        result.mismatch = (
            RepresentationMismatchReason.EMPTY_BODY
            if expected_representation is not None
            else RepresentationMismatchReason.NONE
        )
        result.notes.append("empty body")
        return result

    # 3. Detect / parser.
    if detected == Representation.JSON or detected == Representation.OPENAPI:
        try:
            parsed = json.loads(text)
            result.parser_success = True
            result.parser_output = parsed
        except Exception as e:
            result.parser_error = f"json parse failed: {e}"
            result.notes.append("JSON parser failed")
            # A JSON-looking URL with non-JSON body → treat as mismatch.
            if result.expected_representation in {Representation.JSON,
                                                  Representation.OPENAPI}:
                result.mismatch = RepresentationMismatchReason.FORMAT_PARSE_FAILED

    # 4. Mismatch classification (content-type only — parse failures are
    #    handled above and don't override a successful content-type match).
    # When the expected representation is OPENAPI and we received JSON,
    # we DO NOT flag a mismatch — JSON is the carrier format for an
    # OpenAPI document. Same goes for XML carrying any structured spec.
    _expected = result.expected_representation
    _expected_value = _expected.value if _expected else None
    _detected_value = (detected.value or "")
    _expected_equivalent = (
        _expected_value in {"openapi", "json"} and _detected_value in {"json", "openapi"}
    ) or (
        _expected_value == "xml" and _detected_value == "xml"
    )
    if (_expected is not None
            and not _expected_equivalent
            and not _content_type_matches(_detected_value,
                                           _expected_value or "")):
        result.mismatch = RepresentationMismatchReason.CONTENT_TYPE_MISMATCH
        result.notes.append(
            f"expected {result.expected_representation.value}, "
            f"received {_detected_value or 'unknown'}"
        )

    # 5. If mismatch hasn't fired and representation is still UNKNOWN,
    #    upgrade to detected.
    result.detected_representation = detected
    # 6. is_target_response is True when the target actually replied.
    result.is_target_response = (
        result.http_status is not None and 100 <= int(result.http_status) < 600
    )
    return result


def _octet_hint(head: bytes) -> str:
    if head.startswith(b"%PDF"):
        return "application/pdf"
    if head.startswith(b"PK"):
        return "application/zip"
    if head.startswith(b"\x1f\x8b"):
        return "application/gzip"
    if head.startswith(b"\x89PNG"):
        return "image/png"
    if head.startswith(b"GIF"):
        return "image/gif"
    if head[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    return "application/octet-stream"


# ─── Promotion helpers (consumed by the observer / evidence layer) ──────────

def safe_promote_facts(*, result: RepresentationResult,
                       target_url: str,
                       capability_id: str = "") -> List[str]:
    """Return the facts that are SAFE to promote into mission evidence
    for a given response.

    Critically: when ``mismatch != NONE`` we DO NOT emit an asset-type
    promotion (e.g. ``API_SPEC discovered``); we only emit neutral
    observations that the planner can use to plan a follow-up
    representation-validation task.
    """
    facts: List[str] = []
    if result.http_status is not None:
        facts.append(
            f"HTTP {result.http_status} for {target_url} "
            f"(content-type={result.content_type or 'unknown'})"
        )
    if result.mismatch == RepresentationMismatchReason.CONTENT_TYPE_MISMATCH:
        facts.append(
            f"representation mismatch for {target_url}: "
            f"expected {result.expected_representation.value if result.expected_representation else 'unknown'}, "
            f"received {result.content_type or result.detected_representation.value}"
        )
        return facts
    if result.mismatch == RepresentationMismatchReason.FORMAT_PARSE_FAILED:
        facts.append(
            f"body did not parse as expected representation for {target_url} "
            f"({result.parser_error or 'parser error'})"
        )
        return facts
    if result.mismatch == RepresentationMismatchReason.EMPTY_BODY:
        facts.append(f"empty body for {target_url}")
        return facts
    if result.detected_representation != Representation.UNKNOWN:
        facts.append(
            f"response for {target_url} detected as "
            f"{result.detected_representation.value}"
        )
    return facts


# ─── Asset-type priors (consumed by :mod:`asset_graph`) ──────────────────────

REPRESENTATION_TO_ASSET = {
    Representation.JSON: "API_ENDPOINT",
    Representation.OPENAPI: "API_SPEC",
    Representation.GRAPHQL: "API_ENDPOINT",
    Representation.XML: "API_ENDPOINT",
    Representation.HTML: "FRONTEND_ROUTE",
    Representation.JAVASCRIPT: "STATIC_FILE",
    Representation.CSS: "STATIC_FILE",
    Representation.IMAGE: "STATIC_FILE",
    Representation.TEXT: "DOCUMENTATION",
    Representation.BINARY: "STATIC_FILE",
    Representation.ZIP_ARCHIVE: "STATIC_FILE",
    Representation.PDF: "DOCUMENTATION",
    Representation.WEBSOCKET_HANDSHAKE: "WEBSOCKET",
    Representation.UNKNOWN: "UNKNOWN",
}


def asset_type_for_response(url: str, result: RepresentationResult) -> str:
    """Resolve asset type, ensuring documentation paths and non-JSON/API representations
    are not falsely promoted to API_ENDPOINT."""
    if is_doc_path(url):
        return "DOCUMENTATION"
    rep = result.detected_representation
    if rep in (Representation.JSON, Representation.GRAPHQL, Representation.XML):
        ct = (result.content_type or "").lower()
        if result.parser_success or any(jct in ct for jct in ("json", "graphql", "xml")):
            return "API_ENDPOINT"
        return "DOCUMENTATION"
    return REPRESENTATION_TO_ASSET.get(rep, "UNKNOWN")