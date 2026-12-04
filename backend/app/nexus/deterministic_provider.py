"""P41 — Provider-independent deterministic integration benchmark.

The P40 audit identified that the real Juice Shop mission could not
complete because all configured model providers were unavailable.
Every architectural test was blocked by external LLM dependencies
(Gemini quota / OpenRouter credits / Ollama offline).

This module provides a deterministic fake model provider that:

* Returns canned :class:`MissionPlan` and :class:`ReflectionResult`
  responses without touching any external API.
* Routes through the SAME :func:`generate_validated` call site the
  planner uses — so the planner state machine, validation, Pydantic
  parsing, queue fallbacks, and audit logging all run unchanged.
* Exposes :func:`install_fake_provider` / :func:`uninstall_fake_provider`
  as a test-scoped hook (also useful for the Juice Shop integration
  test when real LLM credits are unavailable).

The fake provider NEVER bypasses execution/evidence/security layers —
it only controls the model output.  The planner still executes every
step through the central :func:`exec_gate`, still observes real
network responses, still records evidence, and still terminates
through the real termination logic.

Usage::

    from app.nexus.deterministic_provider import install_fake_provider
    install_fake_provider([...canned_steps...])
    try:
        state = await run_mission(goal, target)
    finally:
        uninstall_fake_provider()
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel

logger = logging.getLogger(__name__)


class FakeResponse:
    """Lightweight container compatible with instructor's
    ``create_with_completion`` return shape.

    Holds ``data`` (the parsed Pydantic model) and ``raw`` (a
    stub usage record)."""

    def __init__(self, data: BaseModel):
        self.data = data
        self._raw = self._FakeRaw()

    class _FakeRaw:
        usage = None

    @property
    def raw(self):
        return self._raw


class FakeClient:
    """A drop-in for ``instructor.from_litellm(...).chat.completions``
    that yields the next canned response from :data:`RESPONSES`."""

    class chat:
        class completions:
            @staticmethod
            async def create_with_completion(*, model, messages,
                                              response_model,
                                              max_retries=0,
                                              request_timeout=None,
                                              **kw):
                from app.nexus.deterministic_provider import (
                    _next_response, _FakeResponseError,
                )
                response_cls = response_model.__name__ \
                    if hasattr(response_model, "__name__") else str(
                        response_model)
                resp = _next_response(response_cls, messages)
                if isinstance(resp, _FakeResponseError):
                    raise resp.error
                return resp, resp.raw


class _FakeResponseError:
    def __init__(self, error):
        self.error = error


# Queue of (response_model_name, payload) pairs.  The fake drains them
# in order; if exhausted, it loops back to the last response.
_RESPONSES: Dict[str, List[BaseModel]] = {}
_INSTALLED = False
_ORIGINAL = None


def install_fake_provider(responses=None):
    global _INSTALLED, _ORIGINAL
    if _INSTALLED:
        return
    if responses:
        for k, v in responses.items():
            _RESPONSES.setdefault(k, [])
            _RESPONSES[k].extend(v)

    import sys
    import json

    async def _fake_generate_validated(model: str, prompt: str,
                                       response_model: type,
                                       system: str = "",
                                       max_retries: int = 1,
                                       **kwargs):
        response_cls = response_model.__name__ \
            if hasattr(response_model, "__name__") else str(response_model)
        resp = _next_response(response_cls,
                              [{"role": "system", "content": system},
                               {"role": "user", "content": prompt}])
        if isinstance(resp, _FakeResponseError):
            raise resp.error
        return resp.data

    async def _fake_generate_ai_response(model: str, prompt: str,
                                         system: str = "",
                                         format_type: str = "",
                                         **kwargs) -> str:
        if "JSON" in _RESPONSES:
            queue = _RESPONSES["JSON"]
            if queue:
                obj = queue.pop(0)
                return json.dumps(obj) if not isinstance(obj, str) else obj
        return '{"decision": "continue", "reasoning": "fake response"}'

    # The planner ALSO routes through ``app.services.local_gemma_agent.call_litellm``
    # which calls ``litellm.acompletion`` directly.  Patch that too so
    # the reflection path can never reach an external provider.
    async def _fake_litellm_completion(*args, **kwargs):
        response_model = kwargs.get("response_model")
        messages = kwargs.get("messages") or []
        last_user = next((m.get("content", "") for m in reversed(messages)
                          if m.get("role") == "user"), "")
        if response_model is not None and hasattr(response_model, "__name__"):
            cls_name = response_model.__name__
            try:
                resp = _next_response(cls_name, messages)
                if not isinstance(resp, _FakeResponseError):
                    # Build a fake instructor-style result
                    class _R:
                        def __init__(self, data):
                            self.data = data
                            class _U:
                                pass
                            self.usage = _U()
                    return _R(resp.data)
            except ValueError:
                pass
        # No canned response — return a benign JSON string so the
        # planner's reflection parser is satisfied.
        return _FakeLiteLLMResponse(
            '{"mission_complete": false, "reasoning": "continue enumeration"}')

    class _FakeLiteLLMResponse:
        def __init__(self, text: str):
            class _Choice:
                def __init__(self, text):
                    class _M:
                        def __init__(self, text):
                            self.content = text
                    self.message = _M(text)
            class _Usage:
                prompt_tokens = 0
                completion_tokens = 0
            self.choices = [_Choice(text)]
            self.usage = _Usage()

    originals: Dict[str, Any] = {}

    # Patch generate_validated / generate_ai_response in router and
    # any module that imported them.
    for mod_name, mod in sys.modules.items():
        if mod is None:
            continue
        if mod_name == "app.nexus.router":
            originals[mod_name + ":generate_validated"] = \
                getattr(mod, "generate_validated", None)
            originals[mod_name + ":generate_ai_response"] = \
                getattr(mod, "generate_ai_response", None)
            mod.generate_validated = _fake_generate_validated
            mod.generate_ai_response = _fake_generate_ai_response
            continue
        if mod_name.startswith("app."):
            existing = getattr(mod, "generate_validated", None)
            if existing is not None and not getattr(existing, "__name__", "").startswith("_fake_"):
                originals[mod_name + ":generate_validated"] = existing
                mod.generate_validated = _fake_generate_validated
            existing_ai = getattr(mod, "generate_ai_response", None)
            if existing_ai is not None and not getattr(existing_ai, "__name__", "").startswith("_fake_"):
                originals[mod_name + ":generate_ai_response"] = existing_ai
                mod.generate_ai_response = _fake_generate_ai_response

    # Patch litellm.acompletion (the deepest call path used by
    # ``call_litellm``).  The benchmark exists specifically so that
    # every architectural test can run without external LLM access.
    try:
        import litellm
        originals["litellm:acompletion"] = getattr(litellm, "acompletion", None)
        litellm.acompletion = _fake_litellm_completion
    except Exception:
        pass

    _ORIGINAL = originals
    _INSTALLED = True
    logger.info("deterministic fake provider installed (%d entries patched)",
                len(originals))


def uninstall_fake_provider():
    """Restore the original callables everywhere."""
    global _INSTALLED
    if not _INSTALLED:
        return
    import sys
    for key, original in _ORIGINAL.items():
        if ":" in key and key.startswith("litellm:"):
            attr_name = key.split(":", 1)[1]
            try:
                import litellm
                setattr(litellm, attr_name, original)
            except Exception:
                pass
            continue
        mod_name, attr_name = key.rsplit(":", 1)
        mod = sys.modules.get(mod_name)
        if mod is not None and original is not None:
            setattr(mod, attr_name, original)
    _INSTALLED = False
    _RESPONSES.clear()
    logger.info("deterministic fake provider uninstalled")


def is_fake_provider_active() -> bool:
    return _INSTALLED


def _next_response(response_cls: str, messages) -> Any:
    queue = _RESPONSES.get(response_cls) or []
    if not queue:
        raise ValueError(
            f"deterministic fake provider: no canned response for "
            f"{response_cls!r}; provide one via install_fake_provider")
    if len(queue) == 1:
        return FakeResponse(queue[0])
    return FakeResponse(queue.pop(0))


def reset_fake_responses():
    """Drop any queued canned responses (for test isolation)."""
    _RESPONSES.clear()