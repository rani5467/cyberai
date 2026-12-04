import asyncio
import inspect
import json
import logging
from typing import Any, Callable, Optional

import litellm

from app.core import config

logger = logging.getLogger(__name__)

MAX_TOTAL_TOKENS = 100_000
MIN_RECENT_MESSAGES = 15

SUMMARY_PROMPT_TEMPLATE = """You are an agent performing context
condensation for a security agent. Your job is to compress scan data while preserving
ALL operationally critical information for continuing the security assessment.

CRITICAL ELEMENTS TO PRESERVE:
- Discovered vulnerabilities and potential attack vectors
- Scan results and tool outputs (compressed but maintaining key findings)
- Access credentials, tokens, or authentication details found
- System architecture insights and potential weak points
- Progress made in the assessment
- Failed attempts and dead ends (to avoid duplication)
- Any decisions made about the testing approach

COMPRESSION GUIDELINES:
- Preserve exact technical details (URLs, paths, parameters, payloads)
- Summarize verbose tool outputs while keeping critical findings
- Maintain version numbers, specific technologies identified
- Keep exact error messages that might indicate vulnerabilities
- Compress repetitive or similar findings into consolidated form

Remember: Another security agent will use this summary to continue the assessment.
They must be able to pick up exactly where you left off without losing any
operational advantage or context needed to find vulnerabilities.

CONVERSATION SEGMENT TO SUMMARIZE:
{conversation}

Provide a technically precise summary that preserves all operational security context while
keeping the summary concise and to the point."""


def _count_tokens(text: str, model: str) -> int:
    try:
        count = litellm.token_counter(model=model, text=text)
        return int(count)
    except Exception:
        logger.exception("Failed to count tokens")
        return len(text) // 4


def _get_message_tokens(msg: dict[str, Any], model: str) -> int:
    content = msg.get("content", "")
    if isinstance(content, str):
        return _count_tokens(content, model)
    if isinstance(content, list):
        return sum(
            _count_tokens(item.get("text", ""), model)
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
    return 0


def _extract_message_text(msg: dict[str, Any]) -> str:
    content = msg.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text":
                    parts.append(item.get("text", ""))
                elif item.get("type") == "image_url":
                    parts.append("[IMAGE]")
        return " ".join(parts)
    return str(content)


def _resolve_compressor_org(
    organization_id: Optional[str] = None,
    require_tenant_context: bool = False,
) -> Optional[str]:
    from app.services.provider_router import resolve_effective_org_id

    eff_org = resolve_effective_org_id(organization_id)
    if require_tenant_context and not eff_org:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: MemoryCompressor requires an active or explicit organization_id"
        )
    return eff_org


def _build_summary_prompt(messages: list[dict[str, Any]]) -> str:
    formatted = []
    for msg in messages:
        role = msg.get("role", "unknown")
        text = _extract_message_text(msg)
        formatted.append(f"{role}: {text}")
    conversation = "\n".join(formatted)
    return SUMMARY_PROMPT_TEMPLATE.format(conversation=conversation)


def _is_error_sentinel_response(summary: Optional[str]) -> bool:
    """Return True if summary is an AI Engine error sentinel rather than a real summary."""
    text = (summary or "").strip()
    if not text:
        return False
    if text.startswith('{"error": "AI Engine Failure:'):
        return True
    if text.startswith("{") and text.endswith("}"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                err_val = parsed.get("error")
                if isinstance(err_val, str) and "ai engine failure:" in err_val.lower():
                    return True
        except Exception:
            pass
    return False


def _format_summary_result(messages: list[dict[str, Any]], summary: Optional[str]) -> dict[str, Any]:
    text = (summary or "").strip()
    if not text or _is_error_sentinel_response(text):
        return messages[0]
    summary_msg = "<context_summary message_count='{count}'>{text}</context_summary>"
    return {
        "role": "user",
        "content": summary_msg.format(count=len(messages), text=summary),
    }


def _router_call_kwargs(fn: Callable[..., Any], base_kwargs: dict[str, Any]) -> dict[str, Any]:
    """Forward internal flags such as raise_on_error only if accepted by fn's signature."""
    out = {
        "model": base_kwargs["model"],
        "prompt": base_kwargs["prompt"],
        "system": base_kwargs["system"],
        "strict_model": base_kwargs["strict_model"],
    }
    try:
        params = inspect.signature(fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        for k in ("organization_id", "require_tenant_context", "raise_on_error"):
            if k in params or has_varkw:
                out[k] = base_kwargs[k]
    except (TypeError, ValueError):
        pass
    return out


async def _asummarize_messages(
    messages: list[dict[str, Any]],
    model: str,
    timeout: int = 120,
    *,
    strict_model: Optional[bool] = None,
    organization_id: Optional[str] = None,
    require_tenant_context: bool = False,
    summarizer: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    if not messages:
        empty_summary = "<context_summary message_count='0'>{text}</context_summary>"
        return {
            "role": "user",
            "content": empty_summary.format(text="No messages to summarize"),
        }

    eff_org = _resolve_compressor_org(
        organization_id=organization_id,
        require_tenant_context=require_tenant_context,
    )
    prompt = _build_summary_prompt(messages)

    try:
        if summarizer is not None:
            raw = summarizer(
                model=model,
                prompt=prompt,
                timeout=timeout,
                strict_model=strict_model,
                organization_id=eff_org,
            )
            summary = await raw if inspect.isawaitable(raw) else raw
        else:
            from app.nexus.router import generate_ai_response

            gen_kwargs = _router_call_kwargs(
                generate_ai_response,
                {
                    "model": model,
                    "prompt": prompt,
                    "system": "",
                    "strict_model": strict_model,
                    "organization_id": eff_org,
                    "require_tenant_context": require_tenant_context,
                    "raise_on_error": True,
                },
            )
            summary = await generate_ai_response(**gen_kwargs)
        summary_str = summary if isinstance(summary, str) else str(summary or "")
        if _is_error_sentinel_response(summary_str):
            logger.warning("MemoryCompressor received error sentinel instead of summary; preserving fallback.")
            return messages[0]
        return _format_summary_result(messages, summary_str)
    except Exception as exc:
        from app.services.provider_router import is_fail_closed_routing_error

        if is_fail_closed_routing_error(exc):
            raise
        logger.exception("Failed to summarize messages")
        return messages[0]


def _summarize_messages(
    messages: list[dict[str, Any]],
    model: str,
    timeout: int = 120,
    *,
    strict_model: Optional[bool] = None,
    organization_id: Optional[str] = None,
    require_tenant_context: bool = False,
    summarizer: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    if not messages:
        empty_summary = "<context_summary message_count='0'>{text}</context_summary>"
        return {
            "role": "user",
            "content": empty_summary.format(text="No messages to summarize"),
        }

    eff_org = _resolve_compressor_org(
        organization_id=organization_id,
        require_tenant_context=require_tenant_context,
    )

    try:
        asyncio.get_running_loop()
        running_loop = True
    except RuntimeError:
        running_loop = False

    if summarizer is not None and not inspect.iscoroutinefunction(summarizer):
        prompt = _build_summary_prompt(messages)
        raw = None
        try:
            raw = summarizer(
                model=model,
                prompt=prompt,
                timeout=timeout,
                strict_model=strict_model,
                organization_id=eff_org,
            )
            if not inspect.isawaitable(raw):
                summary_str = raw if isinstance(raw, str) else str(raw or "")
                return _format_summary_result(messages, summary_str)
            if running_loop:
                if hasattr(raw, "close"):
                    raw.close()
                raise RuntimeError(
                    "MemoryCompressor synchronous compression cannot run inside an active event loop; "
                    "await acompress_text() / acompress_history() instead."
                )

            async def _consume_once() -> dict[str, Any]:
                try:
                    awaited = await raw
                    summary_str = awaited if isinstance(awaited, str) else str(awaited or "")
                    return _format_summary_result(messages, summary_str)
                except Exception as inner_exc:
                    from app.services.provider_router import is_fail_closed_routing_error

                    if is_fail_closed_routing_error(inner_exc):
                        raise
                    logger.exception("Failed to summarize messages")
                    return messages[0]

            return asyncio.run(_consume_once())
        except Exception as exc:
            from app.services.provider_router import is_fail_closed_routing_error

            if isinstance(exc, RuntimeError) and "active event loop" in str(exc):
                raise
            if is_fail_closed_routing_error(exc):
                raise
            if inspect.isawaitable(raw) and hasattr(raw, "close"):
                raw.close()
            logger.exception("Failed to summarize messages")
            return messages[0]

    if running_loop:
        raise RuntimeError(
            "MemoryCompressor synchronous compression cannot run inside an active event loop; "
            "await acompress_text() / acompress_history() instead."
        )

    return asyncio.run(
        _asummarize_messages(
            messages,
            model,
            timeout=timeout,
            strict_model=strict_model,
            organization_id=eff_org,
            require_tenant_context=require_tenant_context,
            summarizer=summarizer,
        )
    )


def _handle_images(messages: list[dict[str, Any]], max_images: int) -> None:
    image_count = 0
    for msg in reversed(messages):
        content = msg.get("content", [])
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and item.get("type") == "image_url":
                    if image_count >= max_images:
                        item.update({
                            "type": "text",
                            "text": "[Previously attached image removed to preserve context]",
                        })
                    else:
                        image_count += 1


class MemoryCompressor:
    def __init__(
        self,
        max_images: int = 3,
        model_name: str | None = None,
        timeout: int | None = None,
        *,
        strict_model: Optional[bool] = None,
        organization_id: Optional[str] = None,
        require_tenant_context: bool = False,
        summarizer: Optional[Callable[..., Any]] = None,
    ):
        self.max_images = max_images
        self.model_name = model_name or config.HEXSTRIKE_PRIMARY_MODEL
        self.timeout = timeout or 120
        self.strict_model = strict_model
        self.organization_id = organization_id
        self.require_tenant_context = bool(require_tenant_context)
        self.summarizer = summarizer

        if not self.model_name:
            raise ValueError("HEXSTRIKE_PRIMARY_MODEL must be set and not empty")

    def _prepare_history(
        self,
        messages: list[dict[str, Any]],
    ) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        if not messages:
            return False, [], [], []

        _handle_images(messages, self.max_images)

        system_msgs = []
        regular_msgs = []
        for msg in messages:
            if msg.get("role") == "system":
                system_msgs.append(msg)
            else:
                regular_msgs.append(msg)

        recent_msgs = regular_msgs[-MIN_RECENT_MESSAGES:]
        old_msgs = regular_msgs[:-MIN_RECENT_MESSAGES]

        total_tokens = sum(
            _get_message_tokens(msg, self.model_name) for msg in system_msgs + regular_msgs
        )
        if total_tokens <= MAX_TOTAL_TOKENS * 0.9:
            return False, system_msgs, old_msgs, recent_msgs
        return True, system_msgs, old_msgs, recent_msgs

    def _effective_options(
        self,
        strict_model: Optional[bool],
        organization_id: Optional[str],
        require_tenant_context: Optional[bool],
    ) -> tuple[Optional[bool], Optional[str], bool]:
        eff_strict = self.strict_model if strict_model is None else strict_model
        eff_org = self.organization_id if organization_id is None else organization_id
        eff_req_tenant = self.require_tenant_context if require_tenant_context is None else bool(require_tenant_context)
        return eff_strict, eff_org, eff_req_tenant

    async def acompress_history(
        self,
        messages: list[dict[str, Any]],
        *,
        strict_model: Optional[bool] = None,
        organization_id: Optional[str] = None,
        require_tenant_context: Optional[bool] = None,
    ) -> list[dict[str, Any]]:
        eff_strict, eff_org, eff_req_tenant = self._effective_options(
            strict_model, organization_id, require_tenant_context
        )
        _resolve_compressor_org(organization_id=eff_org, require_tenant_context=eff_req_tenant)
        should_compress, system_msgs, old_msgs, recent_msgs = self._prepare_history(messages)
        if not should_compress:
            return messages

        compressed = []
        chunk_size = 10
        for i in range(0, len(old_msgs), chunk_size):
            chunk = old_msgs[i:i + chunk_size]
            summary = await _asummarize_messages(
                chunk,
                self.model_name,
                self.timeout,
                strict_model=eff_strict,
                organization_id=eff_org,
                require_tenant_context=eff_req_tenant,
                summarizer=self.summarizer,
            )
            if summary:
                compressed.append(summary)

        return system_msgs + compressed + recent_msgs

    async def acompress_text(
        self,
        text: str,
        max_tokens: int = 8000,
        *,
        strict_model: Optional[bool] = None,
        organization_id: Optional[str] = None,
        require_tenant_context: Optional[bool] = None,
    ) -> str:
        eff_strict, eff_org, eff_req_tenant = self._effective_options(
            strict_model, organization_id, require_tenant_context
        )
        _resolve_compressor_org(organization_id=eff_org, require_tenant_context=eff_req_tenant)
        token_count = _count_tokens(text, self.model_name)
        if token_count <= max_tokens:
            return text

        summary_via_msg = await _asummarize_messages(
            [{"role": "user", "content": text}],
            self.model_name,
            self.timeout,
            strict_model=eff_strict,
            organization_id=eff_org,
            require_tenant_context=eff_req_tenant,
            summarizer=self.summarizer,
        )
        return summary_via_msg.get("content", text)[:max_tokens * 4]

    def compress_history(
        self,
        messages: list[dict[str, Any]],
        *,
        strict_model: Optional[bool] = None,
        organization_id: Optional[str] = None,
        require_tenant_context: Optional[bool] = None,
    ) -> list[dict[str, Any]]:
        eff_strict, eff_org, eff_req_tenant = self._effective_options(
            strict_model, organization_id, require_tenant_context
        )
        _resolve_compressor_org(organization_id=eff_org, require_tenant_context=eff_req_tenant)
        should_compress, system_msgs, old_msgs, recent_msgs = self._prepare_history(messages)
        if not should_compress:
            return messages

        compressed = []
        chunk_size = 10
        for i in range(0, len(old_msgs), chunk_size):
            chunk = old_msgs[i:i + chunk_size]
            summary = _summarize_messages(
                chunk,
                self.model_name,
                self.timeout,
                strict_model=eff_strict,
                organization_id=eff_org,
                require_tenant_context=eff_req_tenant,
                summarizer=self.summarizer,
            )
            if summary:
                compressed.append(summary)

        return system_msgs + compressed + recent_msgs

    def compress_text(
        self,
        text: str,
        max_tokens: int = 8000,
        *,
        strict_model: Optional[bool] = None,
        organization_id: Optional[str] = None,
        require_tenant_context: Optional[bool] = None,
    ) -> str:
        eff_strict, eff_org, eff_req_tenant = self._effective_options(
            strict_model, organization_id, require_tenant_context
        )
        _resolve_compressor_org(organization_id=eff_org, require_tenant_context=eff_req_tenant)
        token_count = _count_tokens(text, self.model_name)
        if token_count <= max_tokens:
            return text

        summary_via_msg = _summarize_messages(
            [{"role": "user", "content": text}],
            self.model_name,
            self.timeout,
            strict_model=eff_strict,
            organization_id=eff_org,
            require_tenant_context=eff_req_tenant,
            summarizer=self.summarizer,
        )
        return summary_via_msg.get("content", text)[:max_tokens * 4]
