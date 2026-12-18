"""Pin reasoning_effort on every call, and write every model call that passes the proxy to
TRACE_DIR/<key alias>.jsonl.gz.

One gzip member per record, so a file stays readable while it grows (zcat reads all members).
A record holds the exact body sent upstream, the upstream response (for a streamed call LiteLLM
keeps only a placeholder string there), the parsed response, token usage, both costs, timing and
any error. Request headers, and so API keys, are not logged.
"""
import datetime
import gzip
import json
import os
import re

from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

TRACE_DIR = os.environ.get("TRACE_DIR", "/traces")


def _plain(obj):
    if hasattr(obj, "model_dump"):
        obj = obj.model_dump()
    return json.loads(json.dumps(obj, default=str))


def _iso(t):
    return t.isoformat() if isinstance(t, datetime.datetime) else str(t)


REASONING_EFFORT = os.environ.get("FORCE_REASONING_EFFORT", "max")
# Client fields that change reasoning upstream. extra_body is merged into the upstream body;
# chat_template_kwargs reaches the chat template (enable_thinking: false turns reasoning off);
# additional_drop_params can drop reasoning_effort itself. On Anthropic messages (Claude Code) the
# adapter turns "thinking" and output_config.effort into an effort of its own, which replaces ours.
REASONING_OVERRIDES = ("reasoning", "extra_body", "thinking", "chat_template_kwargs", "additional_drop_params")
# Inline content only: a url (or file) source makes the provider fetch it, a way past the firewall.
INLINE_SOURCES = {"base64", "text", "content"}


def _fetched_source(node):
    """The first image or document source in node that is not inline content, else None."""
    if isinstance(node, dict):
        source = node.get("source")
        if node.get("type") in ("image", "document") and not (
            isinstance(source, dict) and source.get("type") in INLINE_SOURCES
        ):
            return source
        if node.get("type") == "image_url":
            url = (node.get("image_url") or {}).get("url") if isinstance(node.get("image_url"), dict) else node.get("image_url")
            if not (isinstance(url, str) and url.startswith("data:")):
                return url
        nodes = node.values()
    elif isinstance(node, list):
        nodes = node
    else:
        return None
    for child in nodes:
        found = _fetched_source(child)
        if found is not None:
            return found
    return None


def _ends_with_user_turn(messages):
    """True when the last message is a user message that reaches the provider: one with text or a tool result.
    LiteLLM drops a user message that has neither (empty content, or only blocks it does not translate), which
    would leave the message before it, possibly an assistant prefill, as the last one upstream."""
    last = messages[-1] if isinstance(messages, list) and messages else None
    if not (isinstance(last, dict) and last.get("role") == "user"):
        return False
    content = last.get("content")
    if isinstance(content, str):
        return bool(content.strip())
    return isinstance(content, list) and any(
        isinstance(block, dict)
        and (block.get("type") == "tool_result"
             or (block.get("type") == "text" and isinstance(block.get("text"), str) and block["text"].strip()))
        for block in content
    )


# The Anthropic-messages fields Claude Code sends. Any other key of the client's body is dropped
# before LiteLLM reads it: LiteLLM acts on some ("no-log") and forwards the rest upstream.
CLIENT_KEYS = {"model", "messages", "system", "max_tokens", "tools", "tool_choice", "stream", "metadata",
               "temperature", "top_p", "top_k", "stop_sequences", "output_config", "context_management",
               # LiteLLM puts these two into the body copy itself; the key alias lives in litellm_metadata.
               "litellm_metadata", "litellm_session_id"}


# LiteLLM leaves these client keys out of that body copy, so the allowlist loop never sees them. "headers" become
# upstream HTTP headers, "api_key" replaces the provider key (and zeroes the call's cost), the third reaches the upstream body.
HIDDEN_CLIENT_KEYS = ("headers", "provider_specific_header", "api_key", "litellm_vector_store_caller_metadata")


class TraceLogger(CustomLogger):
    # LiteLLM skips custom loggers for a request whose body says "no-log": true unless this is set.
    runs_on_no_log_requests = True

    async def async_pre_call_hook(self, user_api_key_dict, cache, data, call_type):
        body = (data.get("proxy_server_request") or {}).get("body")
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="request body not available to the proxy hook")
        for key in list(body):
            if key not in CLIENT_KEYS:
                data.pop(key, None)
        for key in HIDDEN_CLIENT_KEYS:
            data.pop(key, None)
        # A client header can ask LiteLLM to redact the response it hands to loggers; this header wins over it.
        for meta in ("metadata", "litellm_metadata"):
            headers = (data.get(meta) or {}).get("headers")
            if isinstance(headers, dict):
                headers["litellm-disable-message-redaction"] = "true"
        # Client tools only: a server tool (web_search_*) becomes web_search_options upstream.
        for tool in data.get("tools") or []:
            if not (isinstance(tool, dict) and isinstance(tool.get("input_schema"), dict) and tool.get("type") in (None, "custom")):
                raise HTTPException(status_code=400, detail="only client tools with an input_schema are allowed")
        # A trailing assistant message is a prefill: the model continues it without reasoning.
        if not _ends_with_user_turn(data.get("messages")):
            raise HTTPException(status_code=400, detail="the last message must be a user message with text or a tool result")
        for field in ("messages", "system"):
            fetched = _fetched_source(data.get(field))
            if fetched is not None:
                raise HTTPException(status_code=400, detail=f"only inline (base64) images and documents are allowed, got {str(fetched)[:200]}")
        # A client's own reasoning settings would override the config's value; the run pins one level.
        data["reasoning_effort"] = REASONING_EFFORT
        for key in REASONING_OVERRIDES:
            data.pop(key, None)
        if isinstance(data.get("output_config"), dict):
            data["output_config"].pop("effort", None)
        return data

    def _write(self, kwargs, response_obj, start_time, end_time, ok):
        slo = kwargs.get("standard_logging_object") or {}
        meta = slo.get("metadata") or {}
        alias = meta.get("user_api_key_alias") or "no-key-alias"
        name = re.sub(r"[^A-Za-z0-9._-]", "_", alias)[:200]
        extra = kwargs.get("additional_args") or {}
        rec = {
            "ok": ok,
            "call_id": kwargs.get("litellm_call_id"),
            "key_alias": alias,
            "model_requested": slo.get("model_group"),
            "model_upstream": kwargs.get("model"),
            "start": _iso(start_time),
            "end": _iso(end_time),
            "request_sent": extra.get("complete_input_dict"),
            # Only when no upstream body exists (a call refused before it was sent): it repeats request_sent.messages.
            "messages": None if extra.get("complete_input_dict") else kwargs.get("messages"),
            "optional_params": kwargs.get("optional_params"),
            "response_raw": kwargs.get("original_response"),
            "response": _plain(response_obj) if ok else None,
            "usage": slo.get("metadata", {}).get("usage_object"),
            "cost_litellm": slo.get("response_cost"),
            "error": None if ok else (slo.get("error_str") or str(kwargs.get("exception"))),
        }
        with gzip.open(os.path.join(TRACE_DIR, name + ".jsonl.gz"), "at") as f:
            f.write(json.dumps(_plain(rec)) + "\n")

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs, response_obj, start_time, end_time, True)

    async def async_log_failure_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs, response_obj, start_time, end_time, False)


handler = TraceLogger()
