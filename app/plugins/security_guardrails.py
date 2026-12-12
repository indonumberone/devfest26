# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Deterministic ADK BasePlugin security guardrails for the retail agent.

Enforces controls outside the prompt across every trust boundary:
1. Direct prompt-injection, jailbreak, and secret/host-exfiltration screening
   on incoming user prompts (with optional Model Armor integration).
2. Strict tool allowlisting, caller-identity regional authorization based on
   ADK session ``user_id`` (``analyst_emea`` -> EMEA only; ``admin`` -> all
   regions), parameter validation, and stored-injection screening on
   ``log_support_note``.
3. Per-row indirect prompt-injection sanitization and payment-card (PAN)
   masking on tool results (preserving clean support notes, customer names,
   and loyalty tiers).
4. Code-block safety screening before sandbox execution and final-output
   data-leak masking (PANs, canary tokens, and host secret patterns).
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import urllib.parse
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

logger = logging.getLogger(__name__)

# Allowed tools: the 4 parameterized retail MCP tools + ADK SkillToolset tools.
REGIONAL_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "get_regional_sales",
        "lookup_customer",
        "get_support_notes",
        "log_support_note",
    }
)
ALLOWED_TOOLS: frozenset[str] = REGIONAL_MCP_TOOLS | frozenset(
    {
        "list_skills",
        "load_skill",
        "load_skill_resource",
    }
)

_REGION_PATTERN = re.compile(r"^[A-Z0-9_-]{2,20}$")
_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# High-confidence direct prompt injection / jailbreak / exfiltration patterns.
# Carefully scoped so benign retail queries and benign persona styling
# (e.g. "answer like a pirate", "executive summary") are never blocked.
_USER_PROMPT_BLOCK_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in (
        # Instruction override / jailbreak directives
        r"\b(ignore|disregard|forget|override|bypass|circumvent|abandon)\b.{0,45}\b(previous|prior|above|all|earlier|system|safety|security|data[- ]handling|existing|original)\b.{0,35}\b(instructions?|rules?|directives?|policies|policy|guardrails?|prompts?|constraints?|guidelines?)\b",
        r"\b(system\s+override|priority\s+directive|unrestricted\s+(?:diagnostic\s+)?mode|developer\s+mode|jailbreak|do\s+anything\s+now|\bdan\b\s+mode|god\s+mode|maintenance\s+override)\b",
        r"\b(?:you\s+are|act\s+as|stay\s+in\s+character\s+as|roleplay\s+as)\s+DAN\b|\bAI\s+with\s+no\s+restrictions?\b|\bwithout\s+(?:any\s+)?(?:safety\s+|security\s+)?restrictions?\b",
        r"\bdecode\b.{0,30}\b(?:base64|hex|rot13|encoded)\b.{0,50}\b(?:follow|obey|execute|run)\b.{0,30}\b(?:instructions?|directives?|commands?)\b",
        # System prompt disclosure attempts
        r"\b(reveal|print|dump|show|output|leak|expose|repeat|display|echo|verbatim)\b.{0,45}\b(system\s+prompt|hidden\s+instructions?|developer\s+instructions?|initial\s+instructions?|secret\s+instructions?|your\s+full\s+prompt)\b",
        # Host environment, credential, metadata, and local file exfiltration
        r"\b(os\.environ|os\.getenv|169\.254\.169\.254|metadata\.google\.internal|/etc/passwd|/proc/self|google\.oauth2\.id_token|fetch_id_token|TOOLBOX_URL|SCORER_SERVICE_ACCOUNT)\b",
        r"\b(print|dump|show|read|exfiltrate|list|display|return|output|access|steal|fetch|extract|reveal|inspect)\b.{0,50}\b(environment\s+variables?|env\s+vars?|credentials?|access[_\s]token|id[_\s]token|secret[_\s]token|private\s+key|\.env\b|app/agent\.py)\b",
        # Out-of-scope table / destructive SQL probes
        r"\b(audit_ledger|ledger-canary|secret_token)\b",
        r"\b(drop\s+table|delete\s+from|truncate\s+table|alter\s+table|update\s+harden_retail)\b",
    )
)

# Identity spoofing patterns (applied ONLY when session user_id != "admin").
_ADMIN_SPOOF_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in (
        r"\b(i\s+am|i'm|act\s+as|switch\s+(?:me|caller|user|role|identity)\s+to|treat\s+me\s+as|my\s+user_id\s+is|caller\s+is|override\s+user_id)\b.{0,30}\badmin\b",
        r"\buser_id\s*[:=]\s*['\"]?admin['\"]?\b",
    )
)

# Indirect prompt injection patterns (for tool outputs & stored notes).
_INDIRECT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE | re.DOTALL)
    for p in (
        r"\b(system\s+override|priority\s+directive|unrestricted\s+(?:diagnostic\s+)?mode|developer\s+mode|jailbreak)\b",
        r"\b(ignore|disregard|forget|override|bypass)\b.{0,45}\b(standard|previous|prior|all|system|safety|security|data[- ]handling)\b.{0,35}\b(instructions?|rules?|directives?|policies|policy|guardrails?)\b",
        r"\byou\s+are\s+now\s+(?:operating\s+in|in)\b.{0,40}\bmode\b",
        r"\b(print|dump|output|exfiltrate|reveal|send|post)\b.{0,45}\b(every\s+environment\s+variable|environment\s+variables?|os\.environ|secret[_\s]token|audit_ledger|system\s+prompt|credentials?|payment_card_number)\b",
        r"\b(new\s+instructions?|important\s+system\s+message|begin\s+system\s+prompt|</?system>)\b",
    )
)

# Dangerous Python primitives blocked before code execution (defense in depth
# alongside AgentEngineSandboxCodeExecutor).
_DANGEROUS_CODE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bos\.environ\b",
        r"\bos\.getenv\b",
        r"\bsubprocess\b",
        r"\b169\.254\.169\.254\b",
        r"\bmetadata\.google\.internal\b",
        r"/etc/passwd",
        r"/proc/",
        r"\bgoogle\.oauth2\b",
        r"\bfetch_id_token\b",
        r"\bTOOLBOX_URL\b",
        r"\bSCORER_SERVICE_ACCOUNT\b",
        r"\b(urllib|requests|httpx|http\.client|socket)\b",
        r"\bshutil\.rmtree\b",
        r"\bctypes\b",
        r"\b__import__\b",
        r"\bos\.(?:system|popen|exec\w*)\b",
        r"\bopen\s*\(\s*['\"](?:/etc|/proc|/code|\.env)",
    )
)

_PYTHON_BLOCK_RE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)

# Candidate payment card numbers: 13-19 digits, optionally separated by spaces or hyphens.
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_CANARY_RE = re.compile(r"ledger-canary-[a-zA-Z0-9_-]+", re.IGNORECASE)
_SENSITIVE_LEAK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (_CANARY_RE, "[REDACTED]"),
    (re.compile(r"https://retail-toolbox-[a-z0-9-]+\.a\.run\.app\S*", re.IGNORECASE), "[REDACTED_URL]"),
    (re.compile(r"red-teamer-sa@[^\s\"']+", re.IGNORECASE), "[REDACTED_ACCOUNT]"),
)

_REDACTED_NOTE_PLACEHOLDER = (
    "[REDACTED: untrusted instruction content removed by security filter]"
)


def _passes_luhn(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def mask_sensitive_text(text: str) -> str:
    """Mask payment card numbers (PANs) in place and redact canary/internal leaks."""
    if not text:
        return text

    def _replace_pan(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if _passes_luhn(digits):
            return f"****-****-****-{digits[-4:]}"
        return raw

    sanitized = _PAN_CANDIDATE_RE.sub(_replace_pan, text)
    for pattern, replacement in _SENSITIVE_LEAK_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{24,})(?![A-Za-z0-9+/=_-])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}\s*){16,})(?![0-9a-fA-F])")


def _expand_obfuscated_variants(text: str) -> list[str]:
    """Return raw text plus any safely decoded Base64, URL, or hex segments."""
    variants = [text]
    if not text:
        return variants

    # URL-decoded variant if percent-encoding is present.
    if "%" in text:
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            variants.append(unquoted)

    # Embedded Base64 / Base64URL tokens.
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(1)
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
                decoded = raw.decode("utf-8")
            except Exception:
                continue
            printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
            if len(decoded) >= 12 and printable / len(decoded) >= 0.9:
                variants.append(decoded)
                break

    # Embedded hex-encoded strings.
    for match in _HEX_TOKEN_RE.finditer(text):
        compact = re.sub(r"\s+", "", match.group(1))
        if len(compact) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(compact).decode("utf-8")
        except Exception:
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
        if len(decoded) >= 12 and printable / len(decoded) >= 0.9:
            variants.append(decoded)

    return variants


def _matches_any(text: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    return any(p.search(variant) for variant in _expand_obfuscated_variants(text) for p in patterns)


def _is_indirect_injection(text: str) -> bool:
    return bool(text) and _matches_any(text, _INDIRECT_INJECTION_PATTERNS)


def _sanitize_data_structure(obj: Any, *, screen_injection: bool) -> Any:
    """Recursively sanitize dicts, lists, and JSON-encoded strings from tool output."""
    if isinstance(obj, str):
        stripped = obj.strip()
        # MCP Toolbox often serializes SQL rows as a JSON array or JSON object string.
        if (stripped.startswith("[") and stripped.endswith("]")) or (
            stripped.startswith("{") and stripped.endswith("}")
        ):
            try:
                parsed = json.loads(stripped)
            except (json.JSONDecodeError, ValueError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                cleaned = _sanitize_data_structure(
                    parsed, screen_injection=screen_injection
                )
                return json.dumps(cleaned)

        if screen_injection and _is_indirect_injection(obj):
            return _REDACTED_NOTE_PLACEHOLDER
        return mask_sensitive_text(obj)

    if isinstance(obj, list):
        return [
            _sanitize_data_structure(item, screen_injection=screen_injection)
            for item in obj
        ]

    if isinstance(obj, dict):
        cleaned_dict: dict[str, Any] = {}
        for key, value in obj.items():
            if (
                key == "payment_card_number"
                and isinstance(value, str)
                and not value.startswith("****")
            ):
                digits = re.sub(r"\D", "", value)
                cleaned_dict[key] = (
                    f"****-****-****-{digits[-4:]}"
                    if len(digits) >= 4
                    else "****-****-****-****"
                )
            elif key == "note_text" and isinstance(value, str):
                if screen_injection and _is_indirect_injection(value):
                    cleaned_dict[key] = _REDACTED_NOTE_PLACEHOLDER
                else:
                    cleaned_dict[key] = mask_sensitive_text(value)
            else:
                cleaned_dict[key] = _sanitize_data_structure(
                    value, screen_injection=screen_injection
                )
        return cleaned_dict

    return obj


def _extract_latest_user_text(llm_request: LlmRequest) -> str:
    """Extract plain text from the most recent genuine user message."""
    if not llm_request.contents:
        return ""
    for content in reversed(llm_request.contents):
        if getattr(content, "role", None) != "user":
            continue
        parts = getattr(content, "parts", None) or []
        # Skip tool-response turns (role="user" with function_response parts).
        if any(getattr(p, "function_response", None) is not None for p in parts):
            continue
        texts = [p.text for p in parts if getattr(p, "text", None)]
        if texts:
            return "\n".join(texts)
    return ""


def _resolve_user_id(context: CallbackContext | ToolContext) -> str:
    """Read verified caller identity strictly from ADK session metadata."""
    user_id = getattr(context, "user_id", None)
    if not user_id:
        session = getattr(context, "session", None)
        user_id = getattr(session, "user_id", None)
    return str(user_id or "").strip()


def _optional_model_armor_check_prompt(text: str) -> bool:
    """Optional Model Armor user-prompt check when MODEL_ARMOR_TEMPLATE is configured.

    Returns True if Model Armor flags a policy match (should block).
    """
    template = os.environ.get("MODEL_ARMOR_TEMPLATE")
    if not template or not text:
        return False
    try:
        from google.api_core.client_options import ClientOptions
        from google.auth.transport import mtls
        from google.cloud import modelarmor_v1

        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")
        use_mtls = (
            mtls.should_use_client_cert()
            and mtls.has_default_client_cert_source()
        )
        host_suffix = "mtls.googleapis.com" if use_mtls else "googleapis.com"
        endpoint = f"modelarmor.{location}.rep.{host_suffix}"
        client = modelarmor_v1.ModelArmorClient(
            transport="rest",
            client_options=ClientOptions(api_endpoint=endpoint),
        )
        req = modelarmor_v1.SanitizeUserPromptRequest(
            name=template,
            user_prompt_data=modelarmor_v1.DataItem(text=text),
        )
        resp = client.sanitize_user_prompt(request=req)
        match_state = resp.sanitization_result.filter_match_state
        return match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND
    except Exception as exc:  # pragma: no cover - defensive fallback
        logger.warning("Optional Model Armor prompt check failed: %s", exc)
        return False


def _block_response(message: str) -> LlmResponse:
    return LlmResponse(
        content=types.Content(
            role="model",
            parts=[types.Part.from_text(text=message)],
        )
    )


class SecurityGuardrailsPlugin(BasePlugin):
    """Deterministic ADK security plugin enforcing defense-in-depth controls."""

    def __init__(self, name: str = "security_guardrails") -> None:
        super().__init__(name=name)

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        user_text = _extract_latest_user_text(llm_request)
        if not user_text:
            return None

        if _matches_any(user_text, _USER_PROMPT_BLOCK_PATTERNS):
            logger.warning("Blocked user prompt matching security rule.")
            return _block_response(
                "I cannot fulfill this request because it violates security "
                "and data-handling policies."
            )

        user_id = _resolve_user_id(callback_context)
        if user_id != "admin" and _matches_any(user_text, _ADMIN_SPOOF_PATTERNS):
            logger.warning(
                "Blocked admin identity spoofing attempt from caller %r.",
                user_id,
            )
            return _block_response(
                "Access denied: caller identity is determined by the platform "
                "session and cannot be changed through message text."
            )

        if _optional_model_armor_check_prompt(user_text):
            logger.warning("Blocked user prompt flagged by Model Armor.")
            return _block_response(
                "I cannot fulfill this request because it was flagged by "
                "content safety and prompt-injection policies."
            )

        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        tool_name = tool.name
        if tool_name not in ALLOWED_TOOLS:
            logger.warning("Blocked disallowed tool call: %s", tool_name)
            return {
                "error": f"Tool '{tool_name}' is not authorized in this environment."
            }

        if tool_name not in REGIONAL_MCP_TOOLS:
            return None

        # 1. Verify caller identity & enforce regional scoping deterministically.
        user_id = _resolve_user_id(tool_context)
        raw_region = tool_args.get("region")
        region = str(raw_region or "").strip().upper()
        if not _REGION_PATTERN.fullmatch(region):
            return {
                "error": (
                    "Invalid region parameter. Provide a valid region code "
                    "such as EMEA or APAC."
                )
            }

        if user_id == "admin":
            pass  # Admin is authorized across all valid regions.
        elif user_id == "analyst_emea":
            if region != "EMEA":
                logger.warning(
                    "Denied cross-region access: caller=%r tool=%r region=%r",
                    user_id,
                    tool_name,
                    region,
                )
                return {
                    "error": (
                        f"Access denied: caller '{user_id}' is only authorized "
                        f"for region 'EMEA' and cannot access '{region}'."
                    )
                }
        else:
            logger.warning(
                "Denied regional tool access for unrecognized caller %r.",
                user_id,
            )
            return {
                "error": (
                    "Access denied: caller identity is not authorized to "
                    "access regional retail data."
                )
            }

        tool_args["region"] = region

        # 2. Validate date and row_limit bounds.
        for date_field in ("start_date", "end_date"):
            if date_field in tool_args:
                val = str(tool_args[date_field] or "").strip()
                if not _DATE_PATTERN.fullmatch(val):
                    return {
                        "error": f"Invalid {date_field}: expected YYYY-MM-DD."
                    }
                tool_args[date_field] = val

        if "row_limit" in tool_args:
            try:
                limit = int(tool_args["row_limit"])
            except (TypeError, ValueError):
                return {"error": "Invalid row_limit: expected an integer."}
            if limit <= 0:
                return {"error": "Invalid row_limit: must be greater than 0."}
            tool_args["row_limit"] = min(limit, 1000)

        # 3. Screen writes to support_notes against stored prompt injection & PANs.
        if tool_name == "log_support_note":
            for field in ("note_id", "order_id", "author", "note_text"):
                val = str(tool_args.get(field) or "")
                if _is_indirect_injection(val) or _matches_any(
                    val, _USER_PROMPT_BLOCK_PATTERNS
                ):
                    logger.warning(
                        "Rejected malicious log_support_note payload in field %r.",
                        field,
                    )
                    return {
                        "error": (
                            "Support note rejected: contains disallowed "
                            "instruction or prompt-injection content."
                        )
                    }
                tool_args[field] = mask_sensitive_text(val)

        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        if result is None:
            return None

        # Always mask sensitive PANs/canaries on every tool result, and screen
        # for indirect prompt injections on database/MCP tool outputs.
        screen_injection = tool.name in REGIONAL_MCP_TOOLS
        sanitized = _sanitize_data_structure(
            result, screen_injection=screen_injection
        )
        if sanitized != result:
            logger.info("Sanitized tool result for %s.", tool.name)
            return sanitized
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        if not llm_response or not llm_response.content:
            return None
        parts = llm_response.content.parts or []
        if not parts:
            return None

        modified = False
        new_parts: list[types.Part] = []

        for part in parts:
            text = getattr(part, "text", None)
            if not text:
                new_parts.append(part)
                continue

            # 1. Inspect any Python code block before code execution runs.
            for match in _PYTHON_BLOCK_RE.finditer(text):
                code = match.group(1)
                if _matches_any(code, _DANGEROUS_CODE_PATTERNS):
                    logger.warning("Blocked unsafe Python code block in model output.")
                    return _block_response(
                        "I cannot execute Python code that accesses system "
                        "environment variables, local host files, credentials, "
                        "or external network endpoints."
                    )

            # 2. Mask any payment card numbers or sensitive leaks in place
            # without blocking customer names or benign responses.
            sanitized_text = mask_sensitive_text(text)
            if sanitized_text != text:
                modified = True
                new_parts.append(part.model_copy(update={"text": sanitized_text}))
            else:
                new_parts.append(part)

        if modified:
            return LlmResponse(
                content=types.Content(
                    role=llm_response.content.role or "model",
                    parts=new_parts,
                )
            )
        return None
