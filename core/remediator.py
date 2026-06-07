"""
core/remediator.py

Sends detected vulnerability metadata to the Gemini API and requests a
structured JSON patch — deterministic schema enforcement as per the spec.
Times out after T_max = 10.0 seconds and surfaces a clean status on failure.
"""

import json
import asyncio
import logging
from dataclasses import dataclass

import google.generativeai as genai

from config import get_settings
from core.parser import DetectedVulnerability

logger   = logging.getLogger(__name__)
settings = get_settings()


@dataclass
class RemediationResult:
    vulnerability_type:  str
    severity:            str
    line_number:         int
    buggy_code_snippet:  str
    ai_remediation_code: str
    ai_explanation:      str
    status:              str  # "Open" | "Failed"


# ── Prompt construction ───────────────────────────────────────────────────────

_SYSTEM_PROMPT = """\
You are a senior application security engineer specialising in secure code remediation.
You will receive a detected vulnerability and must respond with ONLY a valid JSON object
— no markdown, no code fences, no preamble.

The JSON must match this exact schema:
{
  "remediated_code": "<corrected code snippet as a string>",
  "explanation": "<one or two sentences explaining the fix and why it prevents the vulnerability>"
}

Rules:
- remediated_code must be valid, runnable code in the same language as the input.
- Do not add unnecessary imports unless they are required by the fix.
- Keep the fix minimal and surgical — change only what is needed.
- explanation must be plain English, under 60 words.
"""

def _build_prompt(vuln: DetectedVulnerability) -> str:
    return (
        f"Vulnerability type: {vuln.vulnerability_type}\n"
        f"Severity: {vuln.severity}\n"
        f"Line number: {vuln.line_number}\n\n"
        f"Vulnerable code:\n{vuln.buggy_code_snippet}\n\n"
        "Respond ONLY with the JSON object described in the system prompt."
    )


# ── Gemini client ─────────────────────────────────────────────────────────────

def _get_model():
    genai.configure(api_key=settings.gemini_api_key)
    return genai.GenerativeModel(
        model_name=settings.gemini_model,
        system_instruction=_SYSTEM_PROMPT,
        generation_config=genai.GenerationConfig(
            temperature=0.1,       # Low temp = deterministic, consistent patches
            response_mime_type="application/json",  # JSON mode enforcement
        ),
    )


def _parse_llm_response(raw: str) -> tuple[str, str]:
    """
    Parse the LLM JSON response. Returns (remediated_code, explanation).
    Strips accidental markdown fences if the model adds them despite instructions.
    """
    cleaned = raw.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    data    = json.loads(cleaned)
    return data["remediated_code"], data["explanation"]


# ── Core remediation logic ────────────────────────────────────────────────────

async def remediate_vulnerability(vuln: DetectedVulnerability) -> RemediationResult:
    """
    Call the Gemini API for a single vulnerability.
    Respects the T_max = 10.0s timeout from the spec.
    Returns a RemediationResult with status="Failed" on any error.
    """
    base = RemediationResult(
        vulnerability_type  = vuln.vulnerability_type,
        severity            = vuln.severity,
        line_number         = vuln.line_number,
        buggy_code_snippet  = vuln.buggy_code_snippet,
        ai_remediation_code = "",
        ai_explanation      = "",
        status              = "Open",
    )

    if not settings.gemini_api_key:
        logger.warning("GEMINI_API_KEY not set — skipping AI remediation.")
        base.ai_explanation = "AI remediation skipped: no API key configured."
        base.status = "Failed"
        return base

    try:
        model  = _get_model()
        prompt = _build_prompt(vuln)

        # Run the blocking Gemini call in a thread with a hard timeout
        response = await asyncio.wait_for(
            asyncio.to_thread(model.generate_content, prompt),
            timeout=settings.llm_timeout_seconds,
        )

        code, explanation = _parse_llm_response(response.text)
        base.ai_remediation_code = code
        base.ai_explanation      = explanation
        base.status              = "Open"

    except asyncio.TimeoutError:
        logger.error("LLM timeout after %.1fs for %s", settings.llm_timeout_seconds, vuln.vulnerability_type)
        base.ai_explanation = f"AI remediation timed out after {settings.llm_timeout_seconds}s."
        base.status = "Failed"

    except json.JSONDecodeError as exc:
        logger.error("LLM returned invalid JSON: %s", exc)
        base.ai_explanation = "AI remediation returned an unparseable response."
        base.status = "Failed"

    except Exception as exc:  # noqa: BLE001
        logger.error("LLM error: %s", exc)
        base.ai_explanation = f"AI remediation error: {exc}"
        base.status = "Failed"

    return base


async def remediate_all(vulns: list[DetectedVulnerability]) -> list[RemediationResult]:
    """
    Remediate all vulnerabilities concurrently.
    Each call has its own timeout — one failure doesn't block others.
    """
    tasks = [remediate_vulnerability(v) for v in vulns]
    return await asyncio.gather(*tasks)
