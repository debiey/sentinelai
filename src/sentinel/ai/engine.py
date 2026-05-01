"""SentinelAI — AI reasoning engine (Ollama)"""

import httpx
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3.2:3b"


def ask(prompt: str, max_tokens: int = 300) -> str:
    try:
        response = httpx.post(
            OLLAMA_URL,
            json={
                "model": DEFAULT_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {"num_predict": max_tokens, "temperature": 0.2},
            },
            timeout=120.0,
        )
        response.raise_for_status()
        return response.json().get("response", "").strip()
    except httpx.ConnectError:
        return "AI unavailable — Ollama not running."
    except Exception as e:
        return f"AI error: {e}"


def explain_incident(type_: str, severity: str, summary: str, details: dict) -> str:
    details_str = "\n".join(f"  {k}: {v}" for k, v in details.items())

    prompt = f"""You are a Linux systems expert acting as an AI incident analyst.
A monitoring system detected the following incident on a Linux server.

Incident Type: {type_}
Severity: {severity}
Summary: {summary}
Details:
{details_str}

Write a plain English explanation (3-5 sentences) covering:
1. What is happening and why it matters
2. The most likely root cause
3. What should be done to fix it

Be direct and practical. No markdown, no bullet points, plain text only."""

    return ask(prompt, max_tokens=250)


def generate_report(incidents: list) -> str:
    if not incidents:
        return "No incidents to report."

    incident_lines = []
    for inc in incidents[:10]:
        incident_lines.append(
            f"- [{inc['severity'].upper()}] {inc['type']}: {inc['summary']} ({inc['timestamp'][:10]})"
        )

    prompt = f"""You are a Linux systems expert writing a concise incident summary report.

Recent incidents detected on this system:
{chr(10).join(incident_lines)}

Write a brief executive summary (4-6 sentences) covering:
1. Overall system health assessment
2. Most critical issues requiring immediate attention
3. Patterns or recurring problems
4. Recommended next steps

Plain text only, no markdown, no bullet points."""

    return ask(prompt, max_tokens=300)
