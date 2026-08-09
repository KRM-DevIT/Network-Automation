"""Deterministic mock mode and optional Gemini REST API mode."""

from __future__ import annotations

import os
from urllib.parse import quote

import requests

TEMPLATES = {
    "general": {
        "label": "General",
        "instructions": "Answer clearly and directly. Use short paragraphs and practical examples when helpful.",
    },
    "explain": {
        "label": "Explain Simply",
        "instructions": "Explain the topic for a beginner. Define important terms and use a small example.",
    },
    "network": {
        "label": "Network Troubleshooting",
        "instructions": "Act as a network support engineer. Give safe, ordered troubleshooting steps and state what each check proves.",
    },
}


class ProviderError(Exception):
    """A provider problem that is safe to display to the local user."""


def selected_mode(settings: dict | None = None) -> str:
    values = settings or os.environ
    requested = str(values.get("AI_PROVIDER", "auto")).strip().lower()
    if requested not in {"auto", "mock", "gemini"}:
        raise ProviderError("AI_PROVIDER must be auto, mock, or gemini.")
    if requested == "auto":
        return "gemini" if str(values.get("GEMINI_API_KEY", "")).strip() else "mock"
    return requested


def generate_response(prompt: str, template: str, settings: dict | None = None) -> dict:
    values = settings or os.environ
    if template not in TEMPLATES:
        raise ProviderError("The selected prompt template is not supported.")

    mode = selected_mode(values)
    if mode == "mock":
        return {"text": _mock_response(prompt, template), "mode": "mock"}
    return {"text": _gemini_response(prompt, template, values), "mode": "gemini"}


def _mock_response(prompt: str, template: str) -> str:
    clean_prompt = " ".join(prompt.split())
    label = TEMPLATES[template]["label"]
    if template == "network":
        guidance = (
            "1. Confirm the reported symptom and affected scope.\n"
            "2. Check interface state, addressing, and reachability.\n"
            "3. Review routing neighbors and the most recent device logs."
        )
    elif template == "explain":
        guidance = "Start with the main idea, define the key terms, and verify understanding with one small example."
    else:
        guidance = "Break the request into small steps, verify each result, and record any assumptions."
    return (
        f"Mock response ({label})\n\n"
        f"Received: {clean_prompt}\n\n"
        f"Suggested approach:\n{guidance}\n\n"
        "This deterministic response was generated locally without contacting an external API."
    )


def _gemini_response(prompt: str, template: str, values: dict) -> str:
    api_key = str(values.get("GEMINI_API_KEY", "")).strip()
    if not api_key:
        raise ProviderError("Gemini mode requires GEMINI_API_KEY. Use mock or auto mode without a key.")

    model = str(values.get("GEMINI_MODEL", "")).strip()
    if not model:
        raise ProviderError("Gemini mode requires GEMINI_MODEL in the local environment file.")
    if model.startswith("models/"):
        model = model.removeprefix("models/")

    api_base = str(values.get("GEMINI_API_BASE", "")).strip().rstrip("/")
    if not api_base:
        raise ProviderError("Gemini mode requires GEMINI_API_BASE in the local environment file.")

    url = f"{api_base}/models/{quote(model, safe='-._')}:generateContent"
    payload = {
        "system_instruction": {
            "parts": [{"text": TEMPLATES[template]["instructions"]}]
        },
        "contents": [
            {
                "role": "user",
                "parts": [{"text": prompt}],
            }
        ],
    }

    try:
        response = requests.post(
            url,
            headers={
                "x-goog-api-key": api_key,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=float(values.get("GEMINI_TIMEOUT_SECONDS", 30)),
        )
    except requests.Timeout as exc:
        raise ProviderError("The AI provider took too long to respond. Please try again.") from exc
    except requests.ConnectionError as exc:
        raise ProviderError("The app could not reach the Gemini API. Check the network connection.") from exc
    except requests.RequestException as exc:
        raise ProviderError("The Gemini request failed. Please retry or use mock mode.") from exc

    if response.status_code in {401, 403}:
        raise ProviderError("The Gemini API key was rejected. Check the local environment value.")
    if response.status_code == 429:
        raise ProviderError("The Gemini account is currently rate limited. Please wait and retry.")
    if response.status_code >= 500:
        raise ProviderError("The Gemini service is temporarily unavailable. Please try again.")
    if response.status_code >= 400:
        raise ProviderError("Gemini rejected the request. Check the configured model and try again.")

    try:
        data = response.json()
        parts = data["candidates"][0]["content"]["parts"]
        text = "\n".join(
            str(part["text"]).strip()
            for part in parts
            if str(part.get("text", "")).strip()
        )
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ProviderError("Gemini returned an unexpected response. Please try again.") from exc

    if not text:
        raise ProviderError("Gemini returned an empty response. Please try again.")
    return text
