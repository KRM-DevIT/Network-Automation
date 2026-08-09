"""Deterministic mock mode and optional OpenAI Responses API mode."""

from __future__ import annotations

import os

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
    if requested not in {"auto", "mock", "openai"}:
        raise ProviderError("AI_PROVIDER must be auto, mock, or openai.")
    if requested == "auto":
        return "openai" if str(values.get("OPENAI_API_KEY", "")).strip() else "mock"
    return requested


def generate_response(prompt: str, template: str, settings: dict | None = None) -> dict:
    values = settings or os.environ
    if template not in TEMPLATES:
        raise ProviderError("The selected prompt template is not supported.")

    mode = selected_mode(values)
    if mode == "mock":
        return {"text": _mock_response(prompt, template), "mode": "mock"}
    return {"text": _openai_response(prompt, template, values), "mode": "openai"}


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


def _openai_response(prompt: str, template: str, values: dict) -> str:
    api_key = str(values.get("OPENAI_API_KEY", "")).strip()
    if not api_key:
        raise ProviderError("OpenAI mode requires OPENAI_API_KEY. Use mock or auto mode without a key.")

    try:
        from openai import (
            APIConnectionError,
            APIError,
            APITimeoutError,
            AuthenticationError,
            OpenAI,
            RateLimitError,
        )

        client = OpenAI(
            api_key=api_key,
            timeout=float(values.get("OPENAI_TIMEOUT_SECONDS", 30)),
        )
        response = client.responses.create(
            model=str(values.get("OPENAI_MODEL", "gpt-5.6-luna")),
            instructions=TEMPLATES[template]["instructions"],
            input=prompt,
        )
        text = response.output_text.strip()
        if not text:
            raise ProviderError("The provider returned an empty response. Please try again.")
        return text
    except ProviderError:
        raise
    except APITimeoutError as exc:
        raise ProviderError("The AI provider took too long to respond. Please try again.") from exc
    except AuthenticationError as exc:
        raise ProviderError("The OpenAI API key was rejected. Check the local environment value.") from exc
    except RateLimitError as exc:
        raise ProviderError("The OpenAI account is currently rate limited. Please wait and retry.") from exc
    except APIConnectionError as exc:
        raise ProviderError("The app could not reach the OpenAI API. Check the network connection.") from exc
    except APIError as exc:
        raise ProviderError("The OpenAI request failed. Please retry or use mock mode.") from exc

