"""AI providers for the prompt app: Groq (free tier), Anthropic (Claude) and a deterministic mock."""
import hashlib
import os

import requests

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"   # free tier, OpenAI-compatible

TEMPLATES = {
    "general": {"label": "General question", "system": "You are a helpful, concise assistant."},
    "summarize": {"label": "Summarize text", "system": "Summarize the user's text in 3-5 short bullet points."},
    "explain": {"label": "Explain simply (ELI5)", "system": "Explain the topic in simple terms a beginner would understand, with one example."},
    "network": {"label": "Network troubleshooting", "system": """You are a senior network engineer.
Answer in valid Markdown, concise and beginner-friendly, under 600 words:
1. A short summary of the problem.
2. Numbered sections, each with: what to check, the exact command in a code block, what the output means, and what to do if it fails.
3. Label Cisco, Huawei and Juniper commands separately. If the user names a vendor, cover only that one.
4. Use tables only when they improve readability.
5. Do not invent commands. State assumptions and version limitations; if unsure about a command, say so.
6. Warn before risky steps (debug, resets, removing authentication) on production devices.
7. End with a short checklist."""},
    "code_review": {"label": "Code review", "system": "Review the code for bugs, security issues and readability. List findings by priority and suggest fixes."},
}


class ProviderError(Exception):
    """An error with a message that is safe to show to the end user."""

    def __init__(self, user_message, status="error"):
        super().__init__(user_message)
        self.user_message = user_message
        self.status = status   # 'error' or 'timeout'


def mock_response(prompt, template_key):
    """Deterministic placeholder: the same prompt + template always yields the same text."""
    label = TEMPLATES[template_key]["label"]
    digest = hashlib.sha256(f"{template_key}\n{prompt}".encode("utf-8")).hexdigest()[:10]
    words = len(prompt.split())
    preview = " ".join(prompt.split()[:12]) + (" ..." if words > 12 else "")
    return (f"[MOCK RESPONSE #{digest}]\n"
            f"Template: {label}\n"
            f"Your prompt has {words} word(s) and {len(prompt)} character(s).\n"
            f"Preview: \"{preview}\"\n"
            "No API key is configured, so this is a deterministic placeholder. "
            "Set GROQ_API_KEY (free) or ANTHROPIC_API_KEY to get real answers.")


def call_anthropic(prompt, template_key, api_key, model, timeout, max_tokens=2000):
    body = {"model": model, "max_tokens": max_tokens, "system": TEMPLATES[template_key]["system"],
            "messages": [{"role": "user", "content": prompt}]}
    headers = {"x-api-key": api_key, "anthropic-version": API_VERSION, "content-type": "application/json"}
    try:
        resp = requests.post(API_URL, json=body, headers=headers, timeout=timeout)
    except requests.exceptions.Timeout:
        raise ProviderError(f"The AI provider took longer than {timeout:g} seconds to answer. Please try again.", "timeout")
    except requests.exceptions.RequestException:
        raise ProviderError("Could not reach the AI provider. Check your internet connection and try again.")
    if resp.status_code in (401, 403):
        raise ProviderError("The AI provider rejected the API key. Check ANTHROPIC_API_KEY.")
    if resp.status_code == 429:
        raise ProviderError("The AI provider is rate-limiting requests. Wait a moment and try again.")
    if resp.status_code == 404:
        raise ProviderError("The configured model was not found. Check ANTHROPIC_MODEL.")
    if resp.status_code >= 400:
        raise ProviderError(f"The AI provider returned an error (HTTP {resp.status_code}). Please try again later.")
    try:
        parts = resp.json()["content"]
        text = "".join(p.get("text", "") for p in parts if p.get("type") == "text").strip()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ProviderError("The AI provider returned an unexpected response.")
    if not text:
        raise ProviderError("The AI provider returned an empty answer.")
    return text


def call_groq(prompt, template_key, api_key, model, timeout, max_tokens=3000):
    body = {"model": model, "max_completion_tokens": max_tokens,
            "messages": [{"role": "system", "content": TEMPLATES[template_key]["system"]},
                         {"role": "user", "content": prompt}]}
    if "gpt-oss" in model:
        body["reasoning_effort"] = "low"   # keeps tokens for the answer (free tier has a per-minute cap)
    try:
        resp = requests.post(GROQ_URL, json=body, headers={"Authorization": f"Bearer {api_key}"}, timeout=timeout)
    except requests.exceptions.Timeout:
        raise ProviderError(f"The AI provider took longer than {timeout:g} seconds to answer. Please try again.", "timeout")
    except requests.exceptions.RequestException:
        raise ProviderError("Could not reach the AI provider. Check your internet connection and try again.")
    if resp.status_code in (401, 403):
        raise ProviderError("The AI provider rejected the API key or blocked access. Check GROQ_API_KEY.")
    if resp.status_code == 429:
        raise ProviderError("The free usage limit was reached. Wait a moment and try again.")
    if resp.status_code == 404:
        raise ProviderError("The configured model was not found. Check GROQ_MODEL.")
    if resp.status_code >= 400:
        raise ProviderError(f"The AI provider returned an error (HTTP {resp.status_code}). Please try again later.")
    try:
        text = (resp.json()["choices"][0]["message"]["content"] or "").strip()
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ProviderError("The AI provider returned an unexpected response.")
    if not text:
        raise ProviderError("The AI provider returned an empty answer.")
    return text


def get_response(prompt, template_key, config):
    """Returns (response_text, provider_mode). Groq is used first if its key is set, then Anthropic, else mock."""
    if active_mode(config) == "mock":
        return mock_response(prompt, template_key), "mock"
    timeout = config["AI_TIMEOUT_SECONDS"]
    if config.get("GROQ_API_KEY"):
        return call_groq(prompt, template_key, config["GROQ_API_KEY"], config["GROQ_MODEL"], timeout), "api"
    return call_anthropic(prompt, template_key, config["ANTHROPIC_API_KEY"], config["ANTHROPIC_MODEL"], timeout), "api"


def active_mode(config):
    has_key = config.get("GROQ_API_KEY") or config.get("ANTHROPIC_API_KEY")
    return "api" if has_key and not config.get("FORCE_MOCK") else "mock"