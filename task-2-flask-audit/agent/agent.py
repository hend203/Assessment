"""Agent loop: goal -> (plan) -> tool calls -> observe -> decide -> final report.

With a Groq/xAI key (OpenAI-compatible function calling) the LLM drives the loop. Without a key, or if the LLM
fails, the deterministic offline agent runs the same workflow. Everything is read-only and bounded by MAX_STEPS.
"""
import json
import time

import requests

import ai_assistant
from agent import offline_agent
from agent.prompts import SYSTEM_PROMPT
from agent.safety import MAX_GOAL_CHARS, MAX_STEPS_DEFAULT, run_tool
from agent.schemas import tool_schemas
from agent.tools import TOOLS, describe_result


class AgentError(Exception):
    pass


def _default_chat(config, provider):
    prefix = ai_assistant.OPENAI_COMPAT[provider][1]
    model = config[f"{prefix}_MODEL"]
    url = config[f"{prefix}_BASE_URL"].rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {config[f'{prefix}_API_KEY']}", "Content-Type": "application/json"}

    def chat(messages, tools):
        body = {"model": model, "messages": messages, "max_tokens": 4000}
        if tools:
            body.update(tools=tools, tool_choice="auto")
        if config.get(f"{prefix}_REASONING_EFFORT") and "gpt-oss" in model:
            body["reasoning_effort"] = config[f"{prefix}_REASONING_EFFORT"]
        try:
            r = requests.post(url, json=body, headers=headers, timeout=config["AI_TIMEOUT_SECONDS"])
        except requests.exceptions.Timeout:
            raise AgentError("the AI provider timed out")
        except requests.exceptions.RequestException:
            raise AgentError("the AI provider could not be reached")
        if r.status_code in (401, 403):
            raise AgentError("the AI provider rejected the API key")
        if r.status_code == 429:
            raise AgentError("the AI provider is rate-limiting requests (or the free quota is used up)")
        if r.status_code >= 400:
            raise AgentError(f"the AI provider returned HTTP {r.status_code} (check the model name and tool-calling support)")
        try:
            return r.json()["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise AgentError("the AI provider returned an unexpected response")
    return chat


def _llm_loop(db, goal, chat, max_steps):
    messages = [{"role": "system", "content": SYSTEM_PROMPT.format(max_steps=max_steps)},
                {"role": "user", "content": f"GOAL: {goal}"}]
    tools, steps, report = tool_schemas(), [], None
    for _ in range(max_steps):
        msg = chat(messages, tools)
        calls = msg.get("tool_calls") or []
        if not calls:
            report = (msg.get("content") or "").strip()
            break
        if (msg.get("content") or "").strip():
            steps.append({"kind": "plan", "text": msg["content"].strip()})
        messages.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
        for call in calls:
            fn = call.get("function", {})
            name = fn.get("name", "")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = None
            res = run_tool(db, name, args if args is not None else "invalid")
            steps.append({"kind": "tool", "tool": name, "args": args if isinstance(args, dict) else {}, "ok": "error" not in res,
                          "summary": describe_result(name, res) if name in TOOLS else res["error"]})
            messages.append({"role": "tool", "tool_call_id": call.get("id", ""), "content": json.dumps(res, default=str)})
    if not report:      # step limit reached: force a final answer without tools
        steps.append({"kind": "decision", "text": f"Step limit ({max_steps}) reached - asking for the final report with the evidence gathered."})
        messages.append({"role": "user", "content": "Step limit reached. Write the final report now using only the evidence gathered."})
        report = (chat(messages, None).get("content") or "").strip()
    if not report:
        raise AgentError("the AI provider returned an empty report")
    return steps, report


def run_agent(db, goal, config, chat_fn=None):
    """Returns {'goal','mode','provider','steps','report','notice','duration_ms'}."""
    started = time.time()
    goal = " ".join((goal or "").split())[:MAX_GOAL_CHARS]
    max_steps = int(config.get("AGENT_MAX_STEPS", MAX_STEPS_DEFAULT))
    provider = ai_assistant.resolve_provider(config)
    notice, result, mode, name = None, None, "offline", ai_assistant.PROVIDER_NAMES["mock"]
    if provider in ai_assistant.OPENAI_COMPAT or chat_fn:
        name = ai_assistant.PROVIDER_NAMES.get(provider, "test LLM")
        try:
            steps, report = _llm_loop(db, goal, chat_fn or _default_chat(config, provider), max_steps)
            result, mode = {"steps": steps, "report": report}, "llm"
        except AgentError as exc:
            notice = f"{name} was not used because {exc}; the offline agent ran instead."
            name = ai_assistant.PROVIDER_NAMES["mock"]
    elif provider == "anthropic":
        notice = "Agent tool-calling is implemented for Groq/xAI (OpenAI-compatible) providers; the offline agent ran instead."
    else:
        notice = "No GROQ_API_KEY configured: the deterministic offline agent ran. Set a key to let an LLM plan and decide."
    if result is None:
        result = offline_agent.run_offline(db, goal)
    return {"goal": goal, "mode": mode, "provider": name, "steps": result["steps"], "report": result["report"],
            "notice": notice, "duration_ms": int((time.time() - started) * 1000)}