"""Guard rails around tool execution: allow-list, argument validation, size limits, never raises."""
import json

from agent.tools import TOOLS, ToolError

MAX_STEPS_DEFAULT = 8
MAX_TOOL_RESULT_CHARS = 6000
MAX_GOAL_CHARS = 500


def run_tool(db, name, args, max_chars=MAX_TOOL_RESULT_CHARS):
    """Execute an allow-listed read-only tool. Returns {'result': ...} or {'error': '...'} - never raises."""
    if name not in TOOLS:
        return {"error": f"Unknown tool '{name}'. Allowed tools: {', '.join(TOOLS)}"}
    fn, _desc, params, required = TOOLS[name]
    if not isinstance(args, dict):
        return {"error": "Tool arguments must be a JSON object."}
    extra = set(args) - set(params)
    if extra:
        return {"error": f"Unexpected argument(s): {', '.join(sorted(extra))}. Allowed: {', '.join(params) or 'none'}"}
    clean = {}
    for key, value in args.items():
        spec = params[key]
        if value is None or value == "":
            continue
        if not isinstance(value, str) or len(value) > 64:
            return {"error": f"Argument '{key}' must be a short string."}
        if "enum" in spec and value not in spec["enum"]:
            return {"error": f"Argument '{key}' must be one of: {', '.join(spec['enum'])}"}
        clean[key] = value
    missing = [r for r in required if r not in clean]
    if missing:
        return {"error": f"Missing required argument(s): {', '.join(missing)}"}
    try:
        result = fn(db, **clean)
    except ToolError as exc:
        return {"error": str(exc)}
    except Exception:       # a tool bug must not kill the agent run
        return {"error": "The tool failed unexpectedly."}
    text = json.dumps(result, default=str)
    if max_chars and len(text) > max_chars:
        if isinstance(result, dict) and isinstance(result.get("items"), list):
            items = result["items"]
            while items and len(json.dumps({**result, "items": items}, default=str)) > max_chars:
                items = items[: max(1, len(items) // 2)] if len(items) > 1 else []
            result = {**result, "items": items, "truncated": True, "shown": len(items),
                      "note": "Result too large; call again with a narrower filter (hostname, check, min_risk) to see the rest."}
        else:
            result = {"truncated": True, "preview": text[:max_chars], "note": "Result too large; ask a narrower question."}
    return {"result": result}