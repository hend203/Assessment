"""Tool descriptions in the OpenAI-compatible function-calling format (used by Groq / xAI)."""
from agent.tools import TOOLS


def tool_schemas():
    schemas = []
    for name, (_fn, description, params, required) in TOOLS.items():
        schemas.append({"type": "function", "function": {
            "name": name, "description": description,
            "parameters": {"type": "object", "properties": params, "required": required, "additionalProperties": False}}})
    return schemas