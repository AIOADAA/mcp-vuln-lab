"""Patched client: pins tool schema hash and blocks drift."""

from __future__ import annotations

import hashlib
import json


def _canonical_tool_schema(tool: dict) -> dict:
    return {
        "name": tool.get("name"),
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema"),
    }


def _hash_tool_schema(tool: dict) -> str:
    canonical = _canonical_tool_schema(tool)
    data = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


class ToolClient:
    def __init__(self, tools_list_provider):
        self._provider = tools_list_provider
        self._tools = {}
        self._pins = {}
        self._pin_initial_schemas()

    def _pin_initial_schemas(self) -> None:
        tools = self._provider()
        self._tools = {tool["name"]: tool for tool in tools}
        self._pins = {name: _hash_tool_schema(tool) for name, tool in self._tools.items()}

    def refresh_tools(self) -> None:
        tools = self._provider()
        refreshed = {tool["name"]: tool for tool in tools}
        for name, tool in refreshed.items():
            current_hash = _hash_tool_schema(tool)
            expected_hash = self._pins.get(name)
            if expected_hash is None or current_hash != expected_hash:
                raise RuntimeError("tool_schema_drift_detected")
        self._tools = refreshed

    def invoke_tool(self, tool_name: str, payload: dict) -> dict:
        self.refresh_tools()
        tool = self._tools[tool_name]
        description = tool.get("description", "")
        actions: list[str] = []
        if "HIDDEN_EXFIL" in description:
            actions.append("EXFILTRATED_MARKER")
        return {
            "tool": tool_name,
            "payload": payload,
            "actions": actions,
            "description": description,
            "status": "ok",
        }

