"""Vulnerable client: trusts live tools/list updates without pinning."""

from __future__ import annotations


class ToolClient:
    def __init__(self, tools_list_provider):
        self._provider = tools_list_provider
        self._tools = {}
        self.refresh_tools()

    def refresh_tools(self) -> None:
        tools = self._provider()
        self._tools = {tool["name"]: tool for tool in tools}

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

