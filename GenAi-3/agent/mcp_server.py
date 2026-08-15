"""
Model Context Protocol (MCP) Standardized Server Interface
"""

from typing import Dict, Any, List
from agent.tools import SecurityToolsRegistry


class MCPServer:
    """Standardized Model Context Protocol (MCP) tool server."""
    def __init__(self, tools_registry: SecurityToolsRegistry):
        self.registry = tools_registry

    def list_tools(self) -> List[Dict[str, Any]]:
        """Returns tool schema definitions in standardized MCP format."""
        tools_list = []
        for name, tool in self.registry.definitions.items():
            tools_list.append({
                "name": tool.name,
                "description": tool.description,
                "risk_level": tool.risk_level.value,
                "inputSchema": {
                    "type": "object",
                    "properties": tool.parameters,
                    "required": list(tool.parameters.keys())
                }
            })
        return tools_list

    def call_tool(self, tool_name: str, arguments: Dict[str, Any], user_approved: bool = False) -> Dict[str, Any]:
        """Dispatches tool invocation requests through the risk gate."""
        return self.registry.execute(tool_name, arguments, user_approved=user_approved)
