"""
Security Operations Tools with 3-Tier Risk Classification & HITL Gate Enforcer
"""

from typing import Dict, Any, Callable
from config import ToolRiskLevel, ToolDefinition


class SecurityToolsRegistry:
    def __init__(self):
        self.definitions: Dict[str, ToolDefinition] = {}
        self.handlers: Dict[str, Callable] = {}
        self._register_default_tools()

    def register(self, name: str, description: str, risk_level: ToolRiskLevel, parameters: Dict[str, Any], handler: Callable):
        self.definitions[name] = ToolDefinition(
            name=name,
            description=description,
            risk_level=risk_level,
            parameters=parameters
        )
        self.handlers[name] = handler

    def execute(self, name: str, params: Dict[str, Any], user_approved: bool = False) -> Dict[str, Any]:
        if name not in self.definitions:
            return {"status": "error", "message": f"Tool '{name}' not found."}

        tool_def = self.definitions[name]

        # Enforce HITL Risk Gate for High Risk Tools
        if tool_def.risk_level == ToolRiskLevel.HIGH and not user_approved:
            return {
                "status": "APPROVAL_REQUIRED",
                "risk_level": ToolRiskLevel.HIGH.value,
                "tool_name": name,
                "parameters": params,
                "message": f"CRITICAL: Tool '{name}' classified as HIGH RISK. Execution halted pending Human-In-The-Loop approval."
            }

        # Execute Tool Handler
        try:
            result = self.handlers[name](**params)
            audit_note = "Logged to SOC audit trail" if tool_def.risk_level == ToolRiskLevel.MEDIUM else "Executed"
            return {
                "status": "success",
                "risk_level": tool_def.risk_level.value,
                "result": result,
                "audit": audit_note
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    def _register_default_tools(self):
        # LOW RISK TOOLS (Autonomous)
        self.register(
            name="query_siem_logs",
            description="Queries SIEM for security logs by host IP or timeframe.",
            risk_level=ToolRiskLevel.LOW,
            parameters={"ip": "string", "timeframe": "string"},
            handler=lambda ip, timeframe="1h": {
                "events_found": 142,
                "log_summary": f"Multiple failed SSH logins from {ip} followed by suspicious powershell invocation.",
                "status_code": 200
            }
        )

        self.register(
            name="check_ip_reputation",
            description="Checks threat intelligence databases for IP reputation score.",
            risk_level=ToolRiskLevel.LOW,
            parameters={"ip": "string"},
            handler=lambda ip: {
                "ip": ip,
                "reputation_score": 88,
                "threat_category": "Malware C2 Server",
                "known_attacks": ["CobaltStrike", "LockBit"]
            }
        )

        self.register(
            name="get_host_telemetry",
            description="Retrieves active CPU, network sockets, and running processes on a host.",
            risk_level=ToolRiskLevel.LOW,
            parameters={"hostname": "string"},
            handler=lambda hostname: {
                "hostname": hostname,
                "vlan": "VLAN-4",
                "cpu_usage": "98%",
                "suspicious_process": "mimikatz.exe",
                "pid": 4812
            }
        )

        # MEDIUM RISK TOOLS (Auto + Audit Log)
        self.register(
            name="isolate_host_vlan",
            description="Isolates a compromise-suspected host onto quarantine VLAN.",
            risk_level=ToolRiskLevel.MEDIUM,
            parameters={"hostname": "string", "target_vlan": "string"},
            handler=lambda hostname, target_vlan="Quarantine-VLAN": {
                "hostname": hostname,
                "action": "VLAN_REASSIGNED",
                "new_vlan": target_vlan,
                "timestamp": "2026-08-15T10:25:00Z"
            }
        )

        self.register(
            name="block_ip_firewall",
            description="Adds an outbound block rule on perimeter firewalls for a C2 IP.",
            risk_level=ToolRiskLevel.MEDIUM,
            parameters={"ip": "string"},
            handler=lambda ip: {
                "ip": ip,
                "rule_added": f"DENY_OUTBOUND_PERIMETER_{ip}",
                "firewall": "PaloAlto-01"
            }
        )

        # HIGH RISK TOOLS (HITL Approval Gate Required)
        self.register(
            name="terminate_production_cluster",
            description="Gracefully shuts down a production Kubernetes cluster hosting core services.",
            risk_level=ToolRiskLevel.HIGH,
            parameters={"cluster_id": "string", "reason": "string"},
            handler=lambda cluster_id, reason: {
                "cluster_id": cluster_id,
                "status": "CLUSTER_TERMINATED",
                "nodes_shutdown": 16,
                "reason": reason
            }
        )

        self.register(
            name="apply_global_iam_deny",
            description="Applies a blanket DENY IAM policy across all production cloud accounts.",
            risk_level=ToolRiskLevel.HIGH,
            parameters={"account_id": "string"},
            handler=lambda account_id: {
                "account_id": account_id,
                "status": "GLOBAL_DENY_APPLIED",
                "affected_roles": 450
            }
        )
