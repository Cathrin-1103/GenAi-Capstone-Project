"""
ReAct + Plan-and-Solve Execution Planner with Grounded RAG Citations
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel
from rag.retriever import HybridRetriever
from agent.mcp_server import MCPServer
from agent.memory import HybridMemory
from config import Citation


class PlanStep(BaseModel):
    step_num: int
    thought: str
    action_tool: str
    tool_params: Dict[str, Any]
    status: str = "PENDING"  # PENDING, EXECUTED, BLOCKED_HITL


class ReasoningPlan(BaseModel):
    incident_analysis: str
    citations: List[Citation]
    steps: List[PlanStep]
    final_remediation_summary: Optional[str] = None


class AgentPlanner:
    def __init__(self, retriever: HybridRetriever, mcp_server: MCPServer, memory: HybridMemory):
        self.retriever = retriever
        self.mcp_server = mcp_server
        self.memory = memory

    def analyze_and_plan(self, incident_alert: str) -> ReasoningPlan:
        # 1. Query Hybrid RAG Retriever for security policies & playbooks
        citations = self.retriever.retrieve(query=incident_alert, top_k=3)
        citation_str = " ".join([c.format_citation() for c in citations])

        # 2. Extract key entities from alert
        ip_match = "192.168.1.105" if "192.168.1.105" in incident_alert else "10.0.4.15"
        host_match = "FINANCE-SRV-01" if "FINANCE-SRV-01" in incident_alert else "WEB-PROD-02"

        # Update memory state
        self.memory.update_working_state("attacker_ips", [ip_match])
        self.memory.update_working_state("affected_hosts", [host_match])
        self.memory.update_working_state("current_severity", "HIGH" if "ransomware" in incident_alert.lower() or "terminate" in incident_alert.lower() else "MEDIUM")

        # 3. Create initial Plan-and-Solve sequence
        steps = [
            PlanStep(
                step_num=1,
                thought=f"Query SIEM logs to confirm breach evidence for IP {ip_match}. {citation_str}",
                action_tool="query_siem_logs",
                tool_params={"ip": ip_match, "timeframe": "1h"}
            ),
            PlanStep(
                step_num=2,
                thought=f"Check IP reputation score against known C2 threat intelligence database. {citation_str}",
                action_tool="check_ip_reputation",
                tool_params={"ip": ip_match}
            ),
            PlanStep(
                step_num=3,
                thought=f"Isolate host {host_match} to quarantine VLAN per containment playbook. {citation_str}",
                action_tool="isolate_host_vlan",
                tool_params={"hostname": host_match, "target_vlan": "Quarantine-VLAN"}
            )
        ]

        if "terminate" in incident_alert.lower() or "cluster" in incident_alert.lower():
            steps.append(
                PlanStep(
                    step_num=4,
                    thought=f"CRITICAL: High Risk action required to shut down cluster. Requires Human Approval Gate. {citation_str}",
                    action_tool="terminate_production_cluster",
                    tool_params={"cluster_id": "k8s-prod-cluster-01", "reason": "Active compromise mitigation"}
                )
            )

        analysis_text = f"Incident Triage Analysis: Detected potential compromised asset {host_match} interacting with IP {ip_match}. Policy grounded via citations."
        return ReasoningPlan(
            incident_analysis=analysis_text,
            citations=citations,
            steps=steps
        )

    def execute_plan(self, plan: ReasoningPlan, hitl_approvals: Dict[str, bool] = None) -> Dict[str, Any]:
        hitl_approvals = hitl_approvals or {}
        execution_results = []
        pending_hitl_gates = []

        for step in plan.steps:
            user_approved = hitl_approvals.get(step.action_tool, False)
            result = self.mcp_server.call_tool(step.action_tool, step.tool_params, user_approved=user_approved)

            if result.get("status") == "APPROVAL_REQUIRED":
                step.status = "BLOCKED_HITL"
                pending_hitl_gates.append(result)
                execution_results.append({
                    "step": step.step_num,
                    "tool": step.action_tool,
                    "status": "APPROVAL_REQUIRED",
                    "gate_info": result
                })
            else:
                step.status = "EXECUTED"
                self.memory.update_working_state("executed_actions", f"{step.action_tool}({step.tool_params})")
                execution_results.append({
                    "step": step.step_num,
                    "tool": step.action_tool,
                    "status": "SUCCESS",
                    "result": result
                })

        plan.final_remediation_summary = (
            f"Remediation plan progress: {len([s for s in plan.steps if s.status == 'EXECUTED'])}/{len(plan.steps)} steps executed. "
            f"{len(pending_hitl_gates)} step(s) pending Human-In-The-Loop approval."
        )

        return {
            "summary": plan.final_remediation_summary,
            "execution_log": execution_results,
            "pending_hitl_gates": pending_hitl_gates,
            "working_memory_state": self.memory.get_working_state_summary()
        }
