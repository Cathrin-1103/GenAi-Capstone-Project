"""
Supervisor-Worker Multi-Agent Orchestrator
"""

from typing import Dict, Any, List
from agent.planner import AgentPlanner, ReasoningPlan
from agent.memory import HybridMemory


class SupervisorAgent:
    def __init__(self, planner: AgentPlanner, memory: HybridMemory):
        self.planner = planner
        self.memory = memory

    def process_incident(self, alert_description: str, user_approvals: Dict[str, bool] = None) -> Dict[str, Any]:
        """Supervisor entrypoint for processing an incoming security incident alert."""
        self.memory.add_turn(role="user", content=alert_description)

        # 1. Delegate Triage & Planning to Agent Planner
        reasoning_plan: ReasoningPlan = self.planner.analyze_and_plan(alert_description)

        # 2. Execute plan through multi-agent worker pipeline
        execution_report = self.planner.execute_plan(reasoning_plan, hitl_approvals=user_approvals)

        # 3. Formulate final response
        citations_formatted = [c.format_citation() for c in reasoning_plan.citations]
        final_response_content = (
            f"{reasoning_plan.incident_analysis}\n"
            f"Grounded Citations Used: {' '.join(citations_formatted)}\n"
            f"{execution_report['summary']}"
        )
        self.memory.add_turn(role="assistant", content=final_response_content)

        return {
            "incident_analysis": reasoning_plan.incident_analysis,
            "citations": citations_formatted,
            "execution_steps": [s.model_dump() for s in reasoning_plan.steps],
            "execution_report": execution_report,
            "memory_summary": self.memory.get_working_state_summary()
        }
