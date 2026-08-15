"""
Hybrid Stateful Memory: Short-Term Sliding Window + Working State KV + Long-Term Vector Memory
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel
from config import SystemConfig


class MemoryTurn(BaseModel):
    role: str
    content: str
    tool_calls: List[Dict[str, Any]] = []


class HybridMemory:
    def __init__(self, sliding_window_size: int = SystemConfig.SLIDING_WINDOW_SIZE):
        self.sliding_window_size = sliding_window_size
        self.conversation_history: List[MemoryTurn] = []
        self.working_state: Dict[str, Any] = {
            "incident_id": None,
            "affected_hosts": [],
            "attacker_ips": [],
            "current_severity": "LOW",
            "executed_actions": []
        }
        self.episodic_incident_store: List[Dict[str, Any]] = []

    def add_turn(self, role: str, content: str, tool_calls: List[Dict[str, Any]] = None):
        turn = MemoryTurn(role=role, content=content, tool_calls=tool_calls or [])
        self.conversation_history.append(turn)
        if len(self.conversation_history) > self.sliding_window_size:
            self.conversation_history.pop(0)

    def update_working_state(self, key: str, value: Any):
        if isinstance(self.working_state.get(key), list) and isinstance(value, list):
            self.working_state[key].extend(value)
            self.working_state[key] = list(set(self.working_state[key]))
        elif isinstance(self.working_state.get(key), list) and not isinstance(value, list):
            if value not in self.working_state[key]:
                self.working_state[key].append(value)
        else:
            self.working_state[key] = value

    def record_past_incident(self, incident_data: Dict[str, Any]):
        self.episodic_incident_store.append(incident_data)

    def get_working_state_summary(self) -> str:
        return (
            f"Active Incident ID: {self.working_state.get('incident_id')}\n"
            f"Affected Hosts: {', '.join(self.working_state.get('affected_hosts', []))}\n"
            f"Attacker IPs: {', '.join(self.working_state.get('attacker_ips', []))}\n"
            f"Current Severity: {self.working_state.get('current_severity')}\n"
            f"Actions Executed: {len(self.working_state.get('executed_actions', []))}"
        )
