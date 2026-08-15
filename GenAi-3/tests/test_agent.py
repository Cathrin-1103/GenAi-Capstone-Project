"""
Comprehensive Unit Tests for Agentic AI Engine
(3-Tier Risk Tools, HITL Gate, Invalid Tool Handling, Memory Sliding Window, Supervisor Multi-Turn Flow)
"""

import pytest
from rag.chunker import HierarchicalChunker
from rag.vector_store import HybridVectorStore
from rag.retriever import HybridRetriever
from agent.tools import SecurityToolsRegistry
from agent.mcp_server import MCPServer
from agent.memory import HybridMemory
from agent.planner import AgentPlanner
from agent.supervisor import SupervisorAgent


def test_invalid_tool_and_error_handling():
    registry = SecurityToolsRegistry()

    # Non-existent tool call
    res_non_existent = registry.execute("non_existent_tool_xyz", {})
    assert res_non_existent["status"] == "error"
    assert "not found" in res_non_existent["message"].lower()


def test_tool_risk_tiers_and_hitl_gates():
    registry = SecurityToolsRegistry()

    # LOW Risk
    res_low = registry.execute("query_siem_logs", {"ip": "10.0.0.5", "timeframe": "1h"})
    assert res_low["status"] == "success"
    assert res_low["risk_level"] == "LOW"

    # MEDIUM Risk
    res_med = registry.execute("block_ip_firewall", {"ip": "10.0.0.5"})
    assert res_med["status"] == "success"
    assert res_med["risk_level"] == "MEDIUM"

    # HIGH Risk - Blocked without approval
    res_high = registry.execute("apply_global_iam_deny", {"account_id": "123456789"}, user_approved=False)
    assert res_high["status"] == "APPROVAL_REQUIRED"
    assert res_high["risk_level"] == "HIGH"

    # HIGH Risk - Executed with approval
    res_high_app = registry.execute("apply_global_iam_deny", {"account_id": "123456789"}, user_approved=True)
    assert res_high_app["status"] == "success"
    assert res_high_app["risk_level"] == "HIGH"


def test_memory_sliding_window_and_working_state():
    memory = HybridMemory(sliding_window_size=3)

    # Add 5 turns to test sliding window
    for i in range(5):
        memory.add_turn(role="user", content=f"Turn {i}")

    assert len(memory.conversation_history) == 3
    assert memory.conversation_history[0].content == "Turn 2"
    assert memory.conversation_history[-1].content == "Turn 4"

    # Update working state
    memory.update_working_state("affected_hosts", ["HOST-A"])
    memory.update_working_state("affected_hosts", ["HOST-B"])
    memory.update_working_state("current_severity", "CRITICAL")

    summary = memory.get_working_state_summary()
    assert "HOST-A" in summary
    assert "HOST-B" in summary
    assert "CRITICAL" in summary


def test_mcp_server_schema_list():
    registry = SecurityToolsRegistry()
    mcp_server = MCPServer(registry)

    tools = mcp_server.list_tools()
    assert len(tools) >= 7

    tool_names = [t["name"] for t in tools]
    assert "query_siem_logs" in tool_names
    assert "terminate_production_cluster" in tool_names

    # Check MCP schema structure
    first_tool = tools[0]
    assert "name" in first_tool
    assert "description" in first_tool
    assert "inputSchema" in first_tool


def test_supervisor_multi_agent_e2e():
    store = HybridVectorStore()
    chunker = HierarchicalChunker()
    doc = chunker.chunk_document("POL_01", "# Policy\nIsolate host FINANCE-SRV-01. Block C2 IP 192.168.1.105.")
    store.add_chunks(doc)

    retriever = HybridRetriever(store)
    registry = SecurityToolsRegistry()
    mcp_server = MCPServer(registry)
    memory = HybridMemory()
    planner = AgentPlanner(retriever, mcp_server, memory)
    supervisor = SupervisorAgent(planner, memory)

    alert = "Malware outbreak on FINANCE-SRV-01 connecting to IP 192.168.1.105. Requesting to terminate k8s-prod-cluster-01."

    # Phase 1: High risk blocked
    p1 = supervisor.process_incident(alert, user_approvals={})
    assert len(p1["execution_report"]["pending_hitl_gates"]) == 1

    # Phase 2: High risk approved
    p2 = supervisor.process_incident(alert, user_approvals={"terminate_production_cluster": True})
    assert len(p2["execution_report"]["pending_hitl_gates"]) == 0
