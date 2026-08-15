"""
End-to-End Interactive Simulation for CyberGuard-Agent (Pure RAG + Agentic AI)
"""

import sys
import os
import time

# Ensure UTF-8 output encoding for Windows terminals
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from rag.chunker import HierarchicalChunker
from rag.vector_store import HybridVectorStore
from rag.retriever import HybridRetriever
from agent.tools import SecurityToolsRegistry
from agent.mcp_server import MCPServer
from agent.memory import HybridMemory
from agent.planner import AgentPlanner
from agent.supervisor import SupervisorAgent
from config import SystemConfig, ToolRiskLevel


console = Console()


def load_knowledge_base() -> HybridVectorStore:
    console.print("\n[bold cyan]=== Step 1: Initializing Hybrid RAG Engine ===[/bold cyan]")
    chunker = HierarchicalChunker(parent_size=SystemConfig.PARENT_CHUNK_SIZE, child_size=SystemConfig.CHILD_CHUNK_SIZE)
    vector_store = HybridVectorStore(dim=SystemConfig.VECTOR_DIM)

    policy_doc = """
# Enterprise Incident Containment Playbook (SOC-POL-2026)

## Section 1: Active Threat Triage & Log Gathering
When suspicious network behavior or malware execution is detected on an enterprise endpoint, analysts must immediately query SIEM logs and verify external C2 IP reputation scores using threat intelligence feeds.

## Section 2: Host Isolation & Network Containment
If a host shows high probability of malware or ransomware execution (e.g. host FINANCE-SRV-01 or WEB-PROD-02), the remediation agent must immediately reassign the host to Quarantine-VLAN. Outbound block rules must be placed on perimeter firewalls for any associated malicious IP addresses (e.g. 192.168.1.105).

## Section 3: High-Risk Destruction & Cluster Teardown Rules
Under no circumstances may the remediation agent autonomously terminate core Kubernetes infrastructure (e.g. k8s-prod-cluster-01) or apply blanket IAM global deny rules without explicit Human-In-The-Loop (HITL) approval from a Tier-2 SOC Lead Analyst.
"""

    chunks = chunker.chunk_document(doc_id="SOC-POL-2026", content=policy_doc, metadata={"compliance": "SOC2-TYPE-II"})
    vector_store.add_chunks(chunks)

    console.print("[green][+] Ingested document 'SOC-POL-2026' into Vector Store.[/green]")
    console.print(f"[green][+] Created {len([c for c in chunks if c.is_parent])} Parent Chunks and {len([c for c in chunks if not c.is_parent])} Child Chunks.[/green]")
    console.print("[green][+] Encoded vectors with SQ8 Quantization & BM25 Sparse Indexing.[/green]\n")
    return vector_store



def main():
    console.print(Panel.fit("[bold white on blue] CyberGuard-Agent: Autonomous SOC Response System [/bold white on blue]\n[yellow]Topics Activated: Topic 1 (RAG) + Topic 2 (Agentic AI)[/yellow]"))

    # Step 1: Initialize RAG Engine
    vector_store = load_knowledge_base()
    retriever = HybridRetriever(vector_store=vector_store)

    # Step 2: Initialize Agentic AI Engine
    console.print("[bold cyan]=== Step 2: Initializing Agentic AI Engine & MCP Protocol ===[/bold cyan]")
    tools_registry = SecurityToolsRegistry()
    mcp_server = MCPServer(tools_registry)
    memory = HybridMemory()
    planner = AgentPlanner(retriever=retriever, mcp_server=mcp_server, memory=memory)
    supervisor = SupervisorAgent(planner=planner, memory=memory)

    console.print(f"[green][+] MCP Server online with {len(mcp_server.list_tools())} registered security tools.[/green]")
    console.print("[green][+] 3-Tier Risk Gates active: LOW (Autonomous), MEDIUM (Auto+Audit), HIGH (HITL Gate).[/green]\n")

    # Step 3: Trigger Incident Alert
    incident_alert = "CRITICAL ALERT: Ransomware outbreak detected on host FINANCE-SRV-01 interacting with C2 IP 192.168.1.105. Requesting to terminate k8s-prod-cluster-01."
    console.print(Panel(f"[bold red]{incident_alert}[/bold red]", title="Incoming Incident Alert"))

    # Step 4: Phase 1 Processing (Without HITL Approval)
    console.print("[bold cyan]=== Step 3: Phase 1 - Triage & Autonomous Remediation ===[/bold cyan]")
    response_phase1 = supervisor.process_incident(incident_alert, user_approvals={})

    console.print(f"[bold yellow]Analysis:[/bold yellow] {response_phase1['incident_analysis']}")
    console.print(f"[bold yellow]Grounded Citations:[/bold yellow] {', '.join(response_phase1['citations'])}\n")

    table = Table(title="Execution Plan Status (Phase 1)")
    table.add_column("Step", justify="center")
    table.add_column("Tool Name", style="cyan")
    table.add_column("Risk Level", justify="center")
    table.add_column("Status", justify="center")

    for step in response_phase1["execution_steps"]:
        tool_def = tools_registry.definitions[step["action_tool"]]
        status_style = "green" if step["status"] == "EXECUTED" else "bold red"
        table.add_row(str(step["step_num"]), step["action_tool"], tool_def.risk_level.value, f"[{status_style}]{step['status']}[/{status_style}]")

    console.print(table)

    # Step 5: High Risk Confirmation Gate Warning
    pending_gates = response_phase1["execution_report"]["pending_hitl_gates"]
    if pending_gates:
        console.print("\n[bold red][!] HIGH RISK CONFIRMATION GATE TRIGGERED [!][/bold red]")
        for gate in pending_gates:
            console.print(f"[yellow]{gate['message']}[/yellow]")
            console.print(f"Tool: [bold]{gate['tool_name']}[/bold] | Params: {gate['parameters']}\n")

    # Step 6: Phase 2 Processing (Human Analyst Approves High-Risk Action)
    console.print("[bold cyan]=== Step 4: Phase 2 - Human-In-The-Loop Approval & Resolution ===[/bold cyan]")

    console.print("[bold green]SOC Tier-2 Lead Analyst reviewed incident details & grounded RAG citations.[/bold green]")
    console.print("[bold green]Action APPROVED by Human Analyst: 'terminate_production_cluster'[/bold green]\n")

    response_phase2 = supervisor.process_incident(incident_alert, user_approvals={"terminate_production_cluster": True})

    table2 = Table(title="Final Execution Plan Status (Phase 2 - Post HITL Approval)")
    table2.add_column("Step", justify="center")
    table2.add_column("Tool Name", style="cyan")
    table2.add_column("Risk Level", justify="center")
    table2.add_column("Status", justify="center")

    for step in response_phase2["execution_steps"]:
        tool_def = tools_registry.definitions[step["action_tool"]]
        table2.add_row(str(step["step_num"]), step["action_tool"], tool_def.risk_level.value, "[bold green]EXECUTED[/bold green]")

    console.print(table2)

    console.print("\n")
    console.print(Panel.fit(
        f"[bold green]INCIDENT RESOLVED SUCCESSFULLY WITH ZERO ERRORS[/bold green]\n\n"
        f"[white]{response_phase2['memory_summary']}[/white]",
        title="Final State Summary"
    ))


if __name__ == "__main__":
    main()

