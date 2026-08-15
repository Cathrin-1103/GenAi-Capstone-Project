"""
FastAPI Server for CyberGuard-Agent with /health Endpoint & REST API (Section 5.8)
"""

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Dict, Any, List, Optional
import os

from rag.chunker import HierarchicalChunker
from rag.vector_store import HybridVectorStore
from rag.retriever import HybridRetriever
from agent.tools import SecurityToolsRegistry
from agent.mcp_server import MCPServer
from agent.memory import HybridMemory
from agent.planner import AgentPlanner
from agent.supervisor import SupervisorAgent
from guardrails.safety import GuardrailShield
from llmops.evaluator import GoldenDatasetEvaluator


app = FastAPI(
    title="CyberGuard-Agent API & Dashboard",
    description="Autonomous SOC Incident Response & Threat Remediation API combining RAG and Agentic AI",
    version="1.0.0"
)

# Ensure static directory exists and mount static dashboard
os.makedirs("static", exist_ok=True)
app.mount("/dashboard", StaticFiles(directory="static", html=True), name="static")

@app.get("/")
def read_root():
    """Redirect or serve dashboard at root URL."""
    from fastapi.responses import FileResponse
    return FileResponse("static/index.html")


# Initialize RAG & Agentic System Components
chunker = HierarchicalChunker()
vector_store = HybridVectorStore()

# Seed default policy document
policy_doc = """
# Enterprise Incident Containment Playbook (SOC-POL-2026)
When a host shows ransomware behavior, assign it to Quarantine-VLAN immediately.
Block C2 IPs on perimeter firewall. Require Tier-2 HITL approval before terminating k8s-prod-cluster-01.
"""
vector_store.add_chunks(chunker.chunk_document("SOC-POL-2026", policy_doc))

retriever = HybridRetriever(vector_store)
tools_registry = SecurityToolsRegistry()
mcp_server = MCPServer(tools_registry)
memory = HybridMemory()
planner = AgentPlanner(retriever, mcp_server, memory)
supervisor = SupervisorAgent(planner, memory)
evaluator = GoldenDatasetEvaluator()


class IncidentRequest(BaseModel):
    alert_text: str
    approvals: Optional[Dict[str, bool]] = {}


class RAGQueryRequest(BaseModel):
    query: str
    top_k: Optional[int] = 3


@app.get("/health")
def health_check():
    """Section 5.8 Pre-Launch Checklist Health Endpoint."""
    return {
        "status": "healthy",
        "service": "CyberGuard-Agent",
        "vector_store_chunks": len(vector_store.chunks),
        "mcp_tools_count": len(mcp_server.list_tools()),
        "active_topics": ["Topic 1: RAG", "Topic 2: Agentic AI"]
    }


@app.post("/api/v1/incident/triage")
def triage_incident(req: IncidentRequest):
    """Processes an incoming incident alert through Guardrails, RAG, and Agentic Workflow."""
    # 1. Guardrail Input Sanitization
    sanitized_text, is_safe = GuardrailShield.sanitize_input(req.alert_text)
    if not is_safe:
        raise HTTPException(status_code=400, detail=sanitized_text)

    # 2. Multi-Agent Processing
    result = supervisor.process_incident(sanitized_text, user_approvals=req.approvals)
    return result


@app.post("/api/v1/rag/search")
def search_rag(req: RAGQueryRequest):
    """Performs HyDE Hybrid search over the security policy vector store."""
    citations = retriever.retrieve(req.query, top_k=req.top_k)
    return {
        "query": req.query,
        "citations": [c.model_dump() for c in citations]
    }


@app.get("/api/v1/eval/metrics")
def run_evaluation():
    """Runs Golden Dataset Evaluation loop and returns RAGAS quality scores."""
    eval_result = evaluator.run_evaluation(supervisor)
    return eval_result.model_dump()
