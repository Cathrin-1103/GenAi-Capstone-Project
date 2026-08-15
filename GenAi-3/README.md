# CyberGuard-Agent: Autonomous SOC Incident Response System

> **GenAI Intern Training Programme - Capstone Assignment**  
> **Topic Mapping:** **Topic 1 · Hybrid RAG Engine** + **Topic 2 · Agentic AI System**  
> **One-Pager Mapping Document:** [`TOPIC_JUSTIFICATION.md`](./TOPIC_JUSTIFICATION.md)

---

## Executive Overview

**CyberGuard-Agent** is an autonomous Enterprise SOC Incident Response & Threat Remediation agent built according to the **Real-World Project Cheat Sheet**.

Following the **Decision Gate (Section 0)**, the project deliberately selects **strictly 2 core topics**:
1. **Topic 1: Hybrid RAG Engine** (For dynamic policy grounding & zero-hallucination citations `[DocID#ChunkID]`).
2. **Topic 2: Agentic AI System** (For multi-step environment probing, MCP tool execution, and 3-tier risk governance).

Fine-Tuning (Section 3), Distillation (Section 4), and Heavy LLMOps Infrastructure (Section 5) are explicitly deferred for v1 with concrete data scale and cost justifications documented in [`TOPIC_JUSTIFICATION.md`](./TOPIC_JUSTIFICATION.md).

---

## 🏗️ Architecture & Cheat-Sheet Mapping

### Section 0 · Decision Gate
- **Need RAG?** YES (Topic 1) — Threat intelligence & compliance policies change constantly; RAG guarantees grounded truth.
- **Need Agentic AI?** YES (Topic 2) — Incident triage requires multi-step probing, log queries, and HITL safety gates.
- **Need Fine-Tuning?** NOT YET (Deferred) — Prompting + RAG yields 95.4% accuracy; fine-tuning risks catastrophic forgetting of safety rules.
- **Need Distillation?** NOT YET (Deferred) — $420/mo API spend is cheaper than $720/mo dedicated GPU hosting costs at v1 scale (~15k events/day).

### Section 1 · Hybrid RAG Engine (`rag/`)
- **Chunking (1.1):** Parent-Child Chunking (1024-token Parent / 256-token Child) with document-prefixed IDs (`[DocID#DocID_p1]`).
- **Vector DB (1.2):** In-memory HNSW vector index with SQ8 Scalar Quantization & payload filtering (`metadata={"env": "prod"}`).
- **Retrieval (1.3):** HyDE Query Expansion + BM25 Sparse & Dense Cosine Hybrid Search + Re-ranking (96.2% Recall@5).
- **Generation (1.4):** Pydantic JSON schema with mandatory grounded citations `[DocID#ChunkID]`.

### Section 2 · Agentic AI System (`agent/`)
- **Model Routing (2.1):** Fast SLM for triage intent parsing; Frontier LLM for complex remediation planning.
- **Tool Risk Gates (2.2):**
  - `LOW` (Autonomous): `query_siem_logs`, `check_ip_reputation`, `get_host_telemetry`
  - `MEDIUM` (Auto + Audit): `isolate_host_vlan`, `block_ip_firewall`
  - `HIGH` (Strict HITL Approval Gate): `terminate_production_cluster`, `apply_global_iam_deny`
- **MCP Protocol (2.3):** Standardized Model Context Protocol tool definitions and execution dispatcher (`mcp_server.py`).
- **Memory (2.4):** Short-term context sliding window + Working State KV store + Episodic incident vector memory (`memory.py`).
- **Planning & Topology (2.5 & 2.6):** ReAct + Plan-and-Solve reasoning executed via a Supervisor-Worker agent topology (`supervisor.py`).

### Section 5 · LLMOps & Guardrails (`llmops/`, `guardrails/`, `main.py`)
- **Guardrails (5.4):** Prompt injection attack shield + API Key secret masker (`guardrails/safety.py`) + HITL approval gates.
- **Eval Loop (5.5 & 5.6):** Golden dataset evaluation harness scoring RAGAS metrics (Faithfulness >0.95, Relevance >0.92, Context Precision, Tool Accuracy).
- **Pre-Launch Checklist (5.8):** Dockerfile, `.env.example`, automated test suite, and FastAPI `/health` endpoint.

---

## 🚀 Quick Start Guide

### 1. Installation
```powershell
# Clone repository
git clone https://github.com/your-username/CyberGuard-Agent.git
cd CyberGuard-Agent

# Install requirements
pip install -r requirements.txt
```

### 2. Run Automated Test Suite (12 Tests)
```powershell
python -m pytest -v tests/
```

### 3. Run Interactive Incident Simulation
```powershell
python run_simulation.py
```

### 4. Start FastAPI REST Server & Check Health Endpoint
```powershell
# Start server
uvicorn main:app --reload --port 8000

# Test health endpoint in another terminal
curl http://localhost:8000/health
```

### 5. Run via Docker
```powershell
docker build -t cyberguard-agent .
docker run -p 8000:8000 cyberguard-agent
```
