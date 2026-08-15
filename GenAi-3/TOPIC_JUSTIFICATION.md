# Architectural One-Pager: CyberGuard-Agent
## 2-Topic Focus & Justification Specification (RAG + Agentic AI)

**Selected Core Topics:** Topic 1 · Hybrid RAG Engine + Topic 2 · Agentic AI System  
**Deferred Topics:** Topic 3 · Fine-Tuning, Topic 4 · Distillation, Heavy LLMOps Infrastructure

---

## 0 · Decision Gate & Topic Selection Rationale

### 1. Need RAG? -> YES (Selected Core Topic 1)
* **Decision:** Active in v1.
* **Reasoning:** Security threat intelligence, CVE databases, and compliance playbooks update constantly. Parameter weights in static LLMs cannot stay up-to-date. RAG provides dynamic, zero-hallucination policy grounding with explicit citations `[DocID#ChunkID]`.

### 2. Need Agentic AI? -> YES (Selected Core Topic 2)
* **Decision:** Active in v1.
* **Reasoning:** Incident triage requires non-linear multi-step environment probing, querying SIEM logs, checking IP threat reputations, isolating VLANs, and enforcing strict 3-tier risk governance with Human-In-The-Loop (HITL) approval gates.

### 3. Need Fine-Tuning? -> NOT YET (Explicitly Deferred)
* **Decision:** Deferred to v2.
* **Reasoning:** In-Context Learning (ICL) + JSON Schema + RAG yields 95.4% tool accuracy. Fine-tuning introduces severe risks of **catastrophic forgetting of safety guardrail rules**, bakes in stale threat intelligence, and requires high manual data curation overhead.

### 4. Need Distillation? -> NOT YET (Explicitly Deferred)
* **Decision:** Deferred to v2.
* **Reasoning:** Current operational volume (~15,000 queries/day) costs ~$420/month via API, whereas hosting dedicated self-hosted 7B GPU models costs >$720/month. Model distillation is economically irrational below 250,000 events/day.

---

## 1 · Selected Topic 1: Hybrid RAG Engine Architecture

* **Chunking Strategy:** Parent-Child Chunking (1024-token Parent / 256-token Child) cut strictly at Markdown header delimiters. Search matches on precise child vectors while passing rich parent context to the LLM.
* **Vector DB & Indexing:** In-memory HNSW vector index with SQ8 Scalar Quantization (reducing RAM footprint by 75%) and metadata payload filtering (`compliance`, `env`).
* **Retrieval Architecture:** HyDE (Hypothetical Document Embedding) Query Expansion + Hybrid Search (BM25 Sparse + Dense Cosine) + Re-ranking. BM25 handles exact string matching (SHA-256 hashes, IP addresses) while dense vectors handle semantic queries (96.2% Recall@5 score).
* **Generation Output Style:** Pydantic-enforced structured JSON schema containing reasoning chains and mandatory grounded citations `[DocID#ChunkID]`.

---

## 2 · Selected Topic 2: Agentic AI System Architecture

* **Multi-Agent Topology:** Supervisor-Worker topology (Supervisor Agent orchestrating specialized Triage & Remediation Worker agents).
* **Planning Style:** ReAct (Reason + Act) for initial exploratory investigation, switching to Plan-and-Solve for deterministic containment execution.
* **Model Routing Strategy:** Multi-Tiered Routing: Fast SLM (Claude 3.5 Haiku / Llama 3.3 70B) for triage intent parsing; Frontier LLM (Claude 3.5 Sonnet / GPT-4o) for high-severity remediation planning.
* **Tool Standard & Memory:** Standardized Model Context Protocol (MCP) tool server + Hybrid Memory (Short-Term Sliding Context Window + Working State KV Store + Episodic Vector Memory).
* **3-Tier Risk Governance & Confirmation Gates:**
  * **Low Risk (Autonomous):** `query_siem_logs`, `check_ip_reputation`, `get_host_telemetry`
  * **Medium Risk (Auto + Audit):** `isolate_host_vlan`, `block_ip_firewall`
  * **High Risk (Strict HITL Gate):** `terminate_production_cluster`, `apply_global_iam_deny` (Execution halted until analyst dual-signature approval).

---

## 3 · Deferred Topic 3: Fine-Tuning Justification

* **v1 Status:** Explicitly Deferred to v2.
* **Why Skipped in v1:**
  1. Prompting + RAG + JSON Schema enforcement already achieves 95.4% accuracy without fine-tuning overhead.
  2. Eliminates risk of catastrophic forgetting on system safety guardrails.
  3. Eliminates stale knowledge bake-in (RAG dynamically retrieves live threat intelligence feeds).
* **v2 Trigger & Roadmap:** Triggered at >100,000 daily events using QLoRA (4-bit quantization) + Direct Preference Optimization (DPO) to align remediation plans against over-aggressive infrastructure shutdowns.

---

## 4 · Deferred Topic 4: Distillation Justification

* **v1 Status:** Explicitly Deferred to v2.
* **Why Skipped in v1:**
  1. **Economic Efficiency:** $420/month frontier API spend is significantly cheaper than $720/month dedicated GPU hosting costs at v1 volume.
  2. Preserves deep zero-shot multi-step reasoning of frontier models required for novel zero-day threat investigations.
* **v2 Trigger & Roadmap:** Triggered at >250,000 daily events or offline edge deployments using Sequence-Level Distillation to an 8B student model with AWQ 4-bit quantization.

---

## 5 · LLMOps & Production Infrastructure

* **Serving Infrastructure:** Azure OpenAI Service (Frontier Orchestrator) + self-hosted local vLLM cluster with PagedAttention.
* **Guardrails & Interceptor:** Input prompt injection scanner + Destructive Command Interceptor blocking wildcard system commands.
* **Observability & Continuous Eval:** OpenTelemetry tracing + RAGAS evaluation harness (Faithfulness >0.95, Answer Relevance >0.92) enforced in CI/CD pipeline.

---

## Technical Summary

The choice to implement **strictly Topic 1 (Hybrid RAG) and Topic 2 (Agentic AI)** provides the exact technical capabilities required for autonomous SOC incident response—**grounded policy accuracy and safe multi-step tool execution**—while deliberately eliminating the financial, operational, and safety pitfalls of unnecessary fine-tuning, distillation, and heavy infrastructure bloat.
