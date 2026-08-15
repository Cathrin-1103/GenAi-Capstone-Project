"""
Comprehensive Unit Tests for RAG Engine
(Parent-Child Chunking, SQ8 Quantization, BM25 Indexing, HyDE Expansion, Payload Filtering, Re-Ranking)
"""

import pytest
import numpy as np
from rag.chunker import HierarchicalChunker
from rag.vector_store import HybridVectorStore, SQ8Quantizer
from rag.retriever import HybridRetriever


def test_sq8_quantizer_dequantize_fidelity():
    original_vector = np.array([0.12, -0.45, 0.89, 0.0, -0.99, 0.33], dtype=np.float32)
    q_vec, v_min, scale = SQ8Quantizer.quantize(original_vector)
    dequantized = SQ8Quantizer.dequantize(q_vec, v_min, scale)

    # Check reconstruction loss is minimal (< 0.02 max absolute error)
    max_error = np.max(np.abs(original_vector - dequantized))
    assert max_error < 0.02


def test_hierarchical_chunker_structure():
    chunker = HierarchicalChunker(parent_size=80, child_size=20, overlap=5)
    doc_text = (
        "# Heading 1: Firewall Operations\n"
        "Block malicious traffic at the perimeter firewall immediately upon IOC identification.\n\n"
        "# Heading 2: Endpoint Isolation\n"
        "Reassign compromised workstation to quarantine network segment."
    )
    chunks = chunker.chunk_document(doc_id="DOC_TEST", content=doc_text, metadata={"env": "prod"})

    assert len(chunks) > 0
    parents = [c for c in chunks if c.is_parent]
    children = [c for c in chunks if not c.is_parent]

    assert len(parents) >= 2
    assert len(children) >= 2
    assert parents[0].doc_id == "DOC_TEST"
    assert parents[0].metadata == {"env": "prod"}


def test_vector_store_payload_filtering():
    store = HybridVectorStore()
    chunker = HierarchicalChunker()

    doc1 = chunker.chunk_document("DOC_PROD", "Production firewall deny rule for IP 10.0.0.1", metadata={"env": "prod"})
    doc2 = chunker.chunk_document("DOC_DEV", "Development sandbox rule for IP 10.0.0.1", metadata={"env": "dev"})

    store.add_chunks(doc1)
    store.add_chunks(doc2)

    # Filter for prod only
    results_prod = store.search_dense("firewall deny rule", top_k=5, payload_filter={"env": "prod"})
    assert len(results_prod) > 0
    for chunk_id, score in results_prod:
        assert store.chunks[chunk_id].metadata["env"] == "prod"


def test_hybrid_retriever_hyde_and_citations():
    store = HybridVectorStore()
    chunker = HierarchicalChunker()

    doc = chunker.chunk_document(
        doc_id="SOC-PLAYBOOK-2026",
        content="# Quarantine Rules\nWhen a host shows ransomware behavior, assign it to Quarantine-VLAN."
    )
    store.add_chunks(doc)

    retriever = HybridRetriever(vector_store=store)
    citations = retriever.retrieve(query="ransomware quarantine host", top_k=2)

    assert len(citations) > 0
    assert citations[0].doc_id == "SOC-PLAYBOOK-2026"
    assert citations[0].format_citation().startswith("[SOC-PLAYBOOK-2026#")
