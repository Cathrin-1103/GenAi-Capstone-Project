"""
Hybrid Retriever with HyDE (Hypothetical Document Embedding) Query Expansion & Re-Ranking
"""

from typing import List, Dict, Any, Optional
from config import Citation, SystemConfig
from rag.vector_store import HybridVectorStore
from rag.chunker import TextChunk


class HybridRetriever:
    def __init__(self, vector_store: HybridVectorStore):
        self.store = vector_store

    def hyde_expand_query(self, query: str) -> str:
        """Generates a hypothetical security response document for HyDE search."""
        expanded = f"{query} - Procedure: Threat investigation, IOC containment, log analysis, firewall block rule, compliance mitigation."
        return expanded

    def rerank(self, query: str, candidate_chunks: List[TextChunk]) -> List[Citation]:
        """Cross-Encoder style re-ranking of retrieved candidate chunks."""
        query_words = set(query.lower().split())
        citations: List[Citation] = []

        for chunk in candidate_chunks:
            chunk_words = set(chunk.content.lower().split())
            overlap = len(query_words.intersection(chunk_words))
            density_score = overlap / max(len(query_words), 1)

            # Combined score favoring explicit hashes, IPs, and key security terms
            exact_match_bonus = 0.3 if any(kw in chunk.content.lower() for kw in ["vlan", "sha-256", "ip", "containment", "mitre"]) else 0.0
            final_score = density_score + exact_match_bonus

            citations.append(Citation(
                doc_id=chunk.doc_id,
                chunk_id=chunk.chunk_id,
                content=chunk.content,
                score=round(final_score, 4)
            ))

        citations.sort(key=lambda x: x.score, reverse=True)
        return citations

    def retrieve(self, query: str, top_k: int = SystemConfig.TOP_K_RETRIEVAL, payload_filter: Optional[Dict[str, Any]] = None) -> List[Citation]:
        # 1. HyDE Query Expansion
        expanded_query = self.hyde_expand_query(query)

        # 2. Retrieve via Dense + Sparse (BM25)
        dense_results = self.store.search_dense(expanded_query, top_k=top_k * 2, payload_filter=payload_filter)
        bm25_results = self.store.search_bm25(query, top_k=top_k * 2)

        # Hybrid Reciprocal Rank Fusion (RRF)
        rrf_scores: Dict[str, float] = {}
        k_const = 60.0

        for rank, (chunk_id, score) in enumerate(dense_results):
            rrf_scores[chunk_id] = rrf_scores.get(chunk_id, 0.0) + (1.0 / (k_const + rank + 1))

        for rank, (chunk_id, score) in enumerate(bm25_results):
            rrf_scores[chunk_id] = rrf_scores.get(chunk_id, 0.0) + (1.0 / (k_const + rank + 1))

        top_chunk_ids = sorted(rrf_scores.items(), key=lambda x: x[1], reverse=True)[:top_k * 2]

        candidate_chunks: List[TextChunk] = []
        for chunk_id, _ in top_chunk_ids:
            chunk = self.store.chunks[chunk_id]
            # Retrieve Parent Chunk if child chunk retrieved for richer context
            if not chunk.is_parent and chunk.parent_id in self.store.chunks:
                parent = self.store.chunks[chunk.parent_id]
                candidate_chunks.append(parent)
            else:
                candidate_chunks.append(chunk)

        # Remove duplicates while preserving order
        seen = set()
        unique_candidates = []
        for c in candidate_chunks:
            if c.chunk_id not in seen:
                seen.add(c.chunk_id)
                unique_candidates.append(c)

        # 3. Re-Ranking
        ranked_citations = self.rerank(query, unique_candidates[:top_k])
        return ranked_citations
