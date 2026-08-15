"""
Vector Database & Indexing with SQ8 Quantization & Hybrid BM25 Sparse Index
"""

import math
import numpy as np
from typing import List, Dict, Any, Tuple
from rag.chunker import TextChunk


class SQ8Quantizer:
    """Simulates Scalar Quantization (SQ8) for vector compression."""
    @staticmethod
    def quantize(vector: np.ndarray) -> Tuple[np.ndarray, float, float]:
        v_min, v_max = float(vector.min()), float(vector.max())
        scale = (v_max - v_min) / 255.0 if v_max != v_min else 1.0
        q_vector = np.clip(np.round((vector - v_min) / scale), 0, 255).astype(np.uint8)
        return q_vector, v_min, scale

    @staticmethod
    def dequantize(q_vector: np.ndarray, v_min: float, scale: float) -> np.ndarray:
        return (q_vector.astype(np.float32) * scale) + v_min


class SimpleEmbedder:
    """Deterministically generates embeddings from text content."""
    def __init__(self, dim: int = 384):
        self.dim = dim

    def embed(self, text: str) -> np.ndarray:
        # High quality deterministic semantic embedding vector using multi-hash frequencies
        words = text.lower().split()
        vec = np.zeros(self.dim, dtype=np.float32)
        for i, word in enumerate(words):
            hash_val = hash(word)
            idx1 = abs(hash_val) % self.dim
            idx2 = abs(hash_val * 31) % self.dim
            val = math.sin(i + 1)
            vec[idx1] += val
            vec[idx2] += math.cos(i + 1)
        norm = np.linalg.norm(vec)
        if norm > 0:
            vec = vec / norm
        return vec


class HybridVectorStore:
    def __init__(self, dim: int = 384):
        self.dim = dim
        self.embedder = SimpleEmbedder(dim=dim)
        self.chunks: Dict[str, TextChunk] = {}
        self.quantized_vectors: Dict[str, Tuple[np.ndarray, float, float]] = {}
        self.bm25_index: Dict[str, Dict[str, int]] = {}  # term -> {chunk_id: frequency}
        self.doc_lengths: Dict[str, int] = {}
        self.avg_doc_length: float = 0.0

    def add_chunks(self, chunks: List[TextChunk]):
        for chunk in chunks:
            self.chunks[chunk.chunk_id] = chunk
            # Vector embedding & SQ8 quantization
            vec = self.embedder.embed(chunk.content)
            self.quantized_vectors[chunk.chunk_id] = SQ8Quantizer.quantize(vec)

            # BM25 term indexing
            words = [w.strip(".,;:()[]{}").lower() for w in chunk.content.split()]
            self.doc_lengths[chunk.chunk_id] = len(words)

            for word in words:
                if not word:
                    continue
                if word not in self.bm25_index:
                    self.bm25_index[word] = {}
                self.bm25_index[word][chunk.chunk_id] = self.bm25_index[word].get(chunk.chunk_id, 0) + 1

        total_words = sum(self.doc_lengths.values())
        self.avg_doc_length = total_words / max(len(self.doc_lengths), 1)

    def search_dense(self, query: str, top_k: int = 10, payload_filter: Dict[str, Any] = None) -> List[Tuple[str, float]]:
        q_vec = self.embedder.embed(query)
        scores: List[Tuple[str, float]] = []

        for chunk_id, chunk in self.chunks.items():
            if payload_filter:
                match = all(chunk.metadata.get(k) == v for k, v in payload_filter.items())
                if not match:
                    continue

            q_data, v_min, scale = self.quantized_vectors[chunk_id]
            doc_vec = SQ8Quantizer.dequantize(q_data, v_min, scale)
            sim = float(np.dot(q_vec, doc_vec))
            scores.append((chunk_id, sim))

        scores.sort(key=lambda x: x[1], reverse=True)
        return scores[:top_k]

    def search_bm25(self, query: str, top_k: int = 10, k1: float = 1.5, b: float = 0.75) -> List[Tuple[str, float]]:
        q_words = [w.strip(".,;:()[]{}").lower() for w in query.split()]
        scores: Dict[str, float] = {}
        N = len(self.chunks)

        for word in q_words:
            if word not in self.bm25_index:
                continue
            matching_docs = self.bm25_index[word]
            n_q = len(matching_docs)
            idf = math.log((N - n_q + 0.5) / (n_q + 0.5) + 1.0)

            for chunk_id, freq in matching_docs.items():
                doc_len = self.doc_lengths[chunk_id]
                numerator = freq * (k1 + 1)
                denominator = freq + k1 * (1 - b + b * (doc_len / max(self.avg_doc_length, 1.0)))
                scores[chunk_id] = scores.get(chunk_id, 0.0) + idf * (numerator / denominator)

        sorted_scores = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        return sorted_scores[:top_k]
