"""
Configuration settings for CyberGuard-Agent (Pure RAG + Agentic AI System)
"""

from enum import Enum
from pydantic import BaseModel
from typing import Dict, Any, List, Optional


class ToolRiskLevel(str, Enum):
    LOW = "LOW"        # Autonomous execution
    MEDIUM = "MEDIUM"  # Auto-execution + Audit logging
    HIGH = "HIGH"      # Requires Human-In-The-Loop (HITL) confirmation gate


class SystemConfig:
    # RAG Settings
    PARENT_CHUNK_SIZE: int = 1024
    CHILD_CHUNK_SIZE: int = 256
    CHUNK_OVERLAP: int = 25
    VECTOR_DIM: int = 384
    TOP_K_RETRIEVAL: int = 5
    HYBRID_ALPHA: float = 0.5  # Weight between dense (0.5) and sparse (0.5) search

    # Agent Settings
    MAX_REASONING_STEPS: int = 10
    SLIDING_WINDOW_SIZE: int = 15

    # Target Project Focus
    CORE_TOPICS: List[str] = ["Topic 1: RAG", "Topic 2: Agentic AI"]


class Citation(BaseModel):
    doc_id: str
    chunk_id: str
    content: str
    score: float

    def format_citation(self) -> str:
        return f"[{self.doc_id}#{self.chunk_id}]"


class ToolDefinition(BaseModel):
    name: str
    description: str
    risk_level: ToolRiskLevel
    parameters: Dict[str, Any]
