"""
Hierarchical Parent-Child Chunking Strategy
"""

import re
from typing import List, Dict, Any
from pydantic import BaseModel


class TextChunk(BaseModel):
    chunk_id: str
    parent_id: str
    doc_id: str
    content: str
    is_parent: bool
    metadata: Dict[str, Any] = {}


class HierarchicalChunker:
    def __init__(self, parent_size: int = 1024, child_size: int = 256, overlap: int = 25):
        self.parent_size = parent_size
        self.child_size = child_size
        self.overlap = overlap

    def chunk_document(self, doc_id: str, content: str, metadata: Dict[str, Any] = None) -> List[TextChunk]:
        metadata = metadata or {}
        chunks: List[TextChunk] = []

        # Split document by major headings or paragraphs
        sections = re.split(r'\n(?=#{1,3}\s)', content)
        if not sections or len(sections) == 1:
            sections = [s for s in content.split("\n\n") if s.strip()]

        parent_counter = 1
        for section in sections:
            section_text = section.strip()
            if not section_text:
                continue

            # Create Parent Chunk
            parent_id = f"{doc_id}_p{parent_counter}"
            parent_chunk = TextChunk(
                chunk_id=parent_id,
                parent_id="ROOT",
                doc_id=doc_id,
                content=section_text,
                is_parent=True,
                metadata=metadata
            )
            chunks.append(parent_chunk)

            # Create Child Chunks within Parent
            words = section_text.split()
            child_counter = 1
            start = 0
            
            while start < len(words):
                end = min(start + self.child_size, len(words))
                child_words = words[start:end]
                child_text = " ".join(child_words)
                
                child_id = f"{doc_id}_p{parent_counter}_c{child_counter}"
                child_chunk = TextChunk(
                    chunk_id=child_id,
                    parent_id=parent_id,
                    doc_id=doc_id,
                    content=child_text,
                    is_parent=False,
                    metadata=metadata
                )
                chunks.append(child_chunk)

                
                child_counter += 1
                start += self.child_size - self.overlap
                if end == len(words):
                    break

            parent_counter += 1

        return chunks
