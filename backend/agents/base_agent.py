import logging
from abc import ABC, abstractmethod
from typing import Any, Optional

import anthropic
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

try:
    import chromadb as _chromadb
except ImportError:
    _chromadb = None

from config import settings

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """
    WAT Framework — Agent layer.
    Provides Claude client, ChromaDB RAG retrieval, and retry logic.
    Subclasses orchestrate specific tools to complete a workflow cycle.
    """

    MODEL = "claude-sonnet-4-6"
    MAX_TOKENS = 4096

    def __init__(self):
        self._claude: Optional[anthropic.AsyncAnthropic] = None
        self._chroma = None

    @property
    def claude(self) -> anthropic.AsyncAnthropic:
        if self._claude is None:
            self._claude = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)
        return self._claude

    @property
    def chroma(self):
        if self._chroma is None:
            if _chromadb is None:
                raise RuntimeError("chromadb is not installed — RAG features unavailable")
            self._chroma = _chromadb.PersistentClient(path="./chroma_data")
        return self._chroma

    def get_collection(self, name: str):
        return self.chroma.get_or_create_collection(
            name=name,
            metadata={"hnsw:space": "cosine"},
        )

    async def rag_query(
        self,
        collection_name: str,
        query: str,
        n_results: int = 5,
    ) -> list[dict]:
        """Retrieve semantically similar documents from ChromaDB."""
        try:
            collection = self.get_collection(collection_name)
            results = collection.query(
                query_texts=[query],
                n_results=n_results,
            )
            docs = []
            for i, doc in enumerate(results["documents"][0]):
                docs.append({
                    "content": doc,
                    "metadata": results["metadatas"][0][i] if results["metadatas"] else {},
                    "distance": results["distances"][0][i] if results["distances"] else None,
                })
            return docs
        except Exception as e:
            logger.warning("RAG query failed for collection %s: %s", collection_name, e)
            return []

    def index_document(self, collection_name: str, doc_id: str, content: str, metadata: dict = None):
        """Index a document into ChromaDB for future RAG retrieval."""
        try:
            collection = self.get_collection(collection_name)
            collection.upsert(
                ids=[doc_id],
                documents=[content],
                metadatas=[metadata or {}],
            )
        except Exception as e:
            logger.warning("Failed to index document %s: %s", doc_id, e)

    @retry(
        retry=retry_if_exception_type(anthropic.RateLimitError),
        wait=wait_exponential(multiplier=1, min=4, max=60),
        stop=stop_after_attempt(4),
    )
    async def ask_claude(
        self,
        system: str,
        user_message: str,
        max_tokens: int = None,
    ) -> str:
        """Call Claude with retry on rate limit."""
        response = await self.claude.messages.create(
            model=self.MODEL,
            max_tokens=max_tokens or self.MAX_TOKENS,
            system=system,
            messages=[{"role": "user", "content": user_message}],
        )
        return response.content[0].text

    async def ask_claude_stream(
        self,
        system: str,
        messages: list[dict],
        max_tokens: int = None,
    ):
        """Stream Claude response for chat interfaces."""
        async with self.claude.messages.stream(
            model=self.MODEL,
            max_tokens=max_tokens or self.MAX_TOKENS,
            system=system,
            messages=messages,
        ) as stream:
            async for text in stream.text_stream:
                yield text
