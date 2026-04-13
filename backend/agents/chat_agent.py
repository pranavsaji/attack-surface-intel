import logging
from typing import AsyncGenerator

from agents.base_agent import BaseAgent
from config import settings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an AI security analyst assistant for {org_name}.
You have access to the organization's live attack surface data, dark web intelligence, vulnerabilities, and brand threat findings.
Answer questions concisely and precisely. When referencing assets or findings, cite specific values (IPs, domains, CVE IDs).
If asked about remediation, provide actionable steps. Do not speculate beyond the data provided.
Context from the platform is provided below each user question — use it to ground your answers."""


class ChatAgent(BaseAgent):
    """
    RAG-powered conversational AI analyst.
    Retrieves relevant context from ChromaDB (assets, vulns, alerts)
    and streams Claude responses via SSE.
    """

    COLLECTIONS = ["assets", "vulnerabilities", "darkweb_alerts", "brand_alerts"]

    async def stream_response(
        self,
        user_message: str,
        conversation_history: list[dict],
    ) -> AsyncGenerator[str, None]:
        context = await self._gather_context(user_message)

        system = SYSTEM_PROMPT.format(org_name=settings.target_org_name)
        if context:
            system += f"\n\n=== PLATFORM CONTEXT ===\n{context}\n=== END CONTEXT ==="

        messages = conversation_history + [{"role": "user", "content": user_message}]

        async for chunk in self.ask_claude_stream(system=system, messages=messages):
            yield chunk

    async def _gather_context(self, query: str) -> str:
        """Retrieve relevant documents from all ChromaDB collections."""
        context_parts = []
        for collection in self.COLLECTIONS:
            try:
                docs = await self.rag_query(collection, query, n_results=3)
                if docs:
                    section = f"[{collection.upper()}]\n" + "\n".join(
                        f"- {d['content'][:300]}" for d in docs
                    )
                    context_parts.append(section)
            except Exception as e:
                logger.debug("RAG query failed for %s: %s", collection, e)

        return "\n\n".join(context_parts)

    async def index_asset(self, asset_id: int, value: str, tech_stack: dict, risk_score: float):
        """Index an asset record into ChromaDB for future RAG retrieval."""
        content = (
            f"Asset {value} | Risk Score: {risk_score} | "
            f"Tech Stack: {', '.join(f'{k} {v}' for k, v in (tech_stack or {}).items())}"
        )
        self.index_document(
            collection_name="assets",
            doc_id=f"asset_{asset_id}",
            content=content,
            metadata={"asset_id": str(asset_id), "value": value, "risk_score": str(risk_score)},
        )

    async def index_alert(self, alert_id: int, category: str, source: str, context: str):
        """Index a dark web alert into ChromaDB."""
        content = f"Dark Web Alert [{category}] from {source}: {context or 'No context'}"
        self.index_document(
            collection_name="darkweb_alerts",
            doc_id=f"dw_alert_{alert_id}",
            content=content,
            metadata={"alert_id": str(alert_id), "category": category},
        )
