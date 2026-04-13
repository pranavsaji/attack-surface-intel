import json
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import List

from auth import get_current_user
from models import User

router = APIRouter()


class ChatMessage(BaseModel):
    role: str  # "user" | "assistant"
    content: str


class ChatRequest(BaseModel):
    message: str
    history: List[ChatMessage] = []


@router.post("")
async def chat(
    req: ChatRequest,
    current_user: User = Depends(get_current_user),
):
    from agents.chat_agent import ChatAgent
    agent = ChatAgent()
    history = [{"role": m.role, "content": m.content} for m in req.history[-10:]]

    async def stream():
        try:
            async for chunk in agent.stream_response(req.message, history):
                yield f"data: {json.dumps({'text': chunk})}\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)})}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
