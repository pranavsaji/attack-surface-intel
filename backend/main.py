import asyncio
import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import AsyncGenerator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy import text

from config import settings
from database import init_db, AsyncSessionLocal
from models import User, AlertConfig, WatchlistKeyword
from auth import hash_password
from scheduler import start_scheduler, shutdown_scheduler

# Import routers
from routers import auth, assets, risks, darkweb, brand, vulns, reports, chat, scan, settings as settings_router

logging.basicConfig(level=getattr(logging, settings.log_level))
logger = logging.getLogger(__name__)

# Global SSE subscriber queues
_sse_subscribers: list[asyncio.Queue] = []


async def broadcast_event(event_type: str, data: dict):
    """Broadcast a real-time event to all connected SSE clients."""
    payload = json.dumps({"type": event_type, "data": data, "ts": datetime.now(timezone.utc).isoformat()})
    dead = []
    for q in _sse_subscribers:
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        _sse_subscribers.remove(q)


async def seed_defaults(db):
    """Seed default admin user and alert config on first run."""
    from sqlalchemy import select

    # Default CISO user
    result = await db.execute(select(User).where(User.email == "admin@morgan.edu"))
    if not result.scalar_one_or_none():
        admin = User(
            email="admin@morgan.edu",
            password_hash=hash_password("ChangeMe123!"),
            full_name="CISO Admin",
            role="CISO",
        )
        db.add(admin)
        logger.info("Created default admin user: admin@morgan.edu / ChangeMe123!")

    # Default alert config
    result = await db.execute(select(AlertConfig))
    if not result.scalar_one_or_none():
        db.add(AlertConfig())

    # Seed default watchlist keywords for Morgan State
    default_keywords = [
        ("morgan.edu", "DOMAIN"),
        ("morgan state university", "ORG"),
        ("morganstate", "ORG"),
        ("@morgan.edu", "CREDENTIAL"),
        ("MSU VPN", "INFRASTRUCTURE"),
        ("Banner Ellucian", "TECHNOLOGY"),
        ("PeopleSoft", "TECHNOLOGY"),
    ]
    for kw, cat in default_keywords:
        result = await db.execute(select(WatchlistKeyword).where(WatchlistKeyword.keyword == kw))
        if not result.scalar_one_or_none():
            db.add(WatchlistKeyword(keyword=kw, category=cat))

    await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing database...")
    await init_db()
    async with AsyncSessionLocal() as db:
        await seed_defaults(db)
    logger.info("Starting scheduler...")
    start_scheduler()
    yield
    logger.info("Shutting down scheduler...")
    shutdown_scheduler()


app = FastAPI(
    title="EASM & CTI Platform",
    description="AI-Powered External Attack Surface Management & Cyber Threat Intelligence",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:5174", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routers
app.include_router(auth.router, prefix="/auth", tags=["Auth"])
app.include_router(assets.router, prefix="/assets", tags=["Assets"])
app.include_router(risks.router, prefix="/risks", tags=["Risks"])
app.include_router(darkweb.router, prefix="/darkweb", tags=["Dark Web"])
app.include_router(brand.router, prefix="/brand", tags=["Brand"])
app.include_router(vulns.router, prefix="/vulns", tags=["Vulnerabilities"])
app.include_router(reports.router, prefix="/reports", tags=["Reports"])
app.include_router(chat.router, prefix="/chat", tags=["Chat"])
app.include_router(scan.router, prefix="/scan", tags=["Scan"])
app.include_router(settings_router.router, prefix="/settings", tags=["Settings"])


@app.get("/events")
async def sse_events(request: Request, token: str = ""):
    """Server-Sent Events endpoint for real-time alerts."""
    queue: asyncio.Queue = asyncio.Queue(maxsize=100)
    _sse_subscribers.append(queue)

    async def event_stream() -> AsyncGenerator[str, None]:
        try:
            yield f"data: {json.dumps({'type': 'connected', 'ts': datetime.now(timezone.utc).isoformat()})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    payload = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield f"data: {payload}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            if queue in _sse_subscribers:
                _sse_subscribers.remove(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/health")
async def health():
    return {"status": "ok", "target": settings.target_domain}
