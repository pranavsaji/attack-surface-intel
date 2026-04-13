"""
Telegram channel monitor.
Polls cybercriminal Telegram channels for mentions of the target organization.
Uses Telegram Bot API for public channel monitoring.
"""
import logging
from typing import List, Dict
import httpx
from config import settings

logger = logging.getLogger(__name__)
TG_BASE = "https://api.telegram.org/bot{token}"

# Known cybercriminal/threat intel Telegram channels to monitor
MONITORED_CHANNELS = [
    # Add channel usernames or IDs here (public channels only via Bot API)
    # For private channels, MTProto via Telethon/Pyrogram is required
]


async def monitor_channels(keywords: List[str]) -> List[Dict]:
    """
    Check recent messages in monitored channels for keyword matches.
    Returns list of match dicts with channel, message_id, text snippet.
    """
    if not settings.telegram_bot_token:
        logger.info("TELEGRAM_BOT_TOKEN not configured — Telegram monitoring skipped")
        return []

    findings = []
    base_url = TG_BASE.format(token=settings.telegram_bot_token)

    async with httpx.AsyncClient(timeout=15.0) as client:
        for channel in MONITORED_CHANNELS:
            try:
                resp = await client.get(
                    f"{base_url}/getUpdates",
                    params={"chat_id": channel, "limit": 100},
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                for update in data.get("result", []):
                    msg = update.get("message", {}) or update.get("channel_post", {})
                    text = msg.get("text", "") or msg.get("caption", "")
                    if not text:
                        continue
                    matched = [kw for kw in keywords if kw.lower() in text.lower()]
                    if matched:
                        findings.append({
                            "channel": channel,
                            "message_id": msg.get("message_id"),
                            "text": text[:500],
                            "matched_keywords": matched,
                            "date": msg.get("date"),
                        })
            except Exception as e:
                logger.debug("Telegram channel %s error: %s", channel, e)

    logger.info("Telegram monitor: %d findings across %d channels", len(findings), len(MONITORED_CHANNELS))
    return findings
