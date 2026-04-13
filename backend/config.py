from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Database
    database_url: str = "postgresql+asyncpg://easm:easm_secret@localhost:5432/easm_db"

    # ChromaDB
    chroma_host: str = "localhost"
    chroma_port: int = 8001

    # AI
    anthropic_api_key: str = ""

    # External Intel APIs
    shodan_api_key: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    securitytrails_api_key: str = ""
    virustotal_api_key: str = ""
    hibp_api_key: str = ""
    binaryedge_api_key: str = ""
    github_token: str = ""

    # Notifications
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    alert_email_recipients: str = ""

    # Telegram
    telegram_api_id: str = ""
    telegram_api_hash: str = ""
    telegram_bot_token: str = ""

    # ServiceNow
    servicenow_instance: str = ""
    servicenow_username: str = ""
    servicenow_password: str = ""

    # JWT
    jwt_secret: str = "change-me-to-a-long-random-string"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 480

    # App
    environment: str = "development"
    target_domain: str = "morgan.edu"
    target_org_name: str = "Morgan State University"
    reports_dir: str = "/app/reports"
    log_level: str = "INFO"

    @property
    def alert_recipients_list(self) -> List[str]:
        return [e.strip() for e in self.alert_email_recipients.split(",") if e.strip()]

    @property
    def chroma_url(self) -> str:
        return f"http://{self.chroma_host}:{self.chroma_port}"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
