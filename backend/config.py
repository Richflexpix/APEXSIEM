from pydantic_settings import BaseSettings
from pydantic import Field
from typing import Optional
from functools import lru_cache


class Settings(BaseSettings):
    # Core
    secret_key: str = Field(default="changeme", env="SECRET_KEY")
    admin_password: str = Field(default="ApexSIEM2024!", env="ADMIN_PASSWORD")
    log_level: str = Field(default="INFO", env="LOG_LEVEL")
    debug: bool = Field(default=False, env="DEBUG")

    # Storage
    data_dir: str = Field(default="./data", env="DATA_DIR")
    rules_dir: str = Field(default="./rules", env="RULES_DIR")
    certs_dir: str = Field(default="./certs", env="CERTS_DIR")
    max_events_stored: int = Field(default=5_000_000, env="MAX_EVENTS_STORED")
    retention_days: int = Field(default=90, env="RETENTION_DAYS")

    # Redis
    redis_url: str = Field(default="redis://localhost:6379", env="REDIS_URL")

    # Ingestion ports
    syslog_udp_port: int = Field(default=514, env="SYSLOG_UDP_PORT")
    syslog_tcp_port: int = Field(default=1514, env="SYSLOG_TCP_PORT")
    http_ingest_port: int = Field(default=8514, env="HTTP_INGEST_PORT")

    # GeoIP
    geoip_enabled: bool = Field(default=True, env="GEOIP_ENABLED")
    geoip_db_path: str = Field(default="./data/GeoLite2-City.mmdb", env="GEOIP_DB_PATH")

    # Threat Intel
    alienvault_otx_api_key: Optional[str] = Field(default=None, env="ALIENVAULT_OTX_API_KEY")
    virustotal_api_key: Optional[str] = Field(default=None, env="VIRUSTOTAL_API_KEY")
    abuseipdb_api_key: Optional[str] = Field(default=None, env="ABUSEIPDB_API_KEY")

    # Notifications
    smtp_host: Optional[str] = Field(default=None, env="SMTP_HOST")
    smtp_port: int = Field(default=587, env="SMTP_PORT")
    smtp_user: Optional[str] = Field(default=None, env="SMTP_USER")
    smtp_pass: Optional[str] = Field(default=None, env="SMTP_PASS")
    smtp_from: str = Field(default="apex-siem@localhost", env="SMTP_FROM")
    alert_email_to: Optional[str] = Field(default=None, env="ALERT_EMAIL_TO")

    slack_webhook_url: Optional[str] = Field(default=None, env="SLACK_WEBHOOK_URL")
    teams_webhook_url: Optional[str] = Field(default=None, env="TEAMS_WEBHOOK_URL")
    pagerduty_routing_key: Optional[str] = Field(default=None, env="PAGERDUTY_ROUTING_KEY")

    # LLM
    ollama_url: Optional[str] = Field(default=None, env="OLLAMA_URL")
    ollama_model: str = Field(default="llama3.2", env="OLLAMA_MODEL")

    # ClickHouse (optional — uses SQLite by default)
    storage_backend: str = Field(default="sqlite", env="STORAGE_BACKEND")
    clickhouse_host: str = Field(default="localhost", env="CLICKHOUSE_HOST")
    clickhouse_port: int = Field(default=8123, env="CLICKHOUSE_PORT")
    clickhouse_database: str = Field(default="apex", env="CLICKHOUSE_DATABASE")
    clickhouse_username: str = Field(default="default", env="CLICKHOUSE_USERNAME")
    clickhouse_password: str = Field(default="", env="CLICKHOUSE_PASSWORD")

    # MISP integration (optional)
    misp_url: Optional[str] = Field(default=None, env="MISP_URL")
    misp_api_key: Optional[str] = Field(default=None, env="MISP_API_KEY")

    # TAXII integration (optional)
    taxii_url: Optional[str] = Field(default=None, env="TAXII_URL")
    taxii_api_key: Optional[str] = Field(default=None, env="TAXII_API_KEY")
    taxii_collection_id: Optional[str] = Field(default=None, env="TAXII_COLLECTION_ID")

    # Multi-tenancy
    mssp_mode: bool = Field(default=False, env="MSSP_MODE")
    default_tenant_id: str = Field(default="default", env="DEFAULT_TENANT_ID")

    # JWT
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 480  # 8 hours

    class Config:
        env_file = ".env"
        case_sensitive = False


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
