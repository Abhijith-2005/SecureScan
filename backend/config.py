import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Config:
    secret_key: str = os.environ.get("SECRET_KEY", "dev-only-change-in-production")
    sqlite_db_path: str = os.environ.get("SQLITE_DB_PATH", "securescan.db")
    allowed_origin: str = os.environ.get("ALLOWED_ORIGIN", "http://localhost:3000")
    zap_base_url: str = os.environ.get("ZAP_BASE_URL", "http://127.0.0.1:8080")
    zap_api_key: str = os.environ.get("ZAP_API_KEY", "")
    zap_timeout_seconds: int = int(os.environ.get("ZAP_REQUEST_TIMEOUT", "30"))
    token_max_age_seconds: int = 86400
