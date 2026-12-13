from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path
from typing import Optional, List, Union


class Settings(BaseSettings):
    """Forensic Platform Configuration Settings."""
    
    APP_NAME: str = "Multi-Vendor DVR/NVR Forensic Analysis Platform"
    APP_VERSION: str = "0.1.0"
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = False
    
    # API Documentation Security (disabled by default in production forensic environments)
    ENABLE_DOCS: bool = False
    
    # Cryptographic Secrets (Must be supplied via environment variables in production)
    SECRET_KEY: str = "forensic-platform-secret-key-must-be-changed-in-production-2026"
    JWT_SECRET: str = "forensic-jwt-signing-secret-key-change-in-production-2026"
    EVIDENCE_HMAC_SECRET: Optional[str] = "forensic-evidence-hmac-secret-change-in-production-2026"
    AUDIT_HMAC_SECRET: Optional[str] = "forensic-audit-log-hmac-seal-secret-change-in-production-2026"
    DB_ENCRYPTION_KEY: Optional[str] = "forensic-database-at-rest-encryption-key-2026"
    
    # Token & Session Configuration
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480  # 8 hours forensic examiner shift session
    
    # CORS Security Configuration
    CORS_ORIGINS: List[str] = [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:3000",
        "http://localhost:5173",
    ]
    
    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v
    
    # Forensic Evidence & Storage Paths Whitelist
    BASE_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent
    DATA_DIR: Path = BASE_DIR / "data"
    EVIDENCE_DIR: Path = BASE_DIR / "sample_evidence"
    EXPORT_DIR: Path = DATA_DIR / "exports"
    TEMP_DIR: Path = DATA_DIR / "temp"
    
    ALLOWED_EVIDENCE_DIRS: List[Path] = [
        BASE_DIR,
        BASE_DIR / "sample_evidence",
        DATA_DIR,
        Path.home() / "Downloads",
        Path.home() / "Downloads" / "SIH-TESTDATA",
        Path.home() / "Downloads" / "sample_evidence",
        Path.home() / "Desktop",
    ]
    
    @field_validator("ALLOWED_EVIDENCE_DIRS", mode="before")
    @classmethod
    def parse_allowed_evidence_dirs(cls, v: Union[str, List[Union[str, Path]]]) -> List[Path]:
        if isinstance(v, str) and not v.startswith("["):
            return [Path(d.strip()).resolve() for d in v.split(",") if d.strip()]
        if isinstance(v, list):
            return [Path(d).resolve() for d in v]
        return v
    
    # Database
    DATABASE_URL: str = f"sqlite:///{BASE_DIR}/data/forensics.db"
    
    # Hashing & Chunking Configuration
    HASH_CHUNK_SIZE: int = 1024 * 1024  # 1MB buffer for streaming hash calculation
    MAX_CARVE_CHUNK_SIZE: int = 4 * 1024 * 1024  # 4MB scan window
    
    # Logging
    LOG_LEVEL: str = "INFO"
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


settings = Settings()

# Ensure required storage directories exist
settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
settings.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
settings.EXPORT_DIR.mkdir(parents=True, exist_ok=True)
settings.TEMP_DIR.mkdir(parents=True, exist_ok=True)
