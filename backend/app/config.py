"""
Project Aegis - Configuration Module
Central configuration for the portable log analysis tool.
"""

import os
from pathlib import Path
from pydantic import BaseModel


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RULES_DIR = BASE_DIR / "app" / "detection" / "rules"
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = DATA_DIR / "aegis.duckdb"
GEOIP_PATH = DATA_DIR / "GeoLite2-City.mmdb"

# Ensure directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
RULES_DIR.mkdir(parents=True, exist_ok=True)


class AegisConfig(BaseModel):
    """Main configuration for the Aegis engine."""
    app_name: str = "Project Aegis"
    version: str = "1.0.0"
    debug: bool = False

    # Database
    db_path: str = str(DB_PATH)
    max_memory: str = "4GB"  # DuckDB memory limit

    # Ingestion
    max_upload_size_mb: int = 2048
    batch_size: int = 10000  # Rows per batch insert

    # Detection
    zscore_threshold: float = 3.0
    entropy_threshold: float = 5.2
    sigma_rules_dir: str = str(RULES_DIR)

    # Security
    update_public_key: str = ""  # Ed25519 public key (hex)
    session_timeout_minutes: int = 60

    # Performance
    worker_threads: int = os.cpu_count() or 4
    target_eps: int = 50000  # Events per second target

    # API
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: list[str] = ["http://localhost:3000"]


config = AegisConfig()
