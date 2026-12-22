"""
Central Configuration File for AI SOC Analyst Application
"""
import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# System Operating Mode: 'SIMULATION' or 'REAL_ENDPOINT'
DEFAULT_OPERATING_MODE = os.getenv("OPERATING_MODE", "SIMULATION")

# Telemetry Polling Settings
POLLING_INTERVAL_SECONDS = float(os.getenv("TELEMETRY_POLL_INTERVAL", "5.0"))
MAX_EVENT_HISTORY = 100

# CORS Allowed Origins (comma-separated)
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    if origin.strip()
]

# File Integrity Monitoring (FIM) Watch Directory
FIM_WATCH_DIRECTORY = os.getenv("FIM_WATCH_DIRECTORY", os.path.join(BASE_DIR, "FIM_WATCH"))

# Database Configuration (For SQLite persistent storage)
DB_FILE_PATH = os.getenv("DB_FILE_PATH", os.path.join(BASE_DIR, "soc_analyst.db"))

# Gemini AI Model Defaults
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
GEMINI_FALLBACK_MODEL = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-flash-lite-latest")

# Safe Response / Defensive Security Defaults
DRY_RUN_DEFAULT = True
REQUIRE_HUMAN_APPROVAL = True

# Sensitive Data Redaction Keywords
SENSITIVE_KEYWORDS = [
    "password", "passwd", "secret", "token", "private_key", "creditcard", "ssn"
]
