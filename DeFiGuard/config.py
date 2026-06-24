import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
SAMPLES_FOLDER = os.path.join(BASE_DIR, "samples")
REPORTS_FOLDER = os.path.join(BASE_DIR, "reports")

ALLOWED_EXTENSIONS = {"sol"}
MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # 2 MB

SECRET_KEY = os.environ.get("SECRET_KEY", "defiguard-dev-key")

RISK_WEIGHTS = {
    "RULE001": 10,
    "RULE002": 30,
    "RULE003": 25,
    "RULE004": 40,
    "RULE005": 20,
    "RULE006": 0,
}

RISK_LEVELS = [
    (90, "Safe"),
    (70, "Low"),
    (50, "Medium"),
    (30, "High"),
    (0, "Critical"),
]

ASSET_FUNCTION_KEYWORDS = [
    "withdraw",
    "transfer",
    "claim",
    "mint",
    "burn",
    "swap",
    "deposit",
    "redeem",
]
