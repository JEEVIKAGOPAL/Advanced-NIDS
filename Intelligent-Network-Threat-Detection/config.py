import os
APP_TITLE = "Intelligent Network Threat Detection"
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "25"))
DATABASE_PATH = os.getenv("DATABASE_PATH", "nids.db")
RANDOM_STATE = 42
